#!/usr/bin/env python3
"""Download stats for the registry, from Firebase Hosting's request log.

    python3 tools/stats/stats.py ingest                 # pull new log entries
    python3 tools/stats/stats.py summary                # what the site will show
    python3 tools/stats/stats.py exclude list
    python3 tools/stats/stats.py exclude add --cidr 192.0.2.0/24 --reason "..."
    python3 tools/stats/stats.py exclude add --ua 'my-bot/*' --reason "..."
    python3 tools/stats/stats.py exclude add --host example.web.app --after 2027-01-01T00:00:00Z
    python3 tools/stats/stats.py exclude own-ip --label "build droplet" [--ip ADDR]   # before the cut-over only
    python3 tools/stats/stats.py reclassify             # re-apply the exclusions
    python3 tools/stats/stats.py export-site OUT.db     # IP-free copy for rendering
    python3 tools/stats/stats.py meta --root .          # GitHub stars, last release

What a download is: a successful (200) GET of
`/modules/<module>/<version>/source.json` on any of the site's hostnames. Bazel
fetches that file when it resolves a module from this registry; the tarball
itself comes from GitHub, which this cannot see. See README.md beside this
file for what one real consumer build produces.

The database (default `~/.local/share/rattle-registry/stats.db`, outside any
repository) keeps every log entry as a row, keyed by the log's insertId, so
ingesting twice changes nothing. Rows that are our own traffic are never
deleted: they get an `excluded_reason`, which is recomputed from the
`exclusions` table on every ingest (and by `reclassify`), so changing a rule
changes the counts the next time the site is rendered.

What is excluded is the registry's own work, judged by what a request is, not
by which machine sent it: a `rattle-registry-*` user agent, Google's
`Google-Firebase` verification, or any request to the registry's reserved host
`rattle-registry-261221.web.app`. Rules can be bounded in time
(`valid_after` <= ts < `valid_before`). Before CUTOVER every request from the
build droplet, this box or a GitHub Actions runner was registry work, so those
address rules are bounded to before it; after it those machines count like
anyone else (the council builds there and resolves through rattle.onle.gs).

Raw client IPs stay in this one file. `export-site` writes a copy without them
for the renderer, `--retain-ip-days` nulls old ones (keeping the country), and
nothing here prints one unless asked to by `exclude list`.

Standard library only. The database is written with journal_mode=DELETE,
because rattle_sqlite (the Rattle reader the site generator uses) refuses a
WAL-mode file whose -wal still holds frames.
"""

from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from countries import COUNTRIES  # noqa: E402

PROJECT = "rattle-registry-261221"
LOG_NAME = f"projects/{PROJECT}/logs/firebasehosting.googleapis.com%2Fwebrequests"
LOGGING_API = "https://logging.googleapis.com/v2/entries:list"

# Every request our own tooling makes carries a user agent starting with this,
# and a built-in exclusion matches it. See README.md for which tool sends which.
UA_PREFIX = "rattle-registry-"
USER_AGENT = "rattle-registry-stats/1"

# Reserved for the registry's own test and consumer builds, which use it as
# their --registry URL (Bazel's user agent cannot be set). Real consumers are
# told to use https://rattle.onle.gs. Every request to this host is ours.
REGISTRY_HOST = "rattle-registry-261221.web.app"

# Before this instant every request from the build droplet, this box or a
# GitHub Actions runner was the registry's own work (agent test builds and
# probes); the council did not use rattle.onle.gs yet. It switched in council
# PR #17, merged about now. The address rules are bounded to before it.
CUTOVER = "2026-12-22T12:30:00.000000Z"

DEFAULT_DB = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "rattle-registry" / "stats.db"
DEFAULT_RETAIN_IP_DAYS = 365
WINDOW_DAYS = 30

# Hosting logging was switched on at about 08:40 UTC on this day. Nothing
# before it exists to be read.
LOGGING_BEGAN = "2026-12-22T00:00:00Z"

# Late arrival: entries reach Cloud Logging about eight minutes after the
# request, not always in order. Each ingest re-reads a margin before its
# cursor; insertId makes the overlap harmless.
RECEIVE_OVERLAP = dt.timedelta(minutes=30)
TIMESTAMP_OVERLAP = dt.timedelta(days=1)

MODULE_PATH = re.compile(r"^/modules/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.+-]+)/(source\.json|MODULE\.bazel)$")
METADATA_PATH = re.compile(r"^/modules/([A-Za-z0-9_.-]+)/metadata\.json$")
PAGE_PATH = re.compile(r"^/m/([A-Za-z0-9_.-]+)/?$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS requests (
    insert_id TEXT PRIMARY KEY,
    ts TEXT NOT NULL,
    host TEXT,
    method TEXT,
    path TEXT,
    status INTEGER,
    ua TEXT,
    ip TEXT,
    country TEXT,
    city TEXT,
    module TEXT,
    version TEXT,
    kind TEXT NOT NULL,
    excluded_reason TEXT
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests (ts);
CREATE INDEX IF NOT EXISTS requests_kind ON requests (kind, module);
CREATE TABLE IF NOT EXISTS exclusions (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    reason TEXT NOT NULL,
    source TEXT NOT NULL,
    added TEXT NOT NULL,
    last_seen TEXT,
    valid_after TEXT,
    valid_before TEXT,
    UNIQUE (kind, pattern)
);
CREATE TABLE IF NOT EXISTS ingest_state (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS meta (
    module TEXT PRIMARY KEY,
    repo TEXT,
    stars INTEGER,
    last_release TEXT,
    fetched TEXT
);
CREATE TABLE IF NOT EXISTS countries (
    code TEXT PRIMARY KEY,
    name TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS downloads AS
    SELECT * FROM requests
    WHERE kind = 'source' AND method = 'GET' AND status = 200 AND excluded_reason IS NULL;
"""

# The rules that need no lookup, for all time: our own tools' user agents,
# Google's own requests to the domain-verification path, and the host reserved
# for the registry's own builds and tests.
BUILTIN_EXCLUSIONS = [
    ("ua", "Google-Firebase*", "Google's Firebase Hosting verification requests"),
    ("ua", UA_PREFIX + "*", "the registry's own tooling (CI, deploy and refresh checks, ops)"),
    ("host", REGISTRY_HOST, "the registry's own host (its own builds and tests)"),
]

# Address rules (own machines, GitHub Actions ranges) only ever describe the
# time before the cut-over.
ADDRESS_SOURCES = ("own-ip", "github-actions")


# ---- time ----------------------------------------------------------------------

def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def parse_ts(text: str) -> dt.datetime:
    """An RFC 3339 timestamp as Cloud Logging writes it: `Z`, and zero to nine
    fractional digits."""
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$", text)
    if not m:
        raise ValueError(f"not a UTC RFC 3339 timestamp: {text!r}")
    base = dt.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S").replace(tzinfo=dt.timezone.utc)
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    return base.replace(microsecond=int(frac))


def format_ts(t: dt.datetime) -> str:
    """Fixed width, so that string order is time order in SQL."""
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


# ---- the database ----------------------------------------------------------------

def private_file(path: Path) -> None:
    """Create `path` (if missing) readable by its owner only, and make it so
    if it already exists. The database holds raw client IPs. The directory is
    made 0700 when this creates it, and always when it is the default one."""
    parent = path.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700)
        os.chmod(parent, 0o700)
    if parent.resolve() == DEFAULT_DB.parent.resolve():
        os.chmod(parent, 0o700)
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
    os.close(fd)
    os.chmod(path, 0o600)


def connect(path: Path) -> sqlite3.Connection:
    private_file(path)
    db = sqlite3.connect(str(path))
    # DELETE, not WAL: rattle_sqlite reads the main file only and refuses a WAL
    # with frames. secure_delete so that a nulled IP is overwritten on disk,
    # not left in a free page.
    db.execute("PRAGMA journal_mode=DELETE")
    db.execute("PRAGMA secure_delete=ON")
    db.executescript(SCHEMA)
    migrate(db)
    today = utcnow().date().isoformat()
    for kind, pattern, reason in BUILTIN_EXCLUSIONS:
        db.execute(
            "INSERT OR IGNORE INTO exclusions (kind, pattern, reason, source, added) VALUES (?, ?, ?, 'builtin', ?)",
            (kind, pattern, reason, today),
        )
        db.execute("UPDATE exclusions SET reason = ? WHERE kind = ? AND pattern = ? AND source = 'builtin'",
                   (reason, kind, pattern))
    db.executemany("INSERT OR REPLACE INTO countries (code, name) VALUES (?, ?)", sorted(COUNTRIES.items()))
    db.commit()
    return db


def migrate(db: sqlite3.Connection) -> None:
    """Bring an older database up to the current schema. Idempotent.

    Adds `valid_after`/`valid_before` to `exclusions`. The first time they are
    added, the address rules already stored (own machines, GitHub Actions
    ranges) are bounded to before CUTOVER: those were made when every request
    from those addresses was ours, which stopped being true then."""
    cols = {r[1] for r in db.execute("PRAGMA table_info(exclusions)")}
    if "valid_before" in cols and "valid_after" in cols:
        return
    for col in ("valid_after", "valid_before"):
        if col not in cols:
            db.execute(f"ALTER TABLE exclusions ADD COLUMN {col} TEXT")
    db.execute(
        f"UPDATE exclusions SET valid_before = ? WHERE source IN ({', '.join('?' * len(ADDRESS_SOURCES))}) "
        "AND valid_before IS NULL",
        (CUTOVER, *ADDRESS_SOURCES),
    )


def state_get(db: sqlite3.Connection, key: str) -> str | None:
    row = db.execute("SELECT value FROM ingest_state WHERE key = ?", (key,)).fetchone()
    return row[0] if row else None


def state_set(db: sqlite3.Connection, key: str, value: str) -> None:
    db.execute("INSERT OR REPLACE INTO ingest_state (key, value) VALUES (?, ?)", (key, value))


# ---- what a request is ------------------------------------------------------------

def classify_path(path: str) -> tuple[str, str | None, str | None]:
    """(kind, module, version) for a request path.

    `source` is the one that counts as a download. The others are kept so the
    database can answer questions later (how often pages are read, what Bazel
    asks for that does not exist), but the site counts only `source`.
    """
    m = MODULE_PATH.match(path)
    if m:
        kind = "source" if m.group(3) == "source.json" else "module_file"
        return kind, m.group(1), m.group(2)
    m = METADATA_PATH.match(path)
    if m:
        return "metadata", m.group(1), None
    if path == "/bazel_registry.json":
        return "registry", None, None
    if path == "/__/hosting/verification":
        return "verification", None, None
    if path == "/install.sh":
        return "install", None, None
    m = PAGE_PATH.match(path)
    if m:
        return "page", m.group(1), None
    if path in ("/", "/index.html", "/add/", "/downloads/", "/downloads.json",
                "/sort/updated/", "/sort/name/") or path.endswith("/index.html"):
        return "page", None, None
    if path.endswith((".css", ".js", ".ico", ".png", ".svg")):
        return "asset", None, None
    return "other", None, None


def row_from_entry(entry: dict) -> dict | None:
    """One log entry as a `requests` row, or None if it is not a request entry."""
    insert_id = entry.get("insertId")
    req = entry.get("httpRequest")
    if not insert_id or not isinstance(req, dict) or "timestamp" not in entry:
        return None
    payload = entry.get("jsonPayload") or {}
    url = req.get("requestUrl") or ""
    parsed = urllib.parse.urlsplit(url)
    host = payload.get("hostname") or parsed.hostname
    path = parsed.path or "/"
    kind, module, version = classify_path(path)
    country = payload.get("remoteIpCountry") or None
    if country is not None:
        country = country.strip().upper() or None
    status = req.get("status")
    return {
        "insert_id": insert_id,
        "ts": format_ts(parse_ts(entry["timestamp"])),
        "host": host,
        "method": req.get("requestMethod"),
        "path": path,
        "status": int(status) if status is not None else None,
        "ua": req.get("userAgent"),
        "ip": req.get("remoteIp") or None,
        "country": country,
        "city": payload.get("remoteIpCity") or None,
        "module": module,
        "version": version,
        "kind": kind,
    }


COLUMNS = ["insert_id", "ts", "host", "method", "path", "status", "ua", "ip",
           "country", "city", "module", "version", "kind"]


def store(db: sqlite3.Connection, entries: list[dict]) -> int:
    """Insert entries not seen before. Returns how many were new."""
    before = db.total_changes
    rows = [r for r in (row_from_entry(e) for e in entries) if r is not None]
    db.executemany(
        f"INSERT OR IGNORE INTO requests ({', '.join(COLUMNS)}) VALUES ({', '.join('?' * len(COLUMNS))})",
        [tuple(r[c] for c in COLUMNS) for r in rows],
    )
    return db.total_changes - before


# ---- exclusions -----------------------------------------------------------------

def in_window(ts: str | None, after: str | None, before: str | None) -> bool:
    """valid_after <= ts < valid_before, either bound absent meaning open.
    Timestamps are format_ts strings, so string order is time order."""
    if ts is None:
        return after is None and before is None
    return (after is None or ts >= after) and (before is None or ts < before)


class Rules:
    """The exclusions table, compiled for lookup.

    User-agent globs are tried first, then hostnames, then CIDRs; a rule
    applies only to requests inside its time window. Among several matching
    rules of one kind the lowest id wins, so a hand-added rule (added early)
    names the reason before a GitHub range does. CIDRs are looked up by prefix
    length, one dict per length, so thousands of GitHub ranges cost a few dict
    probes per IP.
    """

    def __init__(self, db: sqlite3.Connection):
        self.ua: list[tuple[int, str, str, str | None, str | None]] = []
        self.host: list[tuple[int, str, str, str | None, str | None]] = []
        self.nets: dict[tuple[int, int], dict[int, list[tuple[int, str, str | None, str | None]]]] = {}
        for rid, kind, pattern, reason, after, before in db.execute(
            "SELECT id, kind, pattern, reason, valid_after, valid_before FROM exclusions ORDER BY id"
        ):
            if kind == "ua":
                self.ua.append((rid, pattern, reason, after, before))
            elif kind == "host":
                self.host.append((rid, pattern.lower(), reason, after, before))
            elif kind == "cidr":
                try:
                    net = ipaddress.ip_network(pattern, strict=False)
                except ValueError:
                    continue
                key = (net.version, net.prefixlen)
                table = self.nets.setdefault(key, {})
                table.setdefault(int(net.network_address), []).append((rid, reason, after, before))
        self._cache: dict[str, list[tuple[int, str, str | None, str | None]]] = {}

    def ip_rules(self, ip: str | None) -> list[tuple[int, str, str | None, str | None]]:
        """Every CIDR rule whose network holds `ip`, lowest id first, whatever
        its time window."""
        if not ip:
            return []
        if ip in self._cache:
            return self._cache[ip]
        found: list[tuple[int, str, str | None, str | None]] = []
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            addr = None
        if addr is not None:
            # An IPv4-mapped IPv6 address is the IPv4 address.
            if addr.version == 6 and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            bits = 32 if addr.version == 4 else 128
            value = int(addr)
            for (version, plen), table in self.nets.items():
                if version != addr.version:
                    continue
                masked = value >> (bits - plen) << (bits - plen) if plen < bits else value
                if plen == 0:
                    masked = 0
                found.extend(table.get(masked, ()))
        found.sort()
        self._cache[ip] = found
        return found

    def reason(self, ua: str | None, ip: str | None, ts: str | None = None,
               host: str | None = None) -> str | None:
        for _rid, pattern, reason, after, before in self.ua:
            if ua is not None and fnmatch.fnmatchcase(ua, pattern) and in_window(ts, after, before):
                return reason
        h = host.lower() if host else None
        for _rid, pattern, reason, after, before in self.host:
            if h is not None and fnmatch.fnmatchcase(h, pattern) and in_window(ts, after, before):
                return reason
        for _rid, reason, after, before in self.ip_rules(ip):
            if in_window(ts, after, before):
                return reason
        return None


def reclassify(db: sqlite3.Connection) -> dict[str, int]:
    """Recompute every row's excluded_reason from the current rules.

    A row whose IP has been nulled by the retention limit keeps the reason it
    had: the rule that matched it can no longer be checked, and forgetting it
    would turn our own old traffic back into downloads.
    """
    rules = Rules(db)
    updates = []
    for insert_id, ts, host, ua, ip, current in db.execute(
        "SELECT insert_id, ts, host, ua, ip, excluded_reason FROM requests"
    ):
        reason = rules.reason(ua, ip, ts, host)
        if ip is None and reason is None:
            reason = current
        if reason != current:
            updates.append((reason, insert_id))
    db.executemany("UPDATE requests SET excluded_reason = ? WHERE insert_id = ?", updates)
    counts: dict[str, int] = {}
    for reason, n in db.execute(
        "SELECT COALESCE(excluded_reason, ''), COUNT(*) FROM requests GROUP BY 1"
    ):
        counts[reason] = n
    return counts


def add_exclusion(db: sqlite3.Connection, kind: str, pattern: str, reason: str, source: str,
                  *, valid_after: str | None = None, valid_before: str | None = None) -> bool:
    """Add a rule. An existing rule for the same (kind, pattern) keeps its
    reason and window; only its last_seen moves."""
    if kind == "cidr":
        pattern = str(ipaddress.ip_network(pattern, strict=False))
    elif kind == "host":
        pattern = pattern.lower()
    elif kind != "ua":
        raise ValueError(f"unknown exclusion kind {kind!r}")
    bounds = [format_ts(parse_ts(b)) if b else None for b in (valid_after, valid_before)]
    today = utcnow().date().isoformat()
    cur = db.execute(
        "INSERT OR IGNORE INTO exclusions (kind, pattern, reason, source, added, last_seen, valid_after, valid_before) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (kind, pattern, reason, source, today, today, *bounds),
    )
    if cur.rowcount == 0:
        db.execute("UPDATE exclusions SET last_seen = ? WHERE kind = ? AND pattern = ?", (today, kind, pattern))
        return False
    return True


def own_ip_exclusion(db: sqlite3.Connection, ip: str, label: str) -> bool:
    """One of our machines' addresses, excluded before CUTOVER only: until
    then everything it sent was registry work; after it, it counts like anyone
    (registry work from it is caught by user agent or by REGISTRY_HOST)."""
    addr = ipaddress.ip_address(ip)
    plen = 32 if addr.version == 4 else 128
    return add_exclusion(db, "cidr", f"{addr}/{plen}", f"own machine: {label}", "own-ip",
                         valid_before=CUTOVER)


def apply_github_meta(db: sqlite3.Connection, meta: dict) -> int:
    """Add GitHub Actions' published ranges, before CUTOVER only: after it
    other people's projects on Actions are real consumers, and our CI is
    known by its user agent (rattle-registry-ci/1). Ranges GitHub later drops
    are kept (with their last_seen date)."""
    added = 0
    for cidr in meta.get("actions", []):
        if add_exclusion(db, "cidr", cidr, "GitHub Actions runner", "github-actions", valid_before=CUTOVER):
            added += 1
    return added


# ---- network ----------------------------------------------------------------------

def http_json(url: str, *, data: dict | None = None, headers: dict | None = None, timeout: int = 60) -> dict:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method="POST" if body else "GET")
    req.add_header("User-Agent", USER_AGENT)
    if body:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def gcloud_token() -> str:
    out = subprocess.run(["gcloud", "auth", "print-access-token"], capture_output=True, text=True)
    if out.returncode != 0:
        raise SystemExit(f"error: gcloud auth print-access-token failed: {out.stderr.strip()[:500]}")
    return out.stdout.strip()


def fetch_entries(since_receive: dt.datetime, since_ts: dt.datetime) -> list[dict]:
    token = gcloud_token()
    flt = (
        f'logName="{LOG_NAME}" AND timestamp>="{format_ts(since_ts)}" '
        f'AND receiveTimestamp>="{format_ts(since_receive)}"'
    )
    entries: list[dict] = []
    page = None
    while True:
        body = {
            "resourceNames": [f"projects/{PROJECT}"],
            "filter": flt,
            "orderBy": "timestamp asc",
            "pageSize": 1000,
        }
        if page:
            body["pageToken"] = page
        res = http_json(LOGGING_API, data=body, headers={
            "Authorization": f"Bearer {token}",
            "X-Goog-User-Project": PROJECT,
        })
        entries.extend(res.get("entries", []))
        page = res.get("nextPageToken")
        if not page:
            return entries


def detect_own_ips() -> list[str]:
    """This machine's public addresses, one per family that has a route."""
    found = []
    for flag in ("-4", "-6"):
        try:
            out = subprocess.run(
                ["curl", "-s", flag, "--max-time", "10", "-A", USER_AGENT, "https://ifconfig.me/ip"],
                capture_output=True, text=True, timeout=20,
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        text = out.stdout.strip()
        try:
            ipaddress.ip_address(text)
        except ValueError:
            continue
        found.append(text)
    return found


# ---- commands ----------------------------------------------------------------------

def ingest(db: sqlite3.Connection, entries: list[dict], *, now: dt.datetime,
           retain_ip_days: int, github_meta: dict | None, own_ips: list[str],
           own_label: str, cursor_to: dt.datetime | None) -> dict:
    """Store entries, refresh the rules, reclassify, apply retention. Pure
    database work, so the tests drive it with recorded entries."""
    new = store(db, entries)
    github_added = apply_github_meta(db, github_meta) if github_meta else 0
    for ip in own_ips:
        own_ip_exclusion(db, ip, own_label)
    if state_get(db, "logging_since") is None:
        first = db.execute("SELECT MIN(ts) FROM requests").fetchone()[0]
        if first:
            state_set(db, "logging_since", first[:10])
    if cursor_to is not None:
        state_set(db, "receive_cursor", format_ts(cursor_to))
    state_set(db, "as_of", format_ts(now))
    counts = reclassify(db)
    nulled = retain(db, now, retain_ip_days)
    db.commit()
    if nulled:
        db.execute("VACUUM")
    return {"new": new, "github_ranges_added": github_added, "ips_nulled": nulled, "by_reason": counts}


def retain(db: sqlite3.Connection, now: dt.datetime, days: int) -> int:
    cutoff = format_ts(now - dt.timedelta(days=days))
    cur = db.execute("UPDATE requests SET ip = NULL WHERE ip IS NOT NULL AND ts < ?", (cutoff,))
    return cur.rowcount


def cmd_ingest(args) -> int:
    db = connect(args.db)
    now = utcnow()
    if args.from_file:
        entries = []
        for f in args.from_file:
            data = json.loads(Path(f).read_text())
            entries.extend(data["entries"] if isinstance(data, dict) else data)
        cursor_to = None
    else:
        cursor = state_get(db, "receive_cursor")
        start = parse_ts(args.since or cursor or LOGGING_BEGAN)
        entries = fetch_entries(start - RECEIVE_OVERLAP, start - TIMESTAMP_OVERLAP)
        # The newest receiveTimestamp seen, so the next run starts there.
        latest = start
        for e in entries:
            rt = e.get("receiveTimestamp")
            if rt:
                latest = max(latest, parse_ts(rt))
        cursor_to = latest
    # No GitHub Actions ranges or own addresses are looked up any more: those
    # rules end at CUTOVER, and the ones stored cover the time before it.
    result = ingest(db, entries, now=now, retain_ip_days=args.retain_ip_days, github_meta=None,
                    own_ips=[], own_label="", cursor_to=cursor_to)
    total = sum(result["by_reason"].values())
    excluded = total - result["by_reason"].get("", 0)
    print(f"read {len(entries)} entries, {result['new']} new; {total} stored, {excluded} excluded as our own"
          f"{'; ' + str(result['ips_nulled']) + ' old IPs nulled' if result['ips_nulled'] else ''}")
    return 0


def cmd_reclassify(args) -> int:
    db = connect(args.db)
    counts = reclassify(db)
    db.commit()
    for reason, n in sorted(counts.items(), key=lambda kv: -kv[1]):
        print(f"{n:6}  {reason or '(counted)'}")
    return 0


def cmd_exclude(args) -> int:
    db = connect(args.db)
    if args.action == "add":
        given = [(k, v) for k, v in (("cidr", args.cidr), ("ua", args.ua), ("host", args.host)) if v]
        if len(given) != 1:
            print("error: give exactly one of --cidr, --ua or --host", file=sys.stderr)
            return 2
        kind, pattern = given[0]
        add_exclusion(db, kind, pattern, args.reason, "manual",
                      valid_after=args.after, valid_before=args.before)
    elif args.action == "own-ip":
        ips = args.ip or detect_own_ips()
        if not ips:
            print("error: could not find a public address", file=sys.stderr)
            return 1
        for ip in ips:
            own_ip_exclusion(db, ip, args.label)
        print(f"added {len(ips)} address(es) for {args.label}")
    elif args.action == "list":
        q = "SELECT id, kind, pattern, reason, source, added, last_seen, valid_after, valid_before FROM exclusions"
        if not args.all:
            q += " WHERE source != 'github-actions'"
        for row in db.execute(q + " ORDER BY id"):
            print("\t".join("" if v is None else str(v) for v in row))
        n = db.execute("SELECT COUNT(*) FROM exclusions WHERE source = 'github-actions'").fetchone()[0]
        if not args.all:
            print(f"(and {n} GitHub Actions ranges; --all lists them)")
    db.commit()
    reclassify(db)
    db.commit()
    return 0


def summarise(db: sqlite3.Connection, modules: list[str] | None = None) -> dict:
    """What the site should show, computed in SQL: the reference the Rattle
    renderer is compared against in the end-to-end test."""
    as_of = state_get(db, "as_of")
    since = state_get(db, "logging_since")
    today = dt.date.fromisoformat(as_of[:10]) if as_of else None
    out = {"as_of": as_of, "logging_since": since, "modules": {}}
    rows = db.execute(
        "SELECT module, version, substr(ts, 1, 10), country FROM downloads WHERE module IS NOT NULL"
    ).fetchall()
    names = set(modules or []) | {r[0] for r in rows}
    for name in sorted(names):
        mine = [r for r in rows if r[0] == name]
        recent = 0
        if today:
            start = today - dt.timedelta(days=WINDOW_DAYS - 1)
            recent = sum(1 for r in mine if start <= dt.date.fromisoformat(r[2]) <= today)
        countries: dict[str, int] = {}
        versions: dict[str, int] = {}
        for _m, v, _d, c in mine:
            versions[v] = versions.get(v, 0) + 1
            if c:
                countries[c] = countries.get(c, 0) + 1
        top = min(countries.items(), key=lambda kv: (-kv[1], kv[0]))[0] if countries else None
        out["modules"][name] = {
            "recent": recent,
            "total": len(mine),
            "versions": versions,
            "top_country": top,
            "countries": len(countries),
        }
    out["excluded"] = dict(db.execute(
        "SELECT excluded_reason, COUNT(*) FROM requests WHERE excluded_reason IS NOT NULL GROUP BY 1"
    ).fetchall())
    out["excluded_downloads"] = dict(db.execute(
        "SELECT excluded_reason, COUNT(*) FROM requests WHERE excluded_reason IS NOT NULL "
        "AND kind = 'source' AND method = 'GET' AND status = 200 GROUP BY 1"
    ).fetchall())
    return out


def cmd_summary(args) -> int:
    db = connect(args.db)
    modules = sorted(p.name for p in (args.root / "modules").iterdir() if p.is_dir()) if args.root else None
    s = summarise(db, modules)
    if args.json:
        json.dump(s, sys.stdout, indent=1, sort_keys=True)
        print()
        return 0
    print(f"as of {s['as_of']}, since {s['logging_since']}")
    for name, m in sorted(s["modules"].items(), key=lambda kv: (-kv[1]["recent"], -kv[1]["total"], kv[0])):
        top = f"{m['top_country']} (of {m['countries']})" if m["top_country"] else "-"
        print(f"  {name:24} {m['recent']:5} in 30d {m['total']:6} all-time  top {top}")
    print("excluded requests by reason:")
    for reason, n in sorted(s["excluded"].items(), key=lambda kv: -kv[1]):
        print(f"  {n:6}  {reason}  ({s['excluded_downloads'].get(reason, 0)} of them source.json fetches)")
    return 0


def export_site(db: sqlite3.Connection, out: Path) -> None:
    """A copy for the renderer: the same `requests` table with ip, city and ua
    left NULL, plus the tables the renderer reads. Written fresh, so no page of
    it ever held an IP."""
    if out.exists():
        out.unlink()
    private_file(out)
    dst = sqlite3.connect(str(out))
    dst.execute("PRAGMA journal_mode=DELETE")
    dst.executescript(SCHEMA)
    keep = [c for c in COLUMNS if c not in ("ip", "city", "ua")] + ["excluded_reason"]
    rows = db.execute(f"SELECT {', '.join(keep)} FROM requests ORDER BY ts, insert_id").fetchall()
    dst.executemany(f"INSERT INTO requests ({', '.join(keep)}) VALUES ({', '.join('?' * len(keep))})", rows)
    for table in ("ingest_state", "meta", "countries"):
        cols = [r[1] for r in db.execute(f"PRAGMA table_info({table})")]
        data = db.execute(f"SELECT {', '.join(cols)} FROM {table}").fetchall()
        dst.execute(f"DELETE FROM {table}")
        dst.executemany(f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", data)
    dst.execute("DELETE FROM ingest_state WHERE key NOT IN ('as_of', 'logging_since')")
    dst.commit()
    dst.execute("VACUUM")
    dst.close()


def cmd_export(args) -> int:
    db = connect(args.db)
    export_site(db, args.out)
    print(f"wrote {args.out}")
    return 0


def cmd_meta(args) -> int:
    """GitHub stars and last release for first-party modules, read-only."""
    db = connect(args.db)
    catalog = json.loads((args.root / "site" / "catalog.json").read_text())
    now = format_ts(utcnow())
    for name, entry in sorted(catalog.get("modules", {}).items()):
        repo = entry.get("repo")
        if not repo or not re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", repo):
            continue
        try:
            info = github_api(f"repos/{repo}")
            stars = info.get("stargazers_count")
            try:
                rel = github_api(f"repos/{repo}/releases/latest")
                released = rel.get("published_at")
            except (urllib.error.URLError, subprocess.CalledProcessError):
                released = None
        except (urllib.error.URLError, subprocess.CalledProcessError, ValueError) as e:
            print(f"warning: {name}: {e}", file=sys.stderr)
            continue
        db.execute(
            "INSERT OR REPLACE INTO meta (module, repo, stars, last_release, fetched) VALUES (?, ?, ?, ?, ?)",
            (name, repo, stars, released, now),
        )
    db.commit()
    return 0


def github_api(path: str) -> dict:
    """`gh api` when it is installed and logged in (5000 requests an hour),
    otherwise anonymous (60)."""
    if shutil.which("gh"):
        out = subprocess.run(["gh", "api", path], capture_output=True, text=True)
        if out.returncode == 0:
            return json.loads(out.stdout)
    return http_json(f"https://api.github.com/{path}")


def main(argv: list[str] | None = None) -> int:
    # Everything this writes (the database, its journal, the export) is
    # private; the files hold raw IPs or are derived from ones that do.
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--db", type=Path, default=DEFAULT_DB)
    sub = p.add_subparsers(dest="cmd", required=True)

    i = sub.add_parser("ingest", help="pull new hosting log entries")
    i.add_argument("--retain-ip-days", type=int, default=DEFAULT_RETAIN_IP_DAYS,
                   help="null client IPs older than this many days, keeping the country (default 365)")
    i.add_argument("--since", help="read from this RFC 3339 time instead of the stored cursor")
    i.add_argument("--from-file", nargs="+", help="ingest recorded entries:list responses instead of the API")
    i.set_defaults(fn=cmd_ingest)

    r = sub.add_parser("reclassify", help="re-apply the exclusions to every stored request")
    r.set_defaults(fn=cmd_reclassify)

    e = sub.add_parser("exclude", help="list or add exclusion rules")
    e.add_argument("action", choices=["add", "list", "own-ip"],
                   help="own-ip adds a machine's addresses for before the cut-over only")
    e.add_argument("--cidr")
    e.add_argument("--ua", help="a glob matched against the whole user agent, e.g. 'curl/*'")
    e.add_argument("--host", help="a hostname (glob, case-insensitive) every request to which is ours")
    e.add_argument("--after", help="the rule applies from this RFC 3339 UTC time (inclusive)")
    e.add_argument("--before", help="the rule applies until this RFC 3339 UTC time (exclusive)")
    e.add_argument("--reason", default="added by hand")
    e.add_argument("--label", default="this box")
    e.add_argument("--ip", nargs="*")
    e.add_argument("--all", action="store_true")
    e.set_defaults(fn=cmd_exclude)

    s = sub.add_parser("summary", help="the numbers the site will show")
    s.add_argument("--root", type=Path, help="registry checkout, to list modules with no downloads too")
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_summary)

    x = sub.add_parser("export-site", help="write an IP-free copy for the site generator")
    x.add_argument("out", type=Path)
    x.set_defaults(fn=cmd_export)

    m = sub.add_parser("meta", help="refresh GitHub stars and last release (read-only API calls)")
    m.add_argument("--root", type=Path, default=Path("."))
    m.set_defaults(fn=cmd_meta)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
