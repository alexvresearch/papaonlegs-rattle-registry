#!/usr/bin/env python3
"""Download stats for the registry, from Firebase Hosting's request log.

    python3 tools/stats/stats.py ingest                 # pull new log entries
    python3 tools/stats/stats.py summary                # what the site will show
    python3 tools/stats/stats.py exclude list
    python3 tools/stats/stats.py exclude add --cidr 192.0.2.0/24 --reason "..."
    python3 tools/stats/stats.py exclude add --ua 'my-bot/*' --reason "..."
    python3 tools/stats/stats.py exclude own-ip --label "build droplet" [--ip ADDR]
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
GITHUB_META = "https://api.github.com/meta"

# Every request our own tooling makes carries a user agent starting with this,
# and a built-in exclusion matches it. See README.md for which tool sends which.
UA_PREFIX = "rattle-registry-"
USER_AGENT = "rattle-registry-stats/1"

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

# The rules that need no lookup. Our own tools' user agents, and Google's own
# requests to the domain-verification path.
BUILTIN_EXCLUSIONS = [
    ("ua", "Google-Firebase*", "Google's Firebase Hosting verification requests"),
    ("ua", UA_PREFIX + "*", "the registry's own tooling (CI, stats, deploy checks)"),
]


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
    today = utcnow().date().isoformat()
    for kind, pattern, reason in BUILTIN_EXCLUSIONS:
        db.execute(
            "INSERT OR IGNORE INTO exclusions (kind, pattern, reason, source, added) VALUES (?, ?, ?, 'builtin', ?)",
            (kind, pattern, reason, today),
        )
    db.executemany("INSERT OR REPLACE INTO countries (code, name) VALUES (?, ?)", sorted(COUNTRIES.items()))
    db.commit()
    return db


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
    if path in ("/", "/index.html", "/add/", "/sort/updated/", "/sort/name/") or path.endswith("/index.html"):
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

class Rules:
    """The exclusions table, compiled for lookup.

    User-agent globs are tried first, then CIDRs. Among several matching rules
    the lowest id wins, so a hand-added rule (added early) names the reason
    before a GitHub range does. CIDRs are looked up by prefix length, one dict
    per length, so thousands of GitHub ranges cost a few dict probes per IP.
    """

    def __init__(self, db: sqlite3.Connection):
        self.ua: list[tuple[int, str, str]] = []
        self.nets: dict[tuple[int, int], dict[int, tuple[int, str]]] = {}
        for rid, kind, pattern, reason in db.execute(
            "SELECT id, kind, pattern, reason FROM exclusions ORDER BY id"
        ):
            if kind == "ua":
                self.ua.append((rid, pattern, reason))
            elif kind == "cidr":
                try:
                    net = ipaddress.ip_network(pattern, strict=False)
                except ValueError:
                    continue
                key = (net.version, net.prefixlen)
                table = self.nets.setdefault(key, {})
                at = int(net.network_address)
                if at not in table or table[at][0] > rid:
                    table[at] = (rid, reason)
        self._cache: dict[str, tuple[int, str] | None] = {}

    def ip_rule(self, ip: str | None) -> tuple[int, str] | None:
        if not ip:
            return None
        if ip in self._cache:
            return self._cache[ip]
        found: tuple[int, str] | None = None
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
                hit = table.get(masked)
                if hit is not None and (found is None or hit[0] < found[0]):
                    found = hit
        self._cache[ip] = found
        return found

    def reason(self, ua: str | None, ip: str | None) -> str | None:
        for _rid, pattern, reason in self.ua:
            if ua is not None and fnmatch.fnmatchcase(ua, pattern):
                return reason
        hit = self.ip_rule(ip)
        return hit[1] if hit else None


def reclassify(db: sqlite3.Connection) -> dict[str, int]:
    """Recompute every row's excluded_reason from the current rules.

    A row whose IP has been nulled by the retention limit keeps the reason it
    had: the rule that matched it can no longer be checked, and forgetting it
    would turn our own old traffic back into downloads.
    """
    rules = Rules(db)
    updates = []
    for insert_id, ua, ip, current in db.execute(
        "SELECT insert_id, ua, ip, excluded_reason FROM requests"
    ):
        reason = rules.reason(ua, ip)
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


def add_exclusion(db: sqlite3.Connection, kind: str, pattern: str, reason: str, source: str) -> bool:
    if kind == "cidr":
        pattern = str(ipaddress.ip_network(pattern, strict=False))
    today = utcnow().date().isoformat()
    cur = db.execute(
        "INSERT OR IGNORE INTO exclusions (kind, pattern, reason, source, added, last_seen) VALUES (?, ?, ?, ?, ?, ?)",
        (kind, pattern, reason, source, today, today),
    )
    if cur.rowcount == 0:
        db.execute("UPDATE exclusions SET last_seen = ? WHERE kind = ? AND pattern = ?", (today, kind, pattern))
        return False
    return True


def own_ip_exclusion(db: sqlite3.Connection, ip: str, label: str) -> bool:
    addr = ipaddress.ip_address(ip)
    plen = 32 if addr.version == 4 else 128
    return add_exclusion(db, "cidr", f"{addr}/{plen}", f"own machine: {label}", "own-ip")


def apply_github_meta(db: sqlite3.Connection, meta: dict) -> int:
    """Add GitHub Actions' published ranges. Ranges GitHub later drops are kept
    (with their last_seen date): a request made from one while it was a runner
    was still a runner."""
    added = 0
    for cidr in meta.get("actions", []):
        if add_exclusion(db, "cidr", cidr, "GitHub Actions runner", "github-actions"):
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
    meta = None
    if not args.no_github_meta and not args.from_file:
        try:
            meta = http_json(GITHUB_META)
        except (urllib.error.URLError, OSError, ValueError) as e:
            print(f"warning: could not refresh GitHub Actions ranges ({e}); keeping the stored ones", file=sys.stderr)
    own: list[str] = []
    if not args.no_detect_own_ip and not args.from_file:
        last = state_get(db, "own_ip_checked")
        if last is None or parse_ts(last) < now - dt.timedelta(hours=23):
            own = detect_own_ips()
            state_set(db, "own_ip_checked", format_ts(now))
    result = ingest(db, entries, now=now, retain_ip_days=args.retain_ip_days, github_meta=meta,
                    own_ips=own, own_label="stats host (this box)", cursor_to=cursor_to)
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
        if bool(args.cidr) == bool(args.ua):
            print("error: give exactly one of --cidr or --ua", file=sys.stderr)
            return 2
        kind, pattern = ("cidr", args.cidr) if args.cidr else ("ua", args.ua)
        add_exclusion(db, kind, pattern, args.reason, "manual")
    elif args.action == "own-ip":
        ips = args.ip or detect_own_ips()
        if not ips:
            print("error: could not find a public address", file=sys.stderr)
            return 1
        for ip in ips:
            own_ip_exclusion(db, ip, args.label)
        print(f"added {len(ips)} address(es) for {args.label}")
    elif args.action == "list":
        q = "SELECT id, kind, pattern, reason, source, added, last_seen FROM exclusions"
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
    i.add_argument("--no-github-meta", action="store_true", help="do not refresh GitHub Actions ranges")
    i.add_argument("--no-detect-own-ip", action="store_true", help="do not look up this box's public IP")
    i.set_defaults(fn=cmd_ingest)

    r = sub.add_parser("reclassify", help="re-apply the exclusions to every stored request")
    r.set_defaults(fn=cmd_reclassify)

    e = sub.add_parser("exclude", help="list or add exclusion rules")
    e.add_argument("action", choices=["add", "list", "own-ip"])
    e.add_argument("--cidr")
    e.add_argument("--ua", help="a glob matched against the whole user agent, e.g. 'curl/*'")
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
