#!/usr/bin/env python3
"""Build the stats databases the Rattle render cases read.

    python3 tools/stats/testdata/make_render_fixtures.py OUT_DIR

Choose a new or empty output directory for each run, e.g. `OUT_DIR=$(mktemp -d)`.

Each database goes through the real pipeline: synthetic hosting-log entries
(addresses from the documentation ranges, RFC 5737 and RFC 3849) are ingested
by stats.ingest, the exclusions are applied, and all but one are then written
by export_site, exactly as refresh-site.sh does. `ipv6.db` is left as the
ingest wrote it, IPs and all, to show the renderer ignores them.

`mixed/` is a small registry with a database of its own, `mixed.db`: modules
with mirrored versions, the author's own releases, or both. site_fixtures.sh
adds the site's templates and renders it.

The expected numbers are written into tools/render/tests/src/main.rt by hand;
the comments on each fixture below say what they should be.
"""

import datetime as dt
import json
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import stats  # noqa: E402

HOST = "rattle.onle.gs"
n = 0


def entry(ts, path, *, ip="192.0.2.10", status=200, method="GET", ua="Bazel/release 9.4.0",
          country="GB", host=HOST):
    global n
    n += 1
    return {
        "insertId": f"fixture-{n:06d}",
        "timestamp": ts,
        "receiveTimestamp": ts,
        "httpRequest": {"requestMethod": method, "requestUrl": f"https://{host}{path}",
                        "status": status, "userAgent": ua, "remoteIp": ip},
        "jsonPayload": {"remoteIpCountry": country, "remoteIpCity": "?", "hostname": host},
    }


def src(m, v):
    return f"/modules/{m}/{v}/source.json"


def build(path, entries, *, as_of, github=None, extra=(), export=True):
    raw = path.with_suffix(".raw.db") if export else path
    db = stats.connect(raw)
    for kind, pattern, reason in extra:
        stats.add_exclusion(db, kind, pattern, reason, "manual")
    # Logging began on 22 Dec in every fixture, as it did for real.
    stats.state_set(db, "logging_since", "2026-12-22")
    now = stats.parse_ts(as_of)
    stats.ingest(db, entries, now=now, retain_ip_days=365, github_meta=github,
                 own_ips=[], own_label="", cursor_to=None)
    if export:
        stats.export_site(db, path)
        db.close()
        raw.unlink()
    else:
        db.close()


def registry(root, modules):
    """A registry with these modules: {name: (catalogue entry, versions)}."""
    root.mkdir()
    for name, (_, versions) in modules.items():
        for v in versions:
            d = root / "modules" / name / v
            d.mkdir(parents=True)
            (d / "MODULE.bazel").write_text(f'module(name = "{name}", version = "{v}")\n')
            (d / "source.json").write_text(json.dumps({
                "integrity": "sha256-" + "A" * 43 + "=", "strip_prefix": f"{name}-{v}",
                "url": f"https://github.com/fx-owner/{name}/releases/download/v{v}/{name}-{v}.tar.gz"}))
        (root / "modules" / name / "metadata.json").write_text(json.dumps({"versions": versions}))
    (root / "site").mkdir()
    (root / "site" / "catalog.json").write_text(json.dumps({"modules": {name: e for name, (e, _) in modules.items()}}))
    (root / "bazel_registry.json").write_text("{}\n")


def main(out: Path) -> None:
    # Check before creating any fixture, including the SQLite files.
    try:
        out.mkdir(parents=True)
    except FileExistsError:
        if out.is_symlink() or not out.is_dir() or any(out.iterdir()):
            raise SystemExit(f"Cannot write fixtures to {out}. Choose a new or empty directory for each run.")

    # empty: ingested, nothing logged. Every module: known, 0 downloads.
    build(out / "empty.db", [], as_of="2026-12-30T12:00:00Z")

    # partial: three days of logging (22-24 Dec), as of the 24th.
    #   rattle_crypto 3 (0.3.0 x2 GB, 0.1.0 x1 US), top GB, 2 countries. The
    #     second 0.3.0 is from a GitHub Actions range on the 24th, after the
    #     2026-12-22T12:30Z cut-over: someone else's project, so it counts.
    #   coilson 1 (DE)
    #   excluded source.json fetches: 2 (one to the reserved host
    #     rattle-registry-261221.web.app, one our own UA)
    #   not downloads at all: MODULE.bazel, a 404, a HEAD, a page view,
    #   Firebase's verification request.
    build(out / "partial.db", [
        entry("2026-12-22T09:00:00Z", "/__/hosting/verification", ua="Google-Firebase", ip="2001:db8:f::1", country="US"),
        entry("2026-12-23T10:00:00Z", src("rattle_crypto", "0.3.0")),
        entry("2026-12-23T10:00:01Z", "/modules/rattle_crypto/0.3.0/MODULE.bazel"),
        entry("2026-12-23T11:00:00Z", src("rattle_crypto", "0.3.0"), host="rattle-registry-261221.web.app"),
        entry("2026-12-24T08:00:00.123456789Z", src("rattle_crypto", "0.1.0"), ip="198.51.100.7", country="US"),
        entry("2026-12-24T09:00:00Z", src("coilson", "0.1.2"), ip="198.51.100.8", country="DE"),
        entry("2026-12-24T09:30:00Z", src("rattle_crypto", "9.9.9"), status=404),
        entry("2026-12-24T09:31:00Z", src("rattle_crypto", "0.3.0"), method="HEAD"),
        entry("2026-12-24T09:32:00Z", "/m/rattle_crypto/"),
        entry("2026-12-24T10:00:00Z", src("rattle_crypto", "0.3.0"), ip="203.0.113.7", ua="Bazel/release 9.4.0"),
        entry("2026-12-24T10:01:00Z", src("coilson", "0.1.2"), ua="rattle-registry-ci/1"),
    ], as_of="2026-12-24T20:00:00Z", github={"actions": ["203.0.113.0/26"]})

    # many: rattle_time from 40 countries.
    #   GB 5 and US 5 tie: GB wins (sorts first). 38 others 1 each, one with
    #   no country. Total 5+5+38+1 = 49; countries 40.
    #   As of 2027-01-25: window is 27 Dec .. 25 Jan. Two hits on 26 Dec
    #   (outside), so recent = 49 - 2 = 47.
    #   rattle_tar: one download from "QZ", a code with no name: shown as "QZ".
    codes = ["AE", "AR", "AT", "AU", "BE", "BR", "CA", "CH", "CL", "CN", "CZ", "DE", "DK", "EE", "ES",
             "FI", "FR", "GR", "HK", "IE", "IL", "IN", "IT", "JP", "KR", "MX", "NG", "NL", "NO", "NZ",
             "PL", "PT", "RO", "SE", "SG", "TW", "UA", "ZA"]
    assert len(codes) == 38
    es = []
    for i in range(5):
        es.append(entry(f"2027-01-0{i + 1}T10:00:00Z", src("rattle_time", "0.1.0"), country="GB",
                        ip=f"192.0.2.{20 + i}"))
        es.append(entry(f"2027-01-1{i}T10:00:00Z", src("rattle_time", "0.1.0"), country="US",
                        ip=f"198.51.100.{20 + i}"))
    for i, c in enumerate(codes):
        day = "2026-12-26" if i < 2 else "2027-01-25"
        es.append(entry(f"{day}T12:00:00Z", src("rattle_time", "0.1.0"), country=c, ip=f"203.0.113.{100 + i}"))
    es.append(entry("2027-01-20T12:00:00Z", src("rattle_time", "0.1.0"), country=""))
    es.append(entry("2027-01-20T12:00:00Z", src("rattle_tar", "0.2.0"), country="QZ"))
    build(out / "many.db", es, as_of="2027-01-25T23:00:00Z")

    # newmodule: downloads for a module the registry does not list
    # (brand_new, 2), and one for a version that is not published
    # (rattle_gzip 0.0.9, counted in the total but with no table row).
    build(out / "newmodule.db", [
        entry("2026-12-28T10:00:00Z", src("brand_new", "0.1.0")),
        entry("2026-12-28T10:00:01Z", src("brand_new", "0.1.0")),
        entry("2026-12-28T10:00:02Z", src("rattle_gzip", "0.0.9")),
        entry("2026-12-28T10:00:03Z", src("rattle_gzip", "0.1.0")),
    ], as_of="2026-12-28T12:00:00Z")

    # ipv6: not exported, so the ip column is filled. Exclusions:
    #   2001:db8:1::/48 (droplet, by hand), 192.0.2.0/24 (by hand, matched by
    #   an IPv4-mapped IPv6 address too).
    #   rattle_crypto counted: 2001:db8:2::5 (FR), 2001:db8:3::9 (JP) = 2
    #   excluded: 2001:db8:1::1, ::ffff:192.0.2.9 = 2
    build(out / "ipv6.db", [
        entry("2026-12-25T10:00:00Z", src("rattle_crypto", "0.3.0"), ip="2001:db8:2::5", country="FR"),
        entry("2026-12-25T10:00:01Z", src("rattle_crypto", "0.3.0"), ip="2001:db8:3::9", country="JP"),
        entry("2026-12-25T10:00:02Z", src("rattle_crypto", "0.3.0"), ip="2001:db8:1::1", country="US"),
        entry("2026-12-25T10:00:03Z", src("rattle_crypto", "0.3.0"), ip="::ffff:192.0.2.9", country="US"),
    ], as_of="2026-12-25T12:00:00Z", export=False, extra=[
        ("cidr", "2001:db8:1::/48", "own machine: build droplet (fixture)"),
        ("cidr", "192.0.2.0/24", "own machine: this box (fixture)"),
    ])

    # wal: a WAL-mode database whose -wal still holds frames. The renderer
    # must refuse it rather than read a stale main file.
    wal = out / "wal.db"
    keep = sqlite3.connect(str(wal))
    keep.execute("PRAGMA journal_mode=WAL")
    keep.execute("PRAGMA wal_autocheckpoint=0")
    keep.executescript(stats.SCHEMA)
    keep.execute("INSERT INTO ingest_state VALUES ('as_of', '2026-12-25T00:00:00Z')")
    keep.commit()
    # Copy the pair while the connection is open, so the -wal keeps its frames.
    Path(str(out / "wal-frames.db")).write_bytes(wal.read_bytes())
    Path(str(out / "wal-frames.db") + "-wal").write_bytes(Path(str(wal) + "-wal").read_bytes())
    keep.close()
    for p in (wal, Path(str(wal) + "-wal"), Path(str(wal) + "-shm")):
        if p.exists():
            p.unlink()

    # mixed: which versions are mirrors, version by version.
    #   fx_moved: 1.0.0 is a mirror, 1.1.0 the author's release (2 and 1 downloads)
    #   fx_back: the other way round
    #   fx_pins: both are mirrors, each with a pin of its own
    #   fx_text: both are mirrors, with one pin (1 download)
    #   fx_own: both are the author's
    both = ["1.0.0", "1.1.0"]
    registry(out / "mixed", {
        "fx_moved": ({"mirror": True, "mirror_pin": {"1.0.0": "pin of fx_moved"}}, both),
        "fx_back": ({"mirror": True, "mirror_pin": {"1.1.0": "pin of fx_back"}}, both),
        "fx_pins": ({"mirror": True, "mirror_pin": {"1.0.0": "first pin", "1.1.0": "second pin"}}, both),
        "fx_text": ({"mirror": True, "mirror_pin": "pin of fx_text"}, both),
        "fx_own": ({}, both),
    })
    # Proof runs: two rows that the pages show (fx_own), and three that they don't: a result about other bytes, a
    # failed build, and one whose run is somewhere else.
    good = {"result": "proved", "integrity": "sha256-" + "A" * 43 + "=", "compiler": "3237c1496bb7" + "0" * 28,
            "date": "2026-12-30", "run": "https://github.com/papaonlegs/rattle-registry/actions/runs/7",
            "assumptions": [], "dependency_assumptions": {}, "targets": 3, "unproved_targets": 0,
            "partly_proved_targets": 0, "contracts": 2, "marks": []}
    less = dict(good, assumptions=["unsafe"], dependency_assumptions={"dep@0.1.0": ["dialect"]}, unproved_targets=1, partly_proved_targets=1,
                left_out={"//benchmarks:a": "benchmarks or conformance folder", "//sim:<x>": "needs a development-only module"})
    (out / "mixed" / "site" / "proofs.json").write_text(json.dumps({"results": {
        "fx_own": {"1.0.0": less, "1.1.0": dict(good, result="builds")},
        "fx_moved": {"1.0.0": dict(good, integrity="sha256-" + "B" * 43 + "="),
                     "1.1.0": dict(good, result="not-with-this-compiler")},
        "fx_back": {"1.0.0": dict(good, run="https://example.invalid/run")},
    }}))
    build(out / "mixed.db", [
        entry("2026-12-28T10:00:00Z", src("fx_moved", "1.0.0")),
        entry("2026-12-28T10:00:01Z", src("fx_moved", "1.0.0")),
        entry("2026-12-28T10:00:02Z", src("fx_moved", "1.1.0")),
        entry("2026-12-28T10:00:03Z", src("fx_text", "1.0.0")),
    ], as_of="2026-12-28T12:00:00Z")

    # not a database at all
    (out / "garbage.db").write_bytes(b"this is not SQLite\n" * 40)


if __name__ == "__main__":
    main(Path(sys.argv[1]))
