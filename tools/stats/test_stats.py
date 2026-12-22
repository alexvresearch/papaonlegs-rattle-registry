"""Tests for tools/stats/stats.py, offline.

    python3 -m unittest discover -s tools/stats -v

The recorded entries in testdata/entries.json are real hosting-log entries
with every client address replaced by one from the documentation ranges; the
first test checks that stays true.
"""

import datetime as dt
import ipaddress
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import stats

HERE = Path(__file__).resolve().parent
RECORDED = json.loads((HERE / "testdata" / "entries.json").read_text())["entries"]
DOC_RANGES = [ipaddress.ip_network(n) for n in
              ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
NOW = dt.datetime(2026, 12, 22, 12, 0, tzinfo=dt.timezone.utc)
DROPLET = "192.0.2.1"  # stands for the build droplet in the recording


def entry(n, path, *, ip="198.51.100.1", ua="Bazel/release 9.4.0", status=200, method="GET",
          ts="2026-12-22T10:00:00Z", country="GB", host="rattle.onle.gs"):
    return {
        "insertId": f"t-{n}",
        "timestamp": ts,
        "httpRequest": {"requestMethod": method, "requestUrl": f"https://{host}{path}",
                        "status": status, "userAgent": ua, "remoteIp": ip},
        "jsonPayload": {"remoteIpCountry": country, "remoteIpCity": "?", "hostname": host},
    }


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "stats.db"
        self.db = stats.connect(self.path)

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def run_ingest(self, entries, *, now=NOW, github=None, own=(), retain=365):
        return stats.ingest(self.db, entries, now=now, retain_ip_days=retain, github_meta=github,
                            own_ips=list(own), own_label="test box", cursor_to=None)

    def reasons(self):
        return dict(self.db.execute("SELECT insert_id, excluded_reason FROM requests").fetchall())


class Fixture(unittest.TestCase):
    def test_recorded_addresses_are_documentation_addresses(self):
        for e in RECORDED:
            ip = ipaddress.ip_address(e["httpRequest"]["remoteIp"])
            self.assertTrue(any(ip in n for n in DOC_RANGES), f"{ip} is not a documentation address")

    def test_fixture_tree_has_no_real_addresses(self):
        # The same check over every fixture file, for IPv4 dotted quads.
        import re
        for f in (HERE / "testdata").glob("*.json"):
            for quad in re.findall(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", f.read_text()):
                ip = ipaddress.ip_address(quad)
                self.assertTrue(any(ip in n for n in DOC_RANGES), f"{f.name}: {quad}")


class Classify(unittest.TestCase):
    def test_paths(self):
        cases = {
            "/modules/rattle_crypto/0.3.0/source.json": ("source", "rattle_crypto", "0.3.0"),
            "/modules/rattle_crypto/0.3.0/MODULE.bazel": ("module_file", "rattle_crypto", "0.3.0"),
            "/modules/rules_cc/0.0.13/MODULE.bazel": ("module_file", "rules_cc", "0.0.13"),
            "/modules/re2/2024-07-02.bcr.1/MODULE.bazel": ("module_file", "re2", "2024-07-02.bcr.1"),
            "/modules/rattle_crypto/metadata.json": ("metadata", "rattle_crypto", None),
            "/bazel_registry.json": ("registry", None, None),
            "/__/hosting/verification": ("verification", None, None),
            "/m/rattle_crypto/": ("page", "rattle_crypto", None),
            "/": ("page", None, None),
            "/sort/name/": ("page", None, None),
            "/styles.css": ("asset", None, None),
            "/install.sh": ("install", None, None),
            "/robots.txt": ("other", None, None),
            "/modules/a/b/c/source.json": ("other", None, None),
            "/modules/../source.json": ("other", None, None),
        }
        for path, want in cases.items():
            self.assertEqual(stats.classify_path(path), want, path)

    def test_recorded_entry(self):
        src = [e for e in RECORDED if e["httpRequest"]["requestUrl"].endswith("/source.json")][0]
        row = stats.row_from_entry(src)
        self.assertEqual(row["kind"], "source")
        self.assertEqual((row["module"], row["version"]), ("rattle_crypto", "0.3.0"))
        self.assertEqual(row["host"], "rattle.onle.gs")
        self.assertEqual(row["method"], "GET")
        self.assertEqual(row["status"], 200)
        self.assertEqual(row["ua"], "Bazel/release 9.4.0")
        self.assertEqual(row["ip"], DROPLET)
        self.assertEqual(row["country"], "US")
        self.assertTrue(row["ts"].startswith("2026-12-22T08:51:"))

    def test_timestamps(self):
        self.assertEqual(stats.format_ts(stats.parse_ts("2026-12-22T08:37:23Z")), "2026-12-22T08:37:23.000000Z")
        self.assertEqual(stats.format_ts(stats.parse_ts("2026-12-22T09:01:31.521395797Z")),
                         "2026-12-22T09:01:31.521395Z")
        with self.assertRaises(ValueError):
            stats.parse_ts("2026-12-22 08:37:23")

    def test_not_a_request(self):
        self.assertIsNone(stats.row_from_entry({"insertId": "x", "timestamp": "2026-12-22T00:00:00Z"}))
        self.assertIsNone(stats.row_from_entry({"httpRequest": {}, "timestamp": "2026-12-22T00:00:00Z"}))


class Ingest(Base):
    def test_recorded_build(self):
        """One real consumer build: one counted download, of rattle_crypto 0.3.0."""
        self.run_ingest(RECORDED)
        s = stats.summarise(self.db)
        self.assertEqual(s["modules"], {"rattle_crypto": {
            "recent": 1, "total": 1, "versions": {"0.3.0": 1}, "top_country": "US", "countries": 1}})
        kinds = dict(self.db.execute("SELECT kind, COUNT(*) FROM requests GROUP BY kind").fetchall())
        self.assertEqual(kinds["source"], 1)
        self.assertEqual(kinds["metadata"], 1)
        self.assertEqual(kinds["registry"], 1)
        # The BCR modules Bazel asked us for first, and got 404s.
        self.assertGreater(kinds["module_file"], 5)

    def test_droplet_excluded(self):
        stats.own_ip_exclusion(self.db, DROPLET, "build droplet")
        self.run_ingest(RECORDED)
        self.assertEqual(stats.summarise(self.db)["modules"], {})
        n = self.db.execute("SELECT COUNT(*) FROM requests WHERE excluded_reason = 'own machine: build droplet'").fetchone()[0]
        self.assertEqual(n, sum(1 for e in RECORDED if e["httpRequest"]["remoteIp"] == DROPLET))

    def test_idempotent(self):
        first = self.run_ingest(RECORDED)
        second = self.run_ingest(RECORDED)
        self.assertEqual(first["new"], len(RECORDED))
        self.assertEqual(second["new"], 0)
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM requests").fetchone()[0], len(RECORDED))

    def test_logging_since_is_first_day_and_sticks(self):
        self.run_ingest([entry(1, "/", ts="2026-12-23T10:00:00Z")])
        self.run_ingest([entry(2, "/", ts="2026-12-22T10:00:00Z")])
        self.assertEqual(stats.state_get(self.db, "logging_since"), "2026-12-23")

    def test_journal_mode_is_delete(self):
        self.assertEqual(self.db.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        self.run_ingest(RECORDED)
        self.assertFalse(Path(str(self.path) + "-wal").exists())

    def test_cli_from_file(self):
        self.db.close()
        rc = stats.main(["--db", str(self.path), "ingest", "--from-file", str(HERE / "testdata" / "entries.json")])
        self.assertEqual(rc, 0)
        self.db = sqlite3.connect(str(self.path))
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM requests").fetchone()[0], len(RECORDED))


class Exclusions(Base):
    def test_builtin_rules(self):
        self.run_ingest([
            entry(1, "/__/hosting/verification", ua="Google-Firebase", ip="2001:db8::1"),
            entry(2, "/modules/a/1/source.json", ua="rattle-registry-ci/1"),
            entry(3, "/modules/a/1/source.json", ua="rattle-registry-stats/1"),
            entry(4, "/modules/a/1/source.json", ua="Bazel/release 9.4.0"),
            entry(5, "/modules/a/1/source.json", ua="not-rattle-registry-ci/1"),
        ])
        r = self.reasons()
        self.assertIn("Firebase", r["t-1"])
        self.assertIn("own tooling", r["t-2"])
        self.assertIn("own tooling", r["t-3"])
        self.assertIsNone(r["t-4"])
        self.assertIsNone(r["t-5"], "the UA glob is anchored: a UA merely containing ours is not ours")

    def test_github_actions_ranges(self):
        meta = {"actions": ["203.0.113.0/25", "2001:db8:aa::/48"]}
        self.run_ingest([
            entry(1, "/modules/a/1/source.json", ip="203.0.113.5"),
            entry(2, "/modules/a/1/source.json", ip="203.0.113.200"),
            entry(3, "/modules/a/1/source.json", ip="2001:db8:aa:1::9"),
        ], github=meta)
        r = self.reasons()
        self.assertEqual(r["t-1"], "GitHub Actions runner")
        self.assertIsNone(r["t-2"])
        self.assertEqual(r["t-3"], "GitHub Actions runner")

    def test_dropped_github_range_is_kept(self):
        self.run_ingest([entry(1, "/modules/a/1/source.json", ip="203.0.113.5")], github={"actions": ["203.0.113.0/25"]})
        self.run_ingest([], github={"actions": ["198.51.100.0/24"]})
        self.assertEqual(self.reasons()["t-1"], "GitHub Actions runner")
        n = self.db.execute("SELECT COUNT(*) FROM exclusions WHERE source = 'github-actions'").fetchone()[0]
        self.assertEqual(n, 2)

    def test_ipv4_mapped_ipv6(self):
        stats.add_exclusion(self.db, "cidr", "192.0.2.0/24", "box", "manual")
        self.run_ingest([entry(1, "/modules/a/1/source.json", ip="::ffff:192.0.2.9")])
        self.assertEqual(self.reasons()["t-1"], "box")

    def test_lowest_id_names_the_reason(self):
        stats.add_exclusion(self.db, "cidr", "198.51.100.7/32", "the droplet", "manual")
        self.run_ingest([entry(1, "/modules/a/1/source.json", ip="198.51.100.7")],
                        github={"actions": ["198.51.100.0/24"]})
        self.assertEqual(self.reasons()["t-1"], "the droplet")

    def test_rules_apply_retroactively(self):
        self.run_ingest([entry(1, "/modules/a/1/source.json", ip="198.51.100.9")])
        self.assertIsNone(self.reasons()["t-1"])
        stats.add_exclusion(self.db, "ua", "Bazel/*", "every Bazel", "manual")
        stats.reclassify(self.db)
        self.assertEqual(self.reasons()["t-1"], "every Bazel")
        self.db.execute("DELETE FROM exclusions WHERE pattern = 'Bazel/*'")
        stats.reclassify(self.db)
        self.assertIsNone(self.reasons()["t-1"], "removing a rule counts the rows again")

    def test_own_ip_detected_is_excluded(self):
        self.run_ingest([entry(1, "/modules/a/1/source.json", ip="2001:db8:5::1")], own=["2001:db8:5::1"])
        self.assertEqual(self.reasons()["t-1"], "own machine: test box")
        self.run_ingest([entry(2, "/modules/a/1/source.json", ip="2001:db8:5::2")])
        self.assertIsNone(self.reasons()["t-2"], "an own IP is a /128, not its neighbours")

    def test_bad_rule_is_ignored(self):
        self.db.execute("INSERT INTO exclusions (kind, pattern, reason, source, added) VALUES ('cidr', 'nonsense', 'x', 'manual', '2026-12-22')")
        self.run_ingest([entry(1, "/modules/a/1/source.json")])
        self.assertIsNone(self.reasons()["t-1"])


class Retention(Base):
    def test_old_ips_nulled_country_and_reason_kept(self):
        stats.add_exclusion(self.db, "cidr", "192.0.2.0/24", "box", "manual")
        old = "2025-12-01T00:00:00Z"
        self.run_ingest([
            entry(1, "/modules/a/1/source.json", ip="192.0.2.5", ts=old, country="FR"),
            entry(2, "/modules/a/1/source.json", ip="198.51.100.5", ts=old, country="DE"),
            entry(3, "/modules/a/1/source.json", ip="198.51.100.6", ts="2026-12-20T00:00:00Z"),
        ], retain=365)
        rows = {r[0]: r[1:] for r in self.db.execute("SELECT insert_id, ip, country, excluded_reason FROM requests")}
        self.assertEqual(rows["t-1"], (None, "FR", "box"))
        self.assertEqual(rows["t-2"], (None, "DE", None))
        self.assertEqual(rows["t-3"][0], "198.51.100.6")
        # Reclassifying later keeps the reason it can no longer check.
        stats.reclassify(self.db)
        self.assertEqual(self.reasons()["t-1"], "box")

    def test_nulled_ip_is_gone_from_the_file(self):
        self.run_ingest([entry(1, "/", ip="198.51.100.123", ts="2025-01-01T00:00:00Z")], retain=30)
        self.db.close()
        self.assertNotIn(b"198.51.100.123", self.path.read_bytes())
        self.db = sqlite3.connect(str(self.path))


class Export(Base):
    def test_site_copy_has_no_addresses(self):
        stats.own_ip_exclusion(self.db, DROPLET, "build droplet")
        self.run_ingest(RECORDED + [entry(99, "/modules/a/1/source.json", ip="2001:db8:77::1")])
        out = Path(self.tmp.name) / "site.db"
        stats.export_site(self.db, out)
        data = out.read_bytes()
        for e in RECORDED:
            self.assertNotIn(e["httpRequest"]["remoteIp"].encode(), data)
        self.assertNotIn(b"2001:db8:77::1", data)
        self.assertNotIn(b"Bazel/release", data, "user agents stay behind too")
        site = sqlite3.connect(str(out))
        self.assertEqual(site.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        self.assertEqual(site.execute("SELECT COUNT(*) FROM requests WHERE ip IS NOT NULL").fetchone()[0], 0)
        self.assertEqual(site.execute("SELECT COUNT(*) FROM exclusions WHERE source != 'builtin'").fetchone()[0], 0)
        self.assertEqual(site.execute("SELECT COUNT(*) FROM requests").fetchone()[0], len(RECORDED) + 1)
        keys = {k for (k,) in site.execute("SELECT key FROM ingest_state")}
        self.assertEqual(keys, {"as_of", "logging_since"})
        # The same answers from the copy as from the original.
        self.assertEqual(stats.summarise(site)["modules"], stats.summarise(self.db)["modules"])


class Modes(unittest.TestCase):
    """The database holds raw IPs: it and its directory are owner-only, even
    under a permissive umask, and so is the export."""

    def test_new_database_and_directory_are_private(self):
        import os
        import stat
        old = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "fresh" / "stats.db"
                db = stats.connect(path)
                stats.ingest(db, RECORDED, now=NOW, retain_ip_days=365, github_meta=None,
                             own_ips=[], own_label="", cursor_to=None)
                self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                out = Path(tmp) / "site.db"
                stats.export_site(db, out)
                self.assertEqual(stat.S_IMODE(out.stat().st_mode), 0o600)
                db.close()
        finally:
            os.umask(old)

    def test_existing_loose_database_is_tightened(self):
        import os
        import stat
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "stats.db"
            path.touch()
            os.chmod(path, 0o644)
            stats.connect(path).close()
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_cli_sets_umask(self):
        import os
        old = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                stats.main(["--db", str(Path(tmp) / "s.db"), "reclassify"])
                self.assertEqual(os.umask(0o022), 0o077)
        finally:
            os.umask(old)


class Summary(Base):
    def test_window_and_top_country(self):
        es = []
        n = 0
        for day, country in [("2026-11-22", "US"), ("2026-11-23", "US"), ("2026-12-22", "GB"),
                             ("2026-12-21", "GB"), ("2026-12-01", "FR"), ("2026-12-01", "")]:
            n += 1
            es.append(entry(n, "/modules/a/1.0/source.json", ts=f"{day}T10:00:00Z", country=country))
        self.run_ingest(es)
        a = stats.summarise(self.db)["modules"]["a"]
        # As of 22 Dec the window is 23 Nov .. 22 Dec.
        self.assertEqual(a["total"], 6)
        self.assertEqual(a["recent"], 5)
        self.assertEqual(a["countries"], 3)
        self.assertEqual(a["top_country"], "GB", "GB and US tie at 2; GB sorts first")


if __name__ == "__main__":
    unittest.main()
