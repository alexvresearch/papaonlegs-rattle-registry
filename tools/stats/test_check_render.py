"""Tests for tools/stats/check_render.py, offline: it must notice a wrong page.

    python3 -m unittest discover -s tools/stats -v

One module has a mirrored version and a release of its author's, so its version
table marks the first; the other is a mirror in every version, which its page
says once, and was never downloaded. The pages here are the least that
check_render.py reads. tools/render/tests/site_fixtures.sh runs it over the
generator's own.
"""

import json
import subprocess
import sys
from pathlib import Path

from test_stats import Base, entry

MARK = ' <span class="pill mirror">mirrored</span>'
CAPS = '<td class="caps"><span class="cap">unsafe</span></td>'


def tiles(recent, total):
    return (f'<div id="stat-30d"><dt>Last 30 days</dt><dd>{recent}</dd></div>'
            f'<div id="stat-total"><dt>Since 22 Dec 2026</dt><dd>{total}</dd></div>\n')


def row(version, downloads, *, mark="", caps=CAPS):
    return (f'<tr><td><code>{version}</code>{mark}</td><td><a href="https://example.invalid/a.tar.gz">download</a></td>'
            f'{caps}<td class="num">{downloads}</td><td><span class="integrity">sha256-x</span></td></tr>\n')


class Pages(Base):
    """A made-up registry with two modules, its database and the pages for it."""

    def setUp(self):
        super().setUp()
        self.run_ingest([entry(n, f"/modules/fx_a/{v}/source.json") for n, v in enumerate(["0.1.0", "0.1.0", "0.2.0"])])
        self.root = Path(self.tmp.name) / "root"
        self.public = Path(self.tmp.name) / "public"
        for name, versions in (("fx_a", ["0.1.0", "0.2.0"]), ("fx_b", ["1.0.0"])):
            d = self.root / "modules" / name
            d.mkdir(parents=True)
            (d / "metadata.json").write_text(json.dumps({"versions": versions}))
        self.catalog({"fx_a": {"mirror": True, "mirror_pin": {"0.1.0": "a commit"}},
                      "fx_b": {"mirror": True, "mirror_pin": "a commit"}})
        self.write("index.html", '<li class="module" data-name="fx_a" data-downloads-30d="3" data-downloads="3">\n'
                                 '<li class="module" data-name="fx_b" data-downloads-30d="0" data-downloads="0">\n'
                                 "excluding the registry&rsquo;s own CI, builds and tests")
        self.fx_a(row("0.2.0", 1) + row("0.1.0", 2, mark=MARK))
        self.write("m/fx_b/index.html", tiles(0, 0) + row("1.0.0", 0))
        self.daily(3)

    def daily(self, total, per_library=3):
        libraries = {"fx_a": {"last_30_days": 3, "all_time": 3}, "fx_b": {"last_30_days": 0, "all_time": 0}}
        days = [{"date": "2026-12-22", "downloads": total, "libraries": {"fx_a": per_library}}]
        self.write("downloads.json", json.dumps({"since": "2026-12-22", "until": "2026-12-22", "days": days,
                                                 "libraries": libraries}))
        self.write("downloads/index.html",
                   f'<tr class="day"><td>2026-12-22</td><td class="num">{total}</td>\n'
                   + "".join(f'<tr class="library"><td><a href="/m/{n}/">{n}</a></td><td class="num">{w["last_30_days"]}</td>'
                             f'<td class="num">{w["all_time"]}</td>\n' for n, w in libraries.items()))

    def catalog(self, modules):
        (self.root / "site").mkdir(exist_ok=True)
        (self.root / "site" / "catalog.json").write_text(json.dumps({"modules": modules}))

    def write(self, path, text):
        p = self.public / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def fx_a(self, rows, recent=3, total=3):
        self.write("m/fx_a/index.html", tiles(recent, total) + '<div id="stat-country"><dt>Top country</dt><dd>United Kingdom (GB)'
                                        '<span class="tile-sub">from 1 country</span></dd></div>\n' + rows)

    def check(self):
        r = subprocess.run([sys.executable, str(Path(__file__).resolve().parent / "check_render.py"), "--db", str(self.path),
                            "--root", str(self.root), str(self.public)], capture_output=True, text=True)
        return r.returncode, r.stdout + r.stderr

    def agrees(self):
        code, out = self.check()
        self.assertEqual(code, 0, out)

    def disagrees(self, line):
        code, out = self.check()
        self.assertEqual(code, 1, out)
        self.assertIn(line, out)


class CheckRender(Pages):
    def test_a_wrong_tile(self):
        for recent, total, tile in ((4, 3, "stat-30d says 4"), (3, 4, "stat-total says 4")):
            with self.subTest(tile):
                self.fx_a(row("0.2.0", 1) + row("0.1.0", 2, mark=MARK), recent=recent, total=total)
                self.disagrees(f"FAIL fx_a: the tile {tile}, 3 in SQL")

    def test_a_wrong_day(self):
        self.daily(4)
        self.disagrees("FAIL downloads.json: 2026-12-22 is (4, {'fx_a': 3}), (3, {'fx_a': 3}) in SQL")

    def test_a_wrong_library_on_a_day(self):
        self.daily(3, per_library=2)
        self.disagrees("FAIL downloads.json: 2026-12-22 is (3, {'fx_a': 2})")

    def test_a_page_that_differs_from_the_json(self):
        p = self.public / "downloads/index.html"
        p.write_text(p.read_text().replace('<td class="num">3</td>\n', '<td class="num">7</td>\n', 1))
        self.disagrees("FAIL downloads page: the days of downloads.json")

    def test_mixed_version_types(self):
        (self.root / "modules/fx_a/metadata.json").write_text(json.dumps({"versions": ["0.1.0", None]}))
        self.disagrees("FAIL fx_a: metadata.json needs a versions array of strings")

    def test_malformed_entry(self):
        self.catalog({"fx_a": None})
        self.disagrees("FAIL fx_a: the catalogue entry must be an object")

    def test_right_pages_agree(self):
        self.agrees()

    def test_a_table_without_capabilities_agrees(self):
        self.fx_a(row("0.2.0", 1, caps="") + row("0.1.0", 2, mark=MARK, caps=""))
        self.agrees()

    def test_wrong_count_on_a_marked_row(self):
        self.fx_a(row("0.2.0", 1) + row("0.1.0", 7, mark=MARK))
        self.disagrees("FAIL fx_a 0.1.0: 7 on the page, 2 in SQL")

    def test_wrong_count_on_a_plain_row(self):
        self.fx_a(row("0.2.0", 7) + row("0.1.0", 2, mark=MARK))
        self.disagrees("FAIL fx_a 0.2.0: 7 on the page, 1 in SQL")

    def test_a_dash_for_a_downloaded_version(self):
        self.fx_a(row("0.2.0", 1) + row("0.1.0", "&ndash;", mark=MARK))
        self.disagrees("FAIL fx_a: the page's version table has ['0.2.0'], the registry lists ['0.1.0', '0.2.0']")

    def test_a_dash_for_no_downloads(self):
        self.write("m/fx_b/index.html", row("1.0.0", "&ndash;"))
        self.disagrees("FAIL fx_b: the page's version table has [], the registry lists ['1.0.0']")

    def test_a_mirror_without_its_mark(self):
        self.fx_a(row("0.2.0", 1) + row("0.1.0", 2))
        self.disagrees("FAIL fx_a: the page marks [] as mirrored, the catalogue says ['0.1.0']")

    def test_a_mark_on_the_authors_release(self):
        self.fx_a(row("0.2.0", 1, mark=MARK) + row("0.1.0", 2, mark=MARK))
        self.disagrees("FAIL fx_a: the page marks ['0.1.0', '0.2.0'] as mirrored, the catalogue says ['0.1.0']")

    def test_a_mark_where_every_version_is_a_mirror(self):
        self.write("m/fx_b/index.html", row("1.0.0", 0, mark=MARK))
        self.disagrees("FAIL fx_b: the page marks ['1.0.0'] as mirrored, the catalogue says []")

    def test_a_pin_for_every_version_marks_none(self):
        self.catalog({"fx_a": {"mirror": True, "mirror_pin": {"0.1.0": "a commit", "0.2.0": "another"}}})
        self.disagrees("FAIL fx_a: the page marks ['0.1.0'] as mirrored, the catalogue says []")
        self.fx_a(row("0.2.0", 1) + row("0.1.0", 2))
        self.agrees()

    def test_a_module_the_catalogue_leaves_out(self):
        self.catalog({"fx_a": {"mirror": True, "mirror_pin": {"0.1.0": "a commit"}}})
        self.agrees()

    def test_missing_row(self):
        self.fx_a(row("0.2.0", 1))
        self.disagrees("FAIL fx_a: the page's version table has ['0.2.0'], the registry lists ['0.1.0', '0.2.0']")

    def test_a_row_it_cannot_read(self):
        self.fx_a(row("0.2.0", 1) + row("0.1.0", 2, mark=" <b>new</b>"))
        self.disagrees("FAIL fx_a: the page's version table has ['0.2.0'], the registry lists ['0.1.0', '0.2.0']")

    def test_a_row_too_many(self):
        self.write("m/fx_b/index.html", row("1.1.0", 0) + row("1.0.0", 0))
        self.disagrees("FAIL fx_b: the page's version table has ['1.1.0', '1.0.0'], the registry lists ['1.0.0']")


class ProofRuns(Pages):
    """The rows about proof runs, and the served proofs.json."""

    def setUp(self):
        super().setUp()
        run = "https://github.com/papaonlegs/rattle-registry/actions/runs/7"
        good = {"result": "proved", "integrity": "sha256-x", "compiler": "3237c1496bb7" + "0" * 28,
                "date": "2026-12-30", "run": run, "assumptions": [], "dependency_assumptions": {}}
        self.results = json.dumps({"results": {"fx_a": {"0.2.0": good, "0.1.0": dict(good, integrity="sha256-y")}}})
        for version in ("0.1.0", "0.2.0"):
            d = self.root / "modules" / "fx_a" / version
            d.mkdir()
            (d / "source.json").write_text(json.dumps({"integrity": "sha256-x"}))
        (self.root / "site" / "proofs.json").write_text(self.results)
        self.write("proofs.json", self.results)
        self.line = ('      <tr class="proof-run"><td colspan="5">Proof run of 2026-12-30 with compiler <code>3237c1496bb7</code>: '
                     f'it builds with its proofs, and they check. <a href="{run}">The run</a> &middot; <a href="https://github.com/'
                     'papaonlegs/rattle-registry/blob/main/TRUST.md#proof-results-anybody-can-check">how to run it yourself</a>'
                     '</td></tr>\n')
        self.note = '<a href="/proofs.json">proofs.json</a>\n'

    def pages(self, new="", old="", note=None):
        self.fx_a(row("0.2.0", 1) + new + row("0.1.0", 2, mark=MARK) + old + (self.note if note is None else note))

    def test_the_row_stands_under_its_version(self):
        self.pages(new=self.line)
        self.agrees()

    def test_a_row_that_is_missing(self):
        self.pages(note="")
        self.disagrees("FAIL fx_a: the page shows proof runs for [], proofs.json has ['0.2.0']")

    def test_a_row_under_a_version_whose_result_is_about_other_bytes(self):
        self.pages(new=self.line, old=self.line)
        self.disagrees("FAIL fx_a: the page shows proof runs for ['0.1.0', '0.2.0'], proofs.json has ['0.2.0']")

    NOT_IT = "FAIL fx_a 0.2.0: the row is not what proofs.json says"

    def test_a_row_that_says_something_else(self):
        for old, new in (("they check.", "there is nothing proved."), ("runs/7", "runs/8"), ("2026-12-30", "2026-12-31"),
                         ("3237c1496bb7", "000000000000"), ("they check.", "they check. All of it is safe.")):
            with self.subTest(new):
                self.pages(new=self.line.replace(old, new))
                self.disagrees(self.NOT_IT)

    def less(self, row_text, **left):
        """The pages with a row that says `row_text` for a run of 0.2.0 that left out `left`."""
        data = json.loads(self.results)
        data["results"]["fx_a"]["0.2.0"].update(left)
        self.results = json.dumps(data)
        (self.root / "site" / "proofs.json").write_text(self.results)
        self.write("proofs.json", self.results)
        self.pages(new=self.line.replace("it builds with its proofs, and they check.", row_text))

    LEFT = {"targets": 3, "unproved_targets": 1, "partly_proved_targets": 1, "assumptions": ["unsafe", "hatch-ffi"],
            "dependency_assumptions": {"dep@0.1.0": ["dialect"], "quiet@1.0.0": []},
            "left_out": {"//benchmarks:a": "benchmarks or conformance folder", "//benchmarks:b": "benchmarks or conformance folder",
                         "//benchmarks:c": "benchmarks or conformance folder", "//conformance:d": "benchmarks or conformance folder",
                         "//sim:<x>": "needs a development-only module"}}
    SAYS = ("it builds. Without proofs: 1 of 3 targets. The proofs of the rest check. Parts are left unproved. "
            "Left out of the run, as benchmarks or conformance: <code>//benchmarks:a</code>, <code>//benchmarks:b</code>, "
            "<code>//benchmarks:c</code> and 1 more. Left out of the run, for needing a development-only module: "
            "<code>//sim:&lt;x&gt;</code>. "
            "Taken on trust: unsafe code, foreign code. Taken on trust in <code>dep@0.1.0</code>: the Rust dialect "
            "(which carries no proofs).")

    def test_all_that_was_left_out_is_said(self):
        self.less(self.SAYS, **self.LEFT)
        self.agrees()

    def test_a_row_that_leaves_something_out(self):
        for gone in ("Without proofs: 1 of 3 targets. ", "Parts are left unproved. ",
                     "Taken on trust: unsafe code, foreign code. ", ", foreign code", " and 1 more",
                     " Left out of the run, for needing a development-only module: <code>//sim:&lt;x&gt;</code>.",
                     " Taken on trust in <code>dep@0.1.0</code>: the Rust dialect (which carries no proofs)."):
            with self.subTest(gone):
                self.assertIn(gone, self.SAYS)
                self.less(self.SAYS.replace(gone, ""), **self.LEFT)
                self.disagrees(self.NOT_IT)

    def test_a_row_that_says_another_number_or_another_dependency(self):
        for old, new in (("1 of 3", "1 of 4"), ("dep@0.1.0", "dep@0.2.0")):
            with self.subTest(new):
                self.less(self.SAYS.replace(old, new), **self.LEFT)
                self.disagrees(self.NOT_IT)

    def test_a_row_that_calls_it_all_proved_where_a_target_was_not(self):
        self.less("it builds with its proofs, and they check.", targets=3, unproved_targets=1)
        self.disagrees(self.NOT_IT)

    def test_a_field_that_nobody_compares(self):
        self.less("it builds with its proofs, and they check.", warnings=2)
        self.disagrees("FAIL proofs.json fx_a 0.2.0: nobody compares the fields ['warnings']")

    def test_a_served_file_that_is_not_the_registry_s(self):
        self.pages(new=self.line)
        self.write("proofs.json", self.results + " ")
        self.disagrees("FAIL proofs.json is served as it is")
