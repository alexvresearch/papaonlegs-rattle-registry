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


def row(version, downloads, *, mark="", caps=CAPS):
    return (f'<tr><td><code>{version}</code>{mark}</td><td><a href="https://example.invalid/a.tar.gz">download</a></td>'
            f'{caps}<td class="num">{downloads}</td><td><span class="integrity">sha256-x</span></td></tr>\n')


class CheckRender(Base):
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
        self.write("m/fx_b/index.html", row("1.0.0", 0))

    def catalog(self, modules):
        (self.root / "site").mkdir(exist_ok=True)
        (self.root / "site" / "catalog.json").write_text(json.dumps({"modules": modules}))

    def write(self, path, text):
        p = self.public / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)

    def fx_a(self, rows):
        self.write("m/fx_a/index.html", '<div id="stat-country"><dt>Top country</dt><dd>United Kingdom (GB)'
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
