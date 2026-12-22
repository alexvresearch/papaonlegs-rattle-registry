#!/usr/bin/env python3
"""Compare a rendered site with the stats database it was rendered from.

    python3 tools/stats/check_render.py --db site.db --root . public/

The renderer (Rattle, tools/render) counts downloads itself from the rows; this
counts them again in SQL (stats.summarise) and checks that every number on the
pages agrees: each index row's 30-day and all-time counts, the order of the
rows, and each module page's top country, country count and per-version
downloads. Exits 1 on any disagreement.
"""

import argparse
import html
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stats  # noqa: E402
from countries import COUNTRIES  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("public", type=Path)
    a = p.parse_args()

    db = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    names = sorted(d.name for d in (a.root / "modules").iterdir() if d.is_dir())
    want = stats.summarise(db, names)["modules"]
    bad = 0
    checks = 0

    def check(ok, what):
        nonlocal bad, checks
        checks += 1
        if not ok:
            bad += 1
            print(f"  FAIL {what}")

    index = (a.public / "index.html").read_text()
    rows = re.findall(r'<li class="module" data-name="([^"]+)"[^>]*?data-downloads-30d="(\d+)" data-downloads="(\d+)"', index)
    check(len(rows) == len(names), f"index lists {len(rows)} rows with counts, registry has {len(names)} modules")
    for name, recent, total in rows:
        w = want.get(name, {"recent": 0, "total": 0})
        check(int(recent) == w["recent"], f"{name}: 30-day {recent} on the page, {w['recent']} in SQL")
        check(int(total) == w["total"], f"{name}: all-time {total} on the page, {w['total']} in SQL")
    expect_order = sorted(names, key=lambda n: (-(want.get(n, {}).get("total", 0) > 0),
                                               -want.get(n, {}).get("recent", 0),
                                               -want.get(n, {}).get("total", 0), n))
    check([r[0] for r in rows] == expect_order, "index order is downloads, then all-time, then name")
    check("excluding the registry&rsquo;s own CI, builds and tests" in index, "index states the exclusion")

    for name in names:
        page = (a.public / "m" / name / "index.html").read_text()
        w = want.get(name, {"total": 0, "recent": 0, "versions": {}, "top_country": None, "countries": 0})
        if w["top_country"]:
            m = re.search(r'<div id="stat-country"><dt>Top country</dt><dd>(.*?)<span class="tile-sub">from (\d+) countr', page)
            check(m is not None, f"{name}: page shows a top country")
            if m:
                label = html.unescape(m.group(1))
                code = w["top_country"]
                expect = f"{COUNTRIES[code]} ({code})" if code in COUNTRIES else code
                check(label == expect, f"{name}: top country {label!r} on the page, {expect!r} in SQL")
                check(int(m.group(2)) == w["countries"], f"{name}: {m.group(2)} countries on the page, {w['countries']} in SQL")
        else:
            check('id="stat-country"' not in page, f"{name}: no top country shown when there is none")
        for version, n in re.findall(r"<tr><td><code>([^<]+)</code></td><td><a [^>]*>download</a></td>(?:<td class=\"caps\">.*?</td>)?<td class=\"num\">(\d+)</td>", page):
            check(int(n) == w["versions"].get(version, 0), f"{name} {version}: {n} on the page, {w['versions'].get(version, 0)} in SQL")

    print(f"check_render: {checks - bad} of {checks} checks agree")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
