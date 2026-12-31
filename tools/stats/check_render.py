#!/usr/bin/env python3
"""Compare a rendered site with the stats database it was rendered from.

    python3 tools/stats/check_render.py --db site.db --root . public/

The renderer (Rattle, tools/render) counts downloads itself from the rows; this
counts them again in SQL (stats.summarise) and checks that every number on the
pages agrees: each index row's 30-day and all-time counts, the order of the
rows, and each module page's top country, country count and per-version
downloads, with a row for every version the registry lists. The rows marked as
mirrored are compared with the catalogue's mirror_pin, the rows about proof
runs with site/proofs.json, and the served proofs.json with that file. Exits 1
on any disagreement.
"""

import argparse
import datetime as dt
import html
import json
import re
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import stats  # noqa: E402
from countries import COUNTRIES  # noqa: E402


# A row of the version table, yanked or not: the version, its mark if it is one of
# the mirrors beside the author's own releases, and its download count. A page made without
# a database has a dash there; one made from a database has a number, 0 included.
VERSION_ROW = (r'<tr(?: class="yanked")?><td>(?:<s>)?<code>([^<]+)</code>(?:</s>)?( <span class="pill mirror">mirrored</span>)?'
               r'(?: <span class="pill yanked">yanked</span>)?</td><td>(?:<a [^>]*>download</a>|&ndash;)</td>'
               r'(?:<td class="caps">.*?</td>)?<td class="num">(\d+)</td>')


RUNS = "https://github.com/papaonlegs/rattle-registry/actions/runs/"


# What a row calls each kind of assumption, as tools/render/src/proofs.rt has it.
TRUSTED = {"unsafe": "unsafe code", "dialect": "the Rust dialect (which carries no proofs)", "hatch-axiom": "axioms",
           "hatch-axioms": "axioms", "hatch-ffi": "foreign code", "hatch-logic": "a logic other than the usual one",
           "hatch-proved-false": "targets with proofs switched off", "hatch-unproved": "parts marked unproved"}


def said(entry):
    """The sentences a row has to have about what a run left out or took on trust, and no others of their kind."""
    proved = entry["result"] == "proved"
    unproved = entry.get("unproved_targets", 0) if proved else 0
    out = [f"Without proofs: {unproved} of {entry.get('targets', 0)} targets."] if unproved else []
    if proved and entry.get("partly_proved_targets", 0):
        out.append("Parts are left unproved.")
    of = [("", entry.get("assumptions"))]
    of += [(f" in {name}", kinds) for name, kinds in entry.get("dependency_assumptions", {}).items()]
    for where, kinds in of:
        if kinds:
            words = ", ".join(dict.fromkeys(TRUSTED.get(k, k) for k in kinds))
            out.append(f"Taken on trust{where}: {words}.")
    return out


def says(row):
    """The sentences of those kinds that a row does have."""
    text = html.unescape(re.sub(r"<[^>]+>", "", row))
    return re.findall(r"Without proofs: \d+ of \d+ targets\.|Parts are left unproved\."
                      r"|Taken on trust(?: in [^ ]+)?: (?:[^.(]|\([^)]*\))*\.", text)


def shown_results(root, name, listed, results):
    """{version: entry} of site/proofs.json that a module page has to show."""
    out = {}
    for version in listed:
        entry = results.get(name, {}).get(version)
        if not entry or entry.get("result") not in ("proved", "builds"):
            continue
        source = json.loads((root / "modules" / name / version / "source.json").read_text())
        if (entry.get("integrity") == source.get("integrity") and str(entry.get("run")).startswith(RUNS)
                and entry.get("compiler") and entry.get("date")):
            out[version] = entry
    return out


def proof_rows(page):
    """{version: row} of the rows about a proof run, each under its version's row."""
    out, version = {}, None
    for line in page.splitlines():
        m = re.match(r'\s*<tr(?: class="yanked")?><td>(?:<s>)?<code>([^<]+)</code>', line)
        if m:
            version = html.unescape(m.group(1))
        elif line.strip().startswith('<tr class="proof-run">'):
            out[version if version not in out else f"{version} again"] = line
    return out


def marked_versions(entry, listed):
    """The versions whose rows say `mirrored`: those an object mirror_pin has a
    member for, or none if all of them are mirrors, which the page says once."""
    pin = entry.get("mirror_pin")
    mirrors = [v for v in listed if v in pin] if isinstance(pin, dict) else []
    return sorted(mirrors) if len(mirrors) < len(listed) else []


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--root", type=Path, required=True)
    p.add_argument("public", type=Path)
    a = p.parse_args()

    db = sqlite3.connect(f"file:{a.db}?mode=ro", uri=True)
    names = sorted(d.name for d in (a.root / "modules").iterdir() if d.is_dir())
    catalog = json.loads((a.root / "site" / "catalog.json").read_text())["modules"]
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

    proofs, served = a.root / "site" / "proofs.json", a.public / "proofs.json"
    results = json.loads(proofs.read_text())["results"] if proofs.is_file() else {}
    if proofs.is_file():
        check(served.is_file() and served.read_bytes() == proofs.read_bytes(), "proofs.json is served as it is")
    else:
        check(not served.exists(), "no proofs.json is served where the registry has none")

    # The daily numbers, as JSON and as a page, against SQL.
    per_day = {}
    for day, module, n in db.execute("SELECT substr(ts, 1, 10), module, COUNT(*) FROM downloads "
                                     "WHERE module IS NOT NULL GROUP BY 1, 2"):
        per_day.setdefault(day, {})[module] = n
    daily = json.loads((a.public / "downloads.json").read_text())
    got = {d["date"]: (d["downloads"], d["libraries"]) for d in daily["days"]}
    check(sorted(got, reverse=True) == [d["date"] for d in daily["days"]], "downloads.json: each day once, newest first")
    since, until = daily["since"], daily["until"]
    if since:
        span = (dt.date.fromisoformat(until) - dt.date.fromisoformat(since)).days + 1
        check(len(got) == span, f"downloads.json: {len(got)} days, {span} from {since} to {until}")
    for day in sorted(set(got) | set(per_day)):
        mine = per_day.get(day, {})
        expect = (sum(mine.values()), {m: n for m, n in mine.items() if m in names})
        check(got.get(day) == expect, f"downloads.json: {day} is {got.get(day)}, {expect} in SQL")
    for name, w in daily["libraries"].items():
        s = want.get(name, {"recent": 0, "total": 0})
        check((w["last_30_days"], w["all_time"]) == (s["recent"], s["total"]),
              f"downloads.json: {name} is {w}, {s['recent']} and {s['total']} in SQL")
    check(sorted(daily["libraries"]) == (names if since else []), "downloads.json: lists every library")
    page = (a.public / "downloads" / "index.html").read_text()
    shown = re.findall(r'<tr class="day"><td>([^<]+)</td><td class="num">(\d+)</td>', page)
    check(shown == [(d["date"], str(d["downloads"])) for d in daily["days"]], "downloads page: the days of downloads.json")
    rows = re.findall(r'<tr class="library"><td><a href="/m/([^/"]+)/">[^<]*</a></td>'
                      r'<td class="num">(\d+)</td><td class="num">(\d+)</td>', page)
    check({n: (int(r), int(t)) for n, r, t in rows}
          == {n: (w["last_30_days"], w["all_time"]) for n, w in daily["libraries"].items()},
          "downloads page: the libraries of downloads.json")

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
        counted = re.findall(VERSION_ROW, page)
        metadata = json.loads((a.root / "modules" / name / "metadata.json").read_text())
        listed = metadata.get("versions") if isinstance(metadata, dict) else None
        entry = catalog.get(name, {})
        if not isinstance(listed, list) or not all(isinstance(v, str) for v in listed):
            check(False, f"{name}: metadata.json needs a versions array of strings")
            continue
        if not isinstance(entry, dict):
            check(False, f"{name}: the catalogue entry must be an object")
            continue
        shown = [v for v, _, _ in counted]
        check(sorted(shown) == sorted(listed), f"{name}: the page's version table has {shown}, the registry lists {listed}")
        marked, mirrors = sorted(v for v, mark, _ in counted if mark), marked_versions(entry, listed)
        check(marked == mirrors, f"{name}: the page marks {marked} as mirrored, the catalogue says {mirrors}")
        yanked = metadata.get("yanked_versions")
        yanked = sorted(v for v in listed if isinstance(yanked, dict) and v in yanked)
        struck = sorted(re.findall(r'<tr class="yanked"><td><s><code>([^<]+)</code></s>', page))
        check(struck == yanked, f"{name}: the page strikes out {struck}, the registry has yanked {yanked}")
        for version, _, n in counted:
            check(int(n) == w["versions"].get(version, 0), f"{name} {version}: {n} on the page, {w['versions'].get(version, 0)} in SQL")
        want_runs, got_runs = shown_results(a.root, name, listed, results), proof_rows(page)
        check(sorted(got_runs) == sorted(want_runs),
              f"{name}: the page shows proof runs for {sorted(got_runs)}, proofs.json has {sorted(want_runs)}")
        check(("/proofs.json" in page) == bool(want_runs), f"{name}: the note about proof runs is there with them only")
        for version in sorted(set(want_runs) & set(got_runs)):
            row, e = got_runs[version], want_runs[version]
            facts = (f"Proof run of {html.escape(e['date'])} with compiler <code>{html.escape(e['compiler'][:12])}</code>",
                    f'href="{html.escape(e["run"])}"', "how to run it yourself")
            check(all(s in row for s in facts), f"{name} {version}: date, compiler, run and how to run it")
            check(("nothing proved" in row) == (e["result"] == "builds"), f"{name} {version}: says {e['result']}")
            check(sorted(says(row)) == sorted(said(e)),
                  f"{name} {version}: the row says {says(row)} was left out or taken on trust, proofs.json {said(e)}")
            whole = e["result"] == "proved" and not e.get("unproved_targets", 0)
            check(("builds with its proofs, and they check" in row) == whole,
                  f"{name} {version}: says that all of it was proved only where it was")

    print(f"check_render: {checks - bad} of {checks} checks agree")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
