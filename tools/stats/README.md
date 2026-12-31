# tools/stats — download stats from the hosting request log

The site orders modules by downloads and shows, per module, the 30-day and
all-time counts, a 30-day sparkline, per-version counts and the top country.
`/downloads/` lists them day by day, in all and for each library, and
`/downloads.json` holds the same numbers; `check_render.py` compares both with
the database.
This directory produces the numbers. The site generator (`tools/site`, Rattle)
reads them with `rattle_sqlite` from a SQLite database that is **not** in git.

## What a download is

A successful (`200`) `GET` of `/modules/<module>/<version>/source.json` on
`rattle.onle.gs`, minus the registry's own work (below). Requests to
`rattle-registry-261221.web.app`, the same site under Firebase's own name, are
all the registry's own and never count.

One download is one such fetch, whatever program asked for it, not one tarball
fetch: the tarball is on GitHub, which we cannot see. Bazel reads `source.json`
when it resolves a module from this registry, so from Bazel a fetch is one
resolution of that version. The README and the site tell consumers to use
`https://rattle.onle.gs`; anyone who points `--registry` at
`https://raw.githubusercontent.com/papaonlegs/rattle-registry/main` instead
goes to GitHub, not to this host, and is not counted.

### What one real consumer build produces

Measured on 2026-12-22 with Bazel 9.4.0: a consumer depending on
`rattle_crypto 0.3.0`, with `--registry=https://rattle.onle.gs` first and BCR
second, built on the build droplet. Each phase ran in its own output base
unless noted.

| Phase | Requests to this host | `source.json` (counted) |
|---|---|---|
| Fresh: new output base, empty repository cache, no lockfile | 105: `bazel_registry.json`, `rattle_crypto/metadata.json`, `rattle_crypto/0.3.0/MODULE.bazel` and `source.json` (all 200), and 101 `404`s for BCR modules (`rules_cc`, `platforms`, `bazel_skylib`, ...) that Bazel asks the first registry for before BCR | **1** |
| Same output base, run again | 0 | 0 |
| New output base, same repository cache, lockfile kept | 0 | 0 |
| New output base, empty repository cache, lockfile kept | 2: `MODULE.bazel` and `source.json` | **1** |
| New output base, same repository cache, lockfile deleted | 0 | 0 |
| New output base, empty repository cache, lockfile deleted | 135: the same four 200s as the fresh build, and 131 `404`s | **1** |

So from Bazel a download is "a machine without a warm repository cache resolved this
version", not "a build". A fresh machine or CI runner counts once per version
it resolves, with or without a lockfile; repeat builds on one machine, even in
a new workspace output base, do not, as long as the repository cache
(`~/.cache/bazel/_bazel_$USER/cache/repos` by default) survives. The 404s are
for BCR modules and never count. `metadata.json` (fetched alongside, for
yanked versions) is recorded as kind `metadata` and not counted, so the two
cannot double-count one resolution.

## Exclusions: the registry's own work, and nothing else

The stats leave out work the registry itself does, and count everyone else,
including the council and anyone else who builds on the machines the registry
also uses. A request is excluded for **what it is**, not for where it came
from:

| Rule | When | Why |
|---|---|---|
| `rattle-registry-*` user agent | always | our own tools (below) |
| `Google-Firebase*` user agent | always | Firebase's domain-verification requests |
| host `rattle-registry-261221.web.app` | always | **reserved for the registry's own test and consumer builds** (below) |
| the build droplet's and this box's addresses | before 2026-12-22T12:30:00Z | historical: see the cut-over |
| GitHub Actions' published ranges | before 2026-12-22T12:30:00Z | historical: see the cut-over |
| anything else | as given | `stats.py exclude add --ua/--host/--cidr ... [--after T] [--before T] --reason ...` |

Every request is kept, with an `excluded_reason` when it is ours. Rules live in
the `exclusions` table, each with an optional window (`valid_after` <= request
time < `valid_before`, either end open when NULL), and are re-applied to every
stored row on each ingest (and by `stats.py reclassify`), so adding, removing or
re-bounding a rule changes past counts too. User-agent rules are tried first,
then host rules, then CIDR rules; within a kind the lowest id in force at the
request's time names the reason. Opening an older database adds the window
columns and, that once, bounds the stored own-machine and GitHub Actions rules
to before the cut-over.

### The reserved host

`https://rattle-registry-261221.web.app` serves exactly what
`https://rattle.onle.gs` serves, and every request to it is excluded. It is for
the registry's own test and consumer builds: Bazel's user agent cannot be set,
so a Bazel build the registry runs to test itself must either resolve through
this host or through
`https://raw.githubusercontent.com/papaonlegs/rattle-registry/main` (which the
repository's own `.bazelrc` uses, and a test checks), **never through
`rattle.onle.gs`**, or it is counted as a download. Real consumers are told to
use `https://rattle.onle.gs` (the README, the site, `site/install.sh`), so a
consumer who somehow uses the web.app host is left out; that is the price of a
rule that needs no list of our machines.

### The cut-over: 2026-12-22T12:30:00Z

Before then nobody but the registry resolved through these hosts from the build
droplet or this box: every request from them was an agent's test build or
probe. At about that time the council (council PR #17) began resolving through
`https://rattle.onle.gs`, and it builds on the build droplet and sometimes on
this box. So the stored addresses of those two machines are excluded before the
cut-over only; after it they count like anyone else, and registry work from
them is told apart by user agent or by the reserved host. The GitHub Actions
ranges are bounded the same way: after the cut-over a project on Actions is a
real consumer, and our own CI is known by `rattle-registry-ci/1`. The ingest no
longer looks up this box's address or refreshes GitHub's ranges; the rules
stored on 2026-12-22 cover the time before the cut-over. `stats.py exclude
own-ip` still exists for correcting that history and always adds a rule that
ends at the cut-over.

### Which tool sends what

| Tool | Requests to our hosts | User agent / host |
|---|---|---|
| CI (`.github/workflows/ci.yml`) | none: artifacts and their digests come from GitHub, upstream archives from `github.com` (`tools/scan/fetch_upstream.py`, git only), the allowlist check from BCR | its curls say `rattle-registry-ci/1` anyway |
| `tools/deploy.sh` | none itself; the checks it suggests | `rattle-registry-deploy/1` on the web.app host |
| `tools/stats/refresh-site.sh` | the post-deploy check | `rattle-registry-deploy/1` on the web.app host |
| its droplet build | none: `.bazelrc` resolves through raw.githubusercontent.com and BCR | (Bazel) |
| `tools/droplet-check` | none: builds with the trusted tree's `.bazelrc`; downloads only from `github.com` release assets | `rattle-registry-droplet-check/1` |
| `tools/stats/stats.py` | none: Cloud Logging, GitHub's API | `rattle-registry-stats/1` |
| `tools/validate`, `tools/publish`, `tools/ci/*.py` | none: they read from disk | - |
| a manual or agent check of the live site | whatever it fetches | `curl -A rattle-registry-ops/1 https://rattle-registry-261221.web.app/...` |
| a manual or agent test build | everything Bazel resolves | `--registry=https://rattle-registry-261221.web.app` (or raw GitHub), never `rattle.onle.gs` |

## The database

`~/.local/share/rattle-registry/stats.db` (`--db` to change it), in
`journal_mode=DELETE` because rattle_sqlite refuses a WAL with frames.

| Table | |
|---|---|
| `requests` | one row per log entry: `insert_id` (the log's insertId, primary key), `ts`, `host`, `method`, `path`, `status`, `ua`, `ip`, `country`, `city`, `module`, `version`, `kind` (`source`, `module_file`, `metadata`, `registry`, `page`, ...), `excluded_reason` |
| `exclusions` | `kind` (`ua`, `host` or `cidr`), `pattern`, `reason`, `source` (`builtin`, `own-ip`, `github-actions`, `manual`), `added`, `last_seen`, `valid_after`, `valid_before` |
| `ingest_state` | `receive_cursor` (newest `receiveTimestamp` read), `as_of`, `logging_since` |
| `meta` | GitHub stars and latest release per first-party module (read-only API calls) |
| `countries` | ISO 3166-1 alpha-2 code to name, for the page |

A view, `downloads`, is the counted rows.

**Client IPs stay in this file.** They are not in git, not on the site and not
in CI logs (the test fixtures use the documentation ranges, and a test checks
that). `export-site` writes a fresh copy with `ip`, `city` and `ua` left NULL
for the renderer, which is all that goes to the droplet. `ingest
--retain-ip-days N` (default 365) nulls older addresses and keeps the country;
`secure_delete` is on and the file is vacuumed, so a nulled address does not
linger in a free page. A row whose address has been nulled keeps the exclusion
reason it had.

Ingest is idempotent (`INSERT OR IGNORE` on `insert_id`) and resumes from the
cursor, re-reading 30 minutes before it because entries reach Cloud Logging
about eight minutes late and not always in order. Cloud Logging keeps entries
30 days, so a gap in ingesting longer than that loses data.

## What check_render.py compares

It builds each proof row again from `site/proofs.json` and compares the whole
row, not only whether a sentence is there. A new sentence that a page takes
from a data file is checked the same way. A field of a proof result that is in
neither `PROOF_SHOWN` nor `PROOF_NOT_SHOWN` fails.

Of the stats it compares the order of the front page, each library's 30-day and
all-time counts there and on its own page, the top country and the number of
countries, the counts per version, and the daily numbers on `/downloads/` and in
`/downloads.json`. It does not compare the sparkline, the stars, the date of the
last release or how many fetches of our own were left out.

## Running it

```bash
python3 tools/stats/stats.py ingest            # hourly, from the timer below
python3 tools/stats/stats.py summary           # the numbers the site will show
python3 tools/stats/stats.py exclude list      # rules (add --all for GitHub's; prints addresses)
python3 -m unittest discover -s tools/stats    # tests, offline

# render tests (Rattle; on a machine with a bootstrapped toolchain)
python3 tools/stats/testdata/make_render_fixtures.py /tmp/fx
bazel run //tools/render/tests:cases -- /tmp/fx
```

`refresh-site.sh [checkout] [--no-deploy] [--check]` does the whole loop:
ingest, refresh `meta`, export the
IP-free copy, build and render on the build droplet (Bazel never runs on the
maintainer box), bring the site back, compare it with the database
(`check_render.py`, with `--check`) and deploy it with `tools/deploy.sh`.

### Timers

`systemd/install.sh` installs, for the current user:

- `rattle-stats-ingest.timer`: hourly ingest. **Enabled.**
- `rattle-site-refresh.timer`: daily `refresh-site.sh`, which **deploys to
  production**. Installed, **not enabled**. To turn it on, clone a checkout
  for it and enable the timer:

  ```bash
  git clone https://github.com/papaonlegs/rattle-registry ~/.local/share/rattle-registry/checkout
  systemctl --user enable --now rattle-site-refresh.timer
  ```

User timers only run while the user has a session unless lingering is on
(`loginctl show-user $USER -p Linger`; `sudo loginctl enable-linger $USER`).
