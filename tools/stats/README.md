# tools/stats — download stats from the hosting request log

The site orders modules by downloads and shows, per module, the 30-day and
all-time counts, a 30-day sparkline, per-version counts and the top country.
This directory produces the numbers. The site generator (`tools/site`, Rattle)
reads them with `rattle_sqlite` from a SQLite database that is **not** in git.

## What a download is

A successful (`200`) `GET` of `/modules/<module>/<version>/source.json` on
`rattle.onle.gs` or `rattle-registry-261221.web.app`, minus our own traffic.

Bazel reads `source.json` when it resolves a module from this registry; the
tarball it then fetches is on GitHub, which we cannot see. So one download is
one Bazel resolution of that version through this registry, not one tarball
fetch. The README and the site tell consumers to use `https://rattle.onle.gs`;
anyone who points `--registry` at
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

So a download is "a machine without a warm repository cache resolved this
version", not "a build". A fresh machine or CI runner counts once per version
it resolves, with or without a lockfile; repeat builds on one machine, even in
a new workspace output base, do not, as long as the repository cache
(`~/.cache/bazel/_bazel_$USER/cache/repos` by default) survives. The 404s are
for BCR modules and never count. `metadata.json` (fetched alongside, for
yanked versions) is recorded as kind `metadata` and not counted, so the two
cannot double-count one resolution.

## Exclusions

Every request is kept, with an `excluded_reason` when it is ours. Rules live in
the `exclusions` table and are re-applied to every stored row on each ingest
(and by `stats.py reclassify`), so adding or removing a rule changes past
counts too. The first matching user-agent rule wins, then the CIDR rule with the
lowest id.

| Rule | Source |
|---|---|
| `Google-Firebase*` user agent | built in: Firebase's domain-verification requests |
| `rattle-registry-*` user agent | built in: our own tools (below) |
| GitHub Actions ranges | `https://api.github.com/meta` `actions`, refreshed every ingest; ranges GitHub drops are kept |
| this box's public IPv4/IPv6 | detected (`ifconfig.me`) at most once a day by `ingest` |
| the build droplet's public addresses | added by `refresh-site.sh` each run, or by hand with `exclude own-ip --label "build droplet" --ip ...` |
| anything else | `stats.py exclude add --cidr ... / --ua ... --reason ...` |

Our tools' user agents: CI's curl is `rattle-registry-ci/1` (it only fetches
from GitHub, never from this host); the stats tooling and `refresh-site.sh`'s
checks are `rattle-registry-stats/1`; the checks `tools/deploy.sh` suggests are
`rattle-registry-deploy/1`. `tools/validate` and `tools/publish` make no HTTP
requests (they read artifacts from disk), so they have none. The registry's own
Bazel builds resolve through raw.githubusercontent.com (`.bazelrc`), not this
host.

## The database

`~/.local/share/rattle-registry/stats.db` (`--db` to change it), in
`journal_mode=DELETE` because rattle_sqlite refuses a WAL with frames.

| Table | |
|---|---|
| `requests` | one row per log entry: `insert_id` (the log's insertId, primary key), `ts`, `host`, `method`, `path`, `status`, `ua`, `ip`, `country`, `city`, `module`, `version`, `kind` (`source`, `module_file`, `metadata`, `registry`, `page`, ...), `excluded_reason` |
| `exclusions` | `kind` (`cidr` or `ua`), `pattern`, `reason`, `source`, `added`, `last_seen` |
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

## Running it

```bash
python3 tools/stats/stats.py ingest            # hourly, from the timer below
python3 tools/stats/stats.py summary           # the numbers the site will show
python3 tools/stats/stats.py exclude list      # rules (add --all for GitHub's)
python3 -m unittest discover -s tools/stats    # tests, offline

# render tests (Rattle; on a machine with a bootstrapped toolchain)
python3 tools/stats/testdata/make_render_fixtures.py /tmp/fx
bazel run //tools/render/tests:cases -- /tmp/fx
```

`refresh-site.sh [checkout] [--no-deploy] [--check]` does the whole loop:
ingest, exclude the droplet's current addresses, refresh `meta`, export the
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
