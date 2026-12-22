# tools/droplet-check

CI runs [`tools/ci/validate.py`](../ci/validate.py), the Python port of the
validator, because a hosted runner cannot build Rattle. This directory runs the
**real Rattle `tools/validate --artifacts --scan --upstream`** on the
maintainers' build machine (the droplet) for every revision of every open pull
request and every push to `main`, and reports the verdict to GitHub as the
commit status **`rattle-validate (droplet)`**. Where the two disagree, the
Rattle verdict is the authoritative one.

## How it runs

```
maintainer's machine (systemd user timer, every 10 min)        build droplet
--------------------------------------------------------        -------------
gh api: open PRs, main, mergeability, changed files
git fetch main + refs/pull/N/head into a local bare mirror
pack one bundle:  trusted tree (git archive)  ------------>  remote.py, under flock:
                  data under test (plain files)               build //tools/validate from the
sha256 checked on both ends (tailscale ssh)                   trusted tree (--jobs=4, warm
                                                              output base, cached by tools hash)
                                                              fetch artifacts + upstream archives
                                                              run validate on the data
                                       <---------- result     (+ differential.py, see below)
post commit status, edit one PR comment
record the SHA in droplet-check.db
```

* **No self-hosted runner, no token on the droplet.** The orchestrator
  (`droplet_check.py`) runs on the maintainer's machine, where `gh` is
  authenticated. The droplet only receives a bundle and prints a result on
  stdout; it has no `gh` and no GitHub credentials.
* **Nothing is built here.** The local side fetches git objects, packs
  tarballs, ships them over `tailscale ssh` and checks their sha256 on arrival.
  Bazel runs only on the droplet, one check at a time (a `flock` on each side),
  with `--jobs=4` so other work on the droplet is not starved.

## What gets built and run, by who opened the pull request

| Revision | Tools built and run | Data checked | Differential |
|---|---|---|---|
| push to `main` | that commit's own (main is trusted) | that commit | yes |
| PR from a fork, or a branch here opened by anyone but the owner | **main's** | the PR head's data paths only | no |
| PR from a branch of this repository opened by `papaonlegs` | **the PR's own** (so a PR that changes the checker is checked by its own code) | the PR head | yes, and main's tools are also run for comparison when the tools differ |

The data paths are `modules/`, `bazel_registry.json`, `site/catalog.json` and
`security/`. They are read from the git object database, not `git archive`d,
so the pull request's `.gitattributes` play no part; only regular files are
taken, and a symlink or submodule there is reported and fails the check (a
symlink could otherwise make the validator read, and the comment print, a
file from the droplet). The droplet extracts the data again through a filter
that refuses anything but plain files and directories under those paths.

A fork PR that changes `tools/`, `third_party/`, `MODULE.bazel` or other
build inputs is still checked with main's tools, and its comment says the
tool changes were **not run** and need review by hand.

"Differential" is `tools/ci/differential.py`: the Rattle binary and the Python
port of the same tree over the registry and every fixture, byte for byte. If
they differ, the status fails even when the validator passes, because then CI
is not running what it claims to.

### What runs on untrusted data, on the droplet (as root)

* the validator binary built from a trusted tree. It reads files and prints
  lines; artifacts are opened in memory, never extracted;
* `tools/scan/fetch_upstream.py` from the trusted tree, which only runs `git
  ls-remote`, `clone --no-checkout`, `fetch` and `archive`. A fresh clone has
  only the sample hooks of git's own template and no checkout, so no hook can
  run; `remote.py` also sets `core.hooksPath=/dev/null`, allows only the
  `https` transport, and reports any non-sample hook found in the clone cache.
  Before running it, `remote.py` refuses homepages whose owner or repository
  is `.` or `..`, which `fetch_upstream.py` would otherwise have turned into a
  path outside its cache (and `rmtree`d; fixed there too);
* downloads of release artifacts, only from
  `https://github.com/<owner>/<repo>/releases/download/...` and only following
  redirects to `github.com` or `*.githubusercontent.com` over https, at most
  64 MiB each, so a pull request cannot point the droplet at the tailnet.
  Verified bytes are cached by integrity and URL.

## What it reports

* A **commit status** `rattle-validate (droplet)` on the revision: `pending`
  when it starts, then `success` or `failure` with a short description, or
  `error` (`droplet unreachable`, or main's tools failing to build), which is
  retried on the next run.
* On a failure, or a pass with notes (a conflict with main, tool changes not
  run, refused artifact URLs, a differential mismatch), **one comment per pull
  request** with the full validator output collapsed. Later revisions edit the
  same comment; a later clean pass updates it rather than leaving a stale
  failure. Pushes to `main` get a status only.
* Run-directory paths and anything shaped like an IPv4 address are scrubbed
  from what is posted. Nothing from the stats database is read.

A pull request that **conflicts with main** has no merge result, so its head is
checked as it is, and the comment says so: entries that main gained since it
branched are not in it.

## State

`~/.local/share/rattle-registry/droplet-check.db` (SQLite, 0600, in the 0700
directory) records each `(target, sha)` checked, so every revision is checked
once. On the first run only main's head is checked; after that, every
first-parent commit pushed to main since the last one checked (up to ten per
run).

```
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py status
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --recheck 3        # PR #3's head again
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --recheck 50480b3  # one commit again
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --only main --dry-run
```

`--dry-run` runs on the droplet and prints the comment, but posts and records
nothing.

On the droplet everything lives in `/root/registry-check` (bundles, trusted
trees, built binaries by tools hash, the artifact and clone caches) and the
Bazel output bases `/root/.cache/bazel/registry-check` (main) and
`/root/.cache/bazel/registry-check-pr` (owner PRs whose tools differ), kept warm
with `--max_idle_secs=900`; the shared `--disk_cache` is
`/root/.cache/bazel-disk`.

## Install

```
tools/droplet-check/install.sh
systemctl --user list-timers rattle-droplet-check.timer
journalctl --user -u rattle-droplet-check.service -n 50
```

See the header of [`install.sh`](install.sh) for the token it needs.

## Making it a required check

It is not one. To require it on `main` (the status must then exist on every PR
head before merging, so a down droplet blocks merges until it is back):

```
gh api -X POST repos/papaonlegs/rattle-registry/branches/main/protection/required_status_checks/contexts \
  --input - <<<'["rattle-validate (droplet)"]'
```

## Tests

```
python3 -m unittest discover -s tools/droplet-check -v
```

Against GitHub responses recorded for pull request #3 (`testdata/`), a fake
droplet that keeps the bundle it was sent, and a git repository built in the
test. They show, among other things, that a fork pull request that changes
`tools/` is shipped main's tools and only plain data files, that each SHA is
checked once, that the PR comment is edited rather than reposted, and that an
unreachable droplet is reported once and retried. `remote.py`'s guards
(extraction, URL allow-list, homepages, hooks) are tested without a droplet.
What is not covered by tests: the real `tailscale ssh` transport and the
Bazel build, which are exercised by real runs only.
