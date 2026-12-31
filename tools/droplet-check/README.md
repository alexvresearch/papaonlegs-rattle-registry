# tools/droplet-check

CI runs [`tools/ci/validate.py`](../ci/validate.py), the Python port of the
validator, because a hosted runner cannot build Rattle. This directory runs the
**real Rattle `tools/validate --artifacts --scan --upstream`** on the
maintainers' build machine (the droplet) for every revision of every open pull
request and for the newest commit of `main`, and reports the verdict to GitHub as the
commit status **`rattle-validate (droplet)`**. Where the two disagree, the
Rattle verdict is the authoritative one.

## How it runs

```
maintainer's machine (systemd user timer, every 10 min)        build droplet
--------------------------------------------------------        -------------
gh api: open PRs, main, mergeability
git fetch main + refs/pull/N/head into a local bare mirror
compare new module names with the Bazel Central Registry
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

### The droplet is a throwaway box

By default (`DROPLET_CHECK_HOST=burst`) there is no always-on droplet. The orchestrator polls every ten
minutes, and only when a revision needs checking does it run `burst run --fresh`: a new box, with the Rattle
toolchain and a warm build cache, that is destroyed after that one check. So no verdict depends on what ran
there before. The job runs as an ordinary user. The bundle, its checksums and the rules below are the same.
Because each try costs money, a revision whose check fails to *run* three times is left alone for six hours;
`--recheck` tries it at once. After six errors a pull request gets a `failure` that says so. An error doesn't count
for that if main is the reason, or if no other check has had a result since the last one that counted: then it can
be the box or an outage. After twenty errors that main isn't the reason for, it gets one in any case. Polls that find no box available don't count, and neither does one that `burst`
refuses, or that fails before the check has started (GitHub doesn't answer, say). While `burst` goes on refusing,
the status that says so stays as it is.
`tools/stats/refresh-site.sh` renders the site the same way.

To use an always-on machine instead, set `DROPLET_CHECK_HOST` to an ssh target such as `root@build-machine`
in the service's environment (and `DROPLET` for `refresh-site.sh`).

### New module names

Before paying for a build, the maintainer's checker compares new module
directories in the proposed merge against the Bazel Central Registry (BCR).
This also applies to the owner's pull requests, including ones that change
the checker. A new version of an existing module needs no lookup. Pushes to
`main` skip this check.

The first pull request in a poll that adds a module triggers one GitHub
`GET repos/bazelbuild/bazel-central-registry/git/trees/main:modules`. The
checker compares names locally, treating each run of dots, hyphens or
underscores as one underscore, and upper case as lower case. A match gives a `failure` with the conflicting
names. A missing, malformed or truncated list gives an `error`. The checker
shares that result across the poll and tries again next poll. Neither case
starts a build or consumes a paid attempt.

## What gets built and run, by who opened the pull request

| Revision | Tools built and run | Data checked | Differential |
|---|---|---|---|
| newest commit of `main` | that commit's own (main is trusted) | that commit | yes |
| PR from a fork, or a branch here opened by anyone but the owner | **main's** | **a data-level merge onto main** (below) | no |
| PR from a branch of this repository opened by `papaonlegs`, tools the same as main's | main's (they are the PR's own) | a data-level merge onto main; the owner may also change main's entries | yes |
| PR from a branch of this repository opened by `papaonlegs`, tools changed | **the PR's own** (so a PR that changes the checker is checked by its own code) | the PR head, as it is | yes, and main's tools are also run for comparison |

The data paths are `modules/`, `bazel_registry.json`, `site/catalog.json` and
`security/`. They are read from the git object database, not `git archive`d,
so the pull request's `.gitattributes` play no part; only regular files are
taken, and a symlink or submodule there is reported and fails the check (a
symlink could otherwise make the validator read, and the comment print, a
file from the droplet). The droplet extracts the data again through a filter
that refuses anything but plain files and directories under those paths.
The check refuses a name that is too long or that needs the same path to be
both a file and a directory. The status says that extraction failed and the
pull request comment gives the reason. If the box runs out of space, loses
permission to write or cannot unpack the trusted tools, the check reports a
retryable `error`.

A fork PR that changes `tools/`, `third_party/`, `MODULE.bazel` or other
build inputs is still checked with main's tools, and its comment says the
tool changes were **not run** and need review by hand.

"Differential" is `tools/ci/differential.py`: the Rattle binary and the Python
port of the same tree over the registry and every fixture, byte for byte. If
they differ, the status fails even when the validator passes, because then CI
is not running what it claims to.

### What runs on untrusted data, on the droplet (as an ordinary user on a burst box, as root on an ssh one)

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

* The **commit status** `rattle-validate (droplet)` is `pending` from the first
  poll that sees a new head, also while it waits its turn (a poll looks for new
  heads again between two items), and while the check
  runs, then `success`, `failure` or `error` with a short description. A merged
  validator run that fails only on main's own problems goes back to `pending`
  (below).
* **Only the status changes on an error.** The check reports `error` if it cannot
  reach the build machine, the droplet run fails, main's tools fail to build,
  the check breaks, a download fails, the validator never runs, or the merged
  run fails and the validator never finishes on main's data. An earlier comment can still describe a previous
  revision. Check the status of the current commit. A check of `main` also gets
  only a status.
* A failure, a wait for main, or a pass with notes gets **one comment per pull
  request**. Notes can cover conflicts with main, files outside the checked data,
  tool changes left untested and refused artifact URLs. The comment includes the
  validator's output, collapsed. Of a long one it shows up to 10,000 characters
  at each end and says how many of the output's characters it leaves out. Later
  revisions edit the same comment. A clean pass updates an existing comment
  without creating one.
* Run-directory paths are removed from what is posted, and so is anything shaped
  like an IPv4 address in the texts that could hold the machine's own: logs, git's
  messages, errors. The address filter skips the validator's output because a
  version such as `1.8.9.2` looks like an address too.
  Nothing from the stats database is read.
* The comment is posted with the owner's token, and anyone can open a pull
  request. The check puts names and diagnostics from the data in code spans
  or fenced blocks. It escapes line breaks in spans, characters Python treats
  as nonprintable (except tabs and newlines in logs), and every 80th consecutive
  backtick. The JSON entries to paste still decode to the original values.
* The check limits the notes from each source separately. It lists non-file
  entries and unfinished checks before individual merge problems. Long lists
  give the number omitted. If the report still exceeds 65,000 bytes, a warning
  at the top says that the end is missing.

## Data-level merge onto main, and what a pull request is responsible for

A pull request's head can be old: PR #3 branched before
`security/allowlist.json` existed and before main fixed several catalogue
entries, so checking its head as it was reported 34 failing lines, about 21
of them on modules already on main that only failed because the head had none
of main's fixes. So a pull request checked with main's tools is checked as
**main's data with its own changes laid over it**:

The checker first reads each changed shared file as a whole. It refuses a
missing file, non-finite JSON numbers, unpaired surrogates and malformed
objects. When a key occurs more than once the last value wins, as in the
validator. All values still have to pass the number, text and nesting checks. But a
pull request may not add such a copy, of a key, an allowlist entry or a name in
`bcr_modules`: if somebody removed one of them later, the other would stay.
Catalogue entries must be objects, and a mirror's pin a text, or one text for
each version. A change to another top-level key of the catalogue is only noted. The allowlist needs an entries array.
An unrecognized new or modified allowlist key is a problem. Capabilities
must map each module to a nonempty version map with a nonempty list of
strings for each version.

An owner can replace a malformed shared file when main still has the same
bytes as the comparison base. The report calls out the replacement and
counts the modules whose entries changed, including a change in the number
of copies of an allowlist entry. If the old file cannot be read,
every module named in the replacement counts. The replacement allowlist
must list all its `bcr_modules` as text and the report must fit every name.

When the owner's tools differ from main's, the same comparison determines
which shared files changed. The checker reads those files at the pull
request's actual head and as Git merges them, and takes the changes from the
merge. For an ordinary allowlist edit it reports and limits
the `bcr_modules` names that the merge adds. Names still on an old branch
that main has since removed do not count if the merge keeps them removed.
The report notes changes to `_comment` in the allowlist, and to any key of the
catalogue beside `modules`.
A per-entry merge leaves those comments on main as they were. A direct
check or a whole-file repair uses the proposed comments.

* What it changes is the difference between main and what git makes of merging it.
  The diff from their merge base, which GitHub shows, is not enough: a branch can
  have several, and then that diff can leave out that the merge takes away something
  main has got since. Only if the merge conflicts, so that nobody can merge the pull
  request as it is, that diff is what counts.
* The modules it touches are the directories under `modules/` with a change in
  them, including a change of file mode. Each changed file there is taken from
  the merge (or from the head, if that conflicts), or removed. Every other file
  is main's. Files are read from git objects only, plain files only. A module or
  version folder with anything but letters, digits, `.`, `_`, `+` and `-` in its
  name is reported as a problem and not applied: `fetch_upstream.py` prints names
  as they are, and one with a space or a line break in it makes a line say
  something else than it means.
* `site/catalog.json`: main's, with the head's entries for the touched modules
  laid over it key by key (only entries that the merge changes or, if it
  conflicts, those the head changed since the merge base).
* `security/allowlist.json` and `security/capabilities.json`: main's, plus the
  head's new entries for the touched modules. A pull request that is not the
  owner's **may not** add, change or remove entries of a module it does not
  touch, nor change or remove main's own entries of a module it does touch,
  nor remove a `bcr_modules` name, nor change `bazel_registry.json` or any
  other file under `security/`: each is reported as a problem and not applied.
  Only the owner adds names to `bcr_modules`: the scan accepts each of them as a
  dependency of any module. The report lists every new name.
  The merge accepts up to 50 distinct additions, each up to 160 characters
  as displayed. It quotes unusual names as JSON with ASCII escapes, including
  escapes for backticks. Exceeding either limit fails the check and leaves out
  all the additions. A value other than text also counts as a problem.
  The owner's pull requests may change any entry. Each module whose entries
  they change counts as touched.
* An allowlist entry makes a finding pass. So a pull request that is not the owner's
  may only add entries for **disclosures** (below), and only for a version that has a
  folder. For any other finding, the registry owner must review the exact
  archive and submit the version and exception together in one pull request.
  Never put a pending exception on main. Its key does not identify the archive,
  so a different submission could reuse it. If main has such an entry for a version that it
  doesn't have, adding that version is a problem, and a note for the owner. The owner also gets a note for
  removing a version and leaving its entries. For pull requests from anyone
  other than the owner, the comment lists the disclosures the author accepts
  and their reasons, even on a pass. For long lists it gives a count of the
  remaining entries.
* This works when a git merge would conflict (`MODULES.md`, or the text of
  `site/catalog.json`): the comment names the conflicting files and says the
  conflict has to be resolved, but it does not affect the verdict.

**What main has published stays as it is.** People build with the versions on main,
and have pinned their hashes. So for every pull request, also one of the owner's that
is checked with its own tools:

* The files of a version on main stay as they are, byte for byte, and none is added.
  Anything else is a problem, whoever asks. Only the value of a single top-level
  `url` in `source.json` may change, because the hash still says that it is the
  same archive. The comment notes the change.
* Removing a version, from its folder or from the `versions` in `metadata.json`, is a
  problem too, unless the owner does it. Then the status begins with "removes" and
  the version, and the comment with a note about it.
* A module that main has can only be changed by the owner, by who main names in its
  `maintainers` (by `github_user_id`: a login alone names nobody, since it can change hands), and by the
  owner of its `repo` in main's catalogue, if GitHub says that the repository is still there under that name,
  is theirs, and is older than its place in that catalogue. They may add versions once each.
  Another change of `metadata.json`, or of that `repo`, is a problem for them, and a
  note for the owner. So is a file beside `metadata.json` in a module's folder, and
  a module that main had and removed, or a version with such a number.
* A `metadata.json` or `source.json` that it adds or changes may not repeat a key in
  one object, whoever asks: programs differ in what they make of a second one. Nor may it be larger than 8 MiB.
* A new module's name may not be the same as another one's here when case is ignored and each
  run of dots, hyphens or underscores counts as one underscore. In the owner's pull requests
  that is a note, unless the two differ only in case.
* Only the registry owner may add, change or remove entries in `yanked_versions`,
  even on a new module. Open an issue to request a change. Report suspected
  malware [privately](../../SECURITY.md#reporting-a-malicious-module).
  An absent field and an empty object mean the same thing. If a merge conflicts,
  the check compares each entry with the branch point and with main so that an
  older copy of the metadata does not count as a request to change a yank.

If a module's author is not in its `maintainers` yet, the comment says so. Add them on
main, and check the pull request again with `--recheck`.

Merge with a merge commit or a squash. "Rebase and merge" replays the branch's commits one by one, and what comes of
that is not what was checked.

A pass records a validator run for one PR head. Whenever main changes, or the
author or head repository changes, the checker recomputes the merge and checks
listing permissions, yanks and published files locally before reusing that pass.
A pass saved before these checks were added is checked again once.
A changed set of new modules triggers a fresh name comparison. A confirmed refusal
replaces the pass, including a pass still waiting to be posted. Correct the
listing and request `--recheck` for a new verdict.

An incomplete lookup puts the status in error until a later poll can repeat the
local checks, and so does a file on main that can't be read. The paid validation
and its attempt count are preserved. The git commands for one pass may take two minutes
together, and after a quarter of an hour in one run no look at another pass starts. The
rest are in error until a later run. Each run starts with those that have waited longest.

If merging it with the newer main is more than this check takes, or conflicts in no
single file, the pass is dropped, and the check then fails and says why, without a box.

The local comparison does not rerun the scan or the build against the newer main,
with two exceptions. The pass is dropped, and the pull request is checked again in its
turn, if merging it now changes files that it did not change before, for example because
main has merged something that the branch undoes. The same happens if main has taken back
an allowlist entry of one of its modules, or any name in `bcr_modules`.

**Whatever else a pull request changes is named.** The validator looks at the data
paths only. So the comment lists the files outside the data, such as `site/install.sh`. The list for readers, `MODULES.md`, is ignored on both
sides of this rule. A change to just that list and `site/install.sh` gets a note
about `site/install.sh`.

* If the pull request changes data too and is not the owner's, that is a problem. The
  files belong in a pull request of their own, where they are what somebody reads.
* Otherwise it is a note.
* The checks on GitHub always run from the pull request's own files. If it changes
  those (`.github/`, `tools/ci`, `tools/check`, `tools/scan`, `tools/stats`,
  `tools/droplet-check`, or outside of `tools` and `site` a Python file or a link that
  Python could take for a folder of them), the comment says that a pass there proves nothing until somebody has read the change.
* It names up to 20 files, starting with those, and counts the rest.

**The badges say what the scan found.** A completed run must report a `scan` line
for every version the pull request changes whose `source.json` is still present.
Its entry in `security/capabilities.json` must match the scan. An unreadable
artifact fails separately. Removing a version means removing its badge too.
When the owner changes the tools, the scan uses the branch's own data, but
the checker compares badges and removals against Git's merge result. If the
changed version would have a different `source.json` after merging, update
the branch from main to get a scan of that source. When Git reports a conflict,
the checker compares the branch with its merge base. A check on GitHub compares
badges as well, with the pull request's own code.

Older validators print paths with literal line breaks. The checker recognizes
continuations of allowed findings using the scanned allowlist. A line inside
one cannot establish that a version was scanned. It still compares conflicting
rows, and ignores stale allowlist notes printed after all the scan jobs.

The droplet validates that merged tree with main's tools, and **main's own
data with the same binary** (`baseline.tar` in the bundle). A failing line is
main's, and not held against the pull request, only if main's own data prints
it too, as often, and the pull request leaves that version's inputs unchanged.
Adding or removing a version in `metadata.json` affects just that version.
Yanks and maintainer changes affect none. A change of homepage affects them
all. A change to the catalogue entry affects them all too, but only for lines
that can depend on it: `claim-*`, those that name `site/catalog.json`, and
`provenance-*` if `mirror` or `mirror_pin` changes. For a failure from `fetch_upstream.py`, the inputs are the version's files,
the homepage and the catalogue's `mirror` and `mirror_pin` (only that version's, if each has its own). An allowlist entry
can resolve the validator's finding while both runs still report the same
missing tag or pin. How many allowlist entries are malformed is compared as a number,
and a malformed entry that main doesn't have is the pull request's.
The pull request answers for everything else that fails:

* every other failing line, also one in a form this check does not know;
* a validator that does not finish (the comment shows its last line);
* a validator that counts other failures than the lines read here, unless main's
  run has the same mismatch and no line in an unknown form names a version the
  pull request changes (the comment shows the lines in no known form that main's
  run does not print);
* a `fetch_upstream.py` that crashes, unless main's own ends the same way.
  When the droplet refuses to start it, the check compares each reason separately.

The validator has 20 minutes per run. `fetch_upstream.py` has 30 minutes for the
merged data and main's together.
When either reaches its limit, the box returns the partial output followed
by the time limit. If that was `fetch_upstream.py`, there is no verdict but an
`error`, also for main, because the network decides how long it takes, and the box
stops there. On main's data it only adds a note if the merged run passes and its
own fetch had no problems. The check counts a run as unfinished even if the
validator already printed a summary. For main itself such a run is an `error`, so
it is made again. If only the run on the merged data times out, that is a
`failure`, because the same box got through main's. If the box was just slow, a
maintainer can check it again with `--recheck`. If the validator times out on main's
data, a failing merged run gets an `error` because it lacks a completed
comparison. A dry run shows both validator logs. On GitHub only the status
changes, and it says which runs timed out. If the merged run passes, a
timeout on main's data adds a note and leaves the verdict unchanged.

On main and on an owner's branch that changes the tools, a validator
passes only if it exits cleanly with a PASS summary and reports no failing
lines or failed scan. Allowed findings and stale allowlist notes can appear
in a passing run. A PASS that contradicts failures in the same report
makes a comparison between the two validators inconclusive. The check
names the validator responsible in a note. The verdict for the branch
still comes from the owner's tools.

A timeout in main's comparison run also gets a note. Only completed
runs can show that the tools disagree. A timeout building tools,
preparing fixtures or running the differential gives an `error`. The whole
job still has a separate 50-minute limit.

**A failed validator run cannot pass.** A problem of the pull request's own
gives it a `failure`. If the validator fails only on main's problems, it is
`pending`: "main is failing, not this PR: checked again once main passes". It is
checked again when main's own check has passed since, or after six hours, because
main can also recover without a commit (when a tag or a download it needs comes
back); the polls until then cost nothing. A pull request that repairs main, so that
everything passes with it merged, is a `success` at once, and its status says so:
"main is failing, and passes with this PR merged".

The checker compares `fetch_upstream.py` separately. If both copies stop
the same way, that shared interruption alone does not make the pull request
wait. It can still get `success` when the validator passes and no other
problem remains. That status does not establish that the fetch completed.

**One pull request cannot stop the others, or answer for them.** Whatever goes
wrong with one, in its data or in posting about it, is recorded as its `error`, and
the next is checked. There is one exception: GitHub keeps one status per commit, so a second
pull request of the same commit can turn it red (see [State](#state)). Close that one, and the next
poll repairs the status. A failed artifact download or Git fetch operation gets up
to three attempts. The waits before retries are 2 seconds and then 10 seconds.
For each run, artifact downloads share 120 seconds for tries that fail and the waits
after them, and the upstream script has a separate 120 seconds. A retry is skipped if
its wait would exceed what is left, and once nothing is left no other artifact is asked for. A download that is cut off has failed. An oversized
artifact, or one that GitHub refuses for good (such as 404, 410 or 451), is not asked for again.
If a fetch still fails, in either of the two runs, a line about that module which
only the pull request's run prints counts for nobody: a check was not made, or main's
run could not say the same. Without problems of its own the pull request then gets an
`error`, and is checked again. What is about a version that it changes itself is
its own to get right, with two exceptions. Without the versions before it, everything
that a version can do looks new, so those lines wait for a complete run. And if GitHub
gave no answer about its artifact, rather than that there is no such file, the lines
that only say so wait too. If only main's fetch of an unchanged version fails, adding a
different version does not count as repairing main.

Main itself, and a pull request that is checked with its own tools, get such an
`error` if everything that fails is about modules for which something could not be
fetched. An asset or a repository that is gone for good looks the same, so it is an
`error` there too, and not a `failure`. If both runs fail alike although main passed by
itself, the pull request gets an `error` too, because main isn't checked again. The
status names main's modules and the log has the lines: something main needs has gone since.

What this machine reads of a pull request has limits. Its head is fetched by itself,
within two minutes, and each git command has limits on time, memory and output. All heads
of one run get a quarter of an hour together, and what is left has its turn in the next
run. The local copy of the repository is thrown away and fetched again once it is larger
than 4 GB, and a git lock that a stopped run left there is removed. The data files are counted before they are read. More data than
fits is a `failure` of that pull request, and too long a time an `error`. A try is recorded before a box is paid for, so one that never ends,
because this machine was stopped, counts too. Whoever had their last turn the longest ago
goes first, whatever they pushed since, and a new pull request queues from when it was
opened. All pull requests of one author share a place, except the registry owner's. A head whose checks ended in
`no verdict` twice in a row goes behind all others that are due: it is still checked when the run has time left, and
it has its old place again after a push or after a check that ends another way. No verdict never counts as a pass.
A check is a turn, and so is a head that can't be fetched or has moved. An hour into a run no other check starts, because one may take an hour and three
quarters and systemd stops a run after three hours. A failure that
is there stays, even if its head can no longer be fetched. If this program itself failed
in a check, or GitHub refused a write, it exits with 1, and the timer's service shows that. A status names the kind
of error, and the words of git, burst or GitHub are only in the log.

The comment groups what is the pull request's by module, with every problem before
any disclosure. Each list, also the one of entries to paste, is cut when it gets
long, and says how many more there are; if the whole is still too long for GitHub, its end is left out and the top
says so:

* **Problems**: integrity and structure, provenance, a mirror pin on no
  branch or tag, archive and tar tricks, binaries and opaque content, text
  tricks, build-time execution, claim mismatches, names that can pass for
  another, and capabilities or escape hatches gained since the preceding version
  or the last full release;
* **Disclosures needed**: `cap-*`, `claim-*-undisclosed`, `hatch-*`,
  `build-local-path` and other names outside ASCII, each with the exact
  `security/allowlist.json` entry to paste, its `reason` left for the
  contributor to write, and a link to SECURITY.md.

and the status says, for example, `3 modules: 0 problems, 12 disclosures
needed; conflicts with main`.

## State

`~/.local/share/rattle-registry/droplet-check.db` (SQLite, 0600, in the 0700
directory) records each `(target, sha)` checked. A `failure` is
final, and so is the `success` of a commit of main. A pull request keeps its `success` as
long as [what it rests on](#data-level-merge-onto-main-and-what-a-pull-request-is-responsible-for) holds.

### Main: only the newest commit

Of the commits pushed to `main` since the last one with a verdict, only the
newest is checked, and its check counts for those before it. The others get no
status from it, so none of them shows a pass that it didn't have. Checks of the
newest one continue until it has a verdict. A check that is running is not
broken off when `main` moves: the next run takes the new head.

If the newest fails, its status starts with `covers aaaaaaa to bbbbbbb`, the
first and the last commit that it counts for (the log says so for any verdict).
Look there first: the cause can also lie in a failure before them, or outside the repository, such as a download
that is gone. Check any of them
by itself with `--only main --recheck <commit>`. A commit asked for like that
waits behind the pull requests, and one that ends in an `error` gets at most
three attempts.

The checker saves the verdict and the GitHub writes still due in one SQLite
transaction before it tries to send them. If the running status fails, the
check is deferred before spending money. After a check, a refused comment
or final status leaves the result in place. The next poll can deliver either
write independently, even with no box available. A status sent while a comment
is unavailable has no link. A pass with notes is the exception: while GitHub
refuses its comment, the status is `error: the report could not be posted`, and
it becomes `success` once the comment is there. A passing status also says
itself whether the pull request changes files outside the data or accepts
findings. Retrying a write neither consumes an attempt nor
restarts the wait for main. Actual check errors and checks waiting for main
keep their usual retry schedule. A database error stops the run.

The private database also retains the rendered report for each revision.
If a PR returns to an earlier head, the checker can restore its report.
Only an open PR at the checked revision can receive a comment. The checker
reads the PR again immediately before sending it, though the head could still
move during the request. After an ambiguous write it looks for its own marked
comment before creating another. A crash after a write and before the local
acknowledgement can repeat an edit or status. The log names any missing step.
Queued main statuses are eligible as long as the commit is still on main,
however old.

GitHub displays one status per commit and context. Only the main check
writes that status for commits on main, including older commits. If Git
cannot confirm ancestry, the checker defers PR status writes. Each PR
still has its own verdict and comment. Elsewhere, when open PRs share a
commit, any failure takes precedence, followed by error and then pending
(including an unchecked PR). Only a pass for every PR gives a shared
success. The status names the PRs that decide it, and omits comment links until one PR
remains. After 900 statuses for one commit the last one is an error that asks for another
commit, because GitHub takes a thousand and then keeps what is there.

Each poll considers all open PRs on the selected commits. Moving, closing
or reopening one can change the shared status without a new build. A
restricted run can refresh a sibling's cached permission to establish the
shared result. Its individual comment and any build wait for a poll that
selects it. An outage can leave an old status visible until delivery resumes. So can a run
that is under way, for up to three hours: it goes by main and the open PRs as they
were when it started.

```
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py status
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --recheck 3        # PR #3's head again
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --recheck 50480b3  # one commit again
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --only main --dry-run
```

`--recheck` accepts a PR number or an unambiguous commit hash of 7 to 40 hex
digits. It discards the selected saved checks and reports together, keeping
the PR comment ID. `--only` restricts comment delivery, status targets and builds. `--dry-run`
can still spend money on a box and prints the report. It skips delivery and
leaves saved results unchanged, including with `--recheck`.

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

Failures of the version before stay as they are, and its passes get the local look
described above. When the new one is stricter in what it scans or builds, check every open pull request again that the old one called a success (each is a
new run, so about ten minutes; if it says that another check is running, repeat it
when that is done):

```
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py status | grep '  pr/.*  success  '
python3 -I ~/.local/share/rattle-registry/droplet-check/droplet_check.py run --recheck <number>
```

## It is a required check

`main` requires the status, so it has to exist on a pull request's head before a
merge, and while no box can be had nobody but an administrator can merge. It was
added with:

```
gh api -X POST repos/papaonlegs/rattle-registry/branches/main/protection/required_status_checks/contexts \
  --input - <<<'["rattle-validate (droplet)"]'
```

## Tests

```
python3 -m unittest discover -s tools/droplet-check -v
```

Against GitHub responses recorded for pull request #3 (`testdata/`, with the
droplet's result for its head checked as it was, `result-pull-3.json`, and
merged onto main, `result-pull-3-merged.json`), a fake droplet that keeps the
bundle it was sent, and git repositories built in the tests. They show, among
other things, that a stale fork that conflicts with main is checked with
main's allowlist and catalogue and judged on its own three modules only, that
a fork editing main's allowlist entries or accepting its own problems is refused,
that nobody can rewrite a published version, also where the diff that GitHub shows
says nothing of it, that no file outside of the data changes without a word, that no
failed run ends as a success (also with the lines `tools/ci/validate.py` prints for a
small registry),
that a pull request which fails only as main does has to wait and one that repairs
main does not, that no text from one is live in the comment, that the entries it
offers make the next run pass, that a pull request which breaks the check does not
stop the next one, that a fork pull request that changes `tools/` is shipped main's
tools and only plain data files, that each SHA is checked once, that the PR comment
is edited rather than reposted, and that an unreachable droplet is reported once and
retried. `remote.py`'s guards
(extraction, URL allow-list, homepages, hooks) are tested without a droplet.
The tests in `test_remote_failures.py` use synthetic bundles, replace all
commands and downloads, and check the verdict after a file error or timeout.
What is not covered by tests: the real `tailscale ssh` transport and the
Bazel build, which are exercised by real runs only.

## Beside it, on GitHub's machines

`hosted.py` runs the same check on the machine it is started on: the planning, the data-level merge, `remote.py` and the
verdict are the same code. `.github/workflows/hosted-check.yml` runs it after every `validate` run, from `main`'s copy of
that file, with reading rights only; `hosted-validator.yml` builds `main`'s validator for it. It writes to the run's summary and log and nowhere else, so the droplet's status
stays the one that counts.

After a merge a check can start before that build is done, and GitHub drops builds that wait behind another one. A check
that finds no validator builds it itself, before it reads anything submitted, and saves none.

It builds `main`'s tools alone. The droplet runs the tools of an owner's branch that changes them; such a revision is
shown in the table and not compared.

To fill in the droplet's side later, or to check a revision again:

```sh
gh run view RUN --log > run.log && python3 tools/droplet-check/hosted.py --compare run.log
gh workflow run hosted-check.yml -f targets="pr/N main:SHA"
```
