# tools/scan — the malicious-code scan

The rules, verdicts and capability diff of the registry's scan, as a
`#![total]` Rattle crate (`registry_scan`). No IO: the shell is
`tools/validate --scan` (`tools/validate/src/scan.rt`). What it checks, and what
it does not, is in [SECURITY.md](../../SECURITY.md).

Run from the registry checkout. Use absolute paths because Bazel starts
the validator in its runfiles directory. The example assumes a
[complete archive cache](../../PUBLISHING.md#validate-and-open-a-pull-request)
at `/tmp/cache`.

```sh
bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache --scan

# Include provenance
upstream=$(mktemp -d)
python3 -I tools/scan/fetch_upstream.py . "$upstream" &&
    bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache --scan --upstream "$upstream"
```

To scan individual fixtures, repeat `--fixture` for each archive.

```text
bazel run //tools/validate:validate -- "$PWD" --fixture <module> <version> <prefix> <file.tar.gz> ... \
    [--catalog <file>] [--allowlist <file>] [--upstream <dir>]
```

It reads every archive in memory: `rattle_gzip` decompresses, `rattle_tar`
lists the members, and a second header walk here reads what `rattle_tar` does
not expose (mode bits, link targets, PAX `linkpath`, GNU `K` records). If the
two readers disagree about the sequence of member names and data offsets,
the scan reports `tar-reader-disagree`. For example, `rattle_tar` counts a
GNU long link target record as an extra member. Nothing is extracted to disk.

Other programs unpack the same archives, Bazel first of all, and they don't all
read odd headers the same way. The walk checks the format rules in
[SECURITY.md](../../SECURITY.md#one-plain-form-of-archive) and reports each
violation as `tar-odd-header:<what>`. A bad checksum can stop the walk early
with `tar-bad-header` alone. The duplicate check folds ASCII letters, `ſ` and the Kelvin sign only.
Names outside ASCII get a separate finding for manual review.

## What is proved

Every function in the crate is `#![total]`: it terminates and cannot panic,
overflow or index out of range, on any input, including hostile archives. In
addition these contracts are proved (`specs/Lib.antt` says what they mean):

| Function | Contract |
|---|---|
| `verdict` | PASS (`true`) implies `specs.unallowed keys allow ≡ []`, and implies `specs.AllAllowed keys allow`: **every finding is allowlisted**. The second follows from the first by the lemma `all-allowed` in `proofs/VerdictLaws.antt`. The shell uses this function for each finding's line and for the overall result, and fails if the two disagree. |
| `unallowed` | Returns exactly `specs.unallowed keys allow`, the findings no entry covers, in order. |
| `allowed` | Returns exactly `specs.member key allow`. |
| `new_caps` | The capability-diff rule: for each capability, the result has it **iff** the current version has it and the previous one did not. Each such capability becomes a `new-cap-*` finding. |
| `stays_inside` | The rule on link targets: the result is `specs.stays_from 0 true kinds`, i.e. walking the path's segments from the archive root never climbs above it at any point (not only at the end). `resolves_inside` feeds it the segments of the link's directory and target. |
| `no_up` | The rule on member names: the result is `specs.no_up_from true kinds`, i.e. no `..` segment. `contained` adds "not empty, not absolute". |

## What is tested, not proved

* **Every detection rule** — the byte-level comment strippers, the Starlark,
  `.bazelrc`, AnTT and source matchers, the binary, blob, minified-line, size,
  mode and text-trick checks, the header walk and the claim checks. Their
  totality is proved; that they find what they should is tested:
  * by the fixture corpus in `testdata/` — at least one case per
    finding id in `tools/ci/checks.json` (a genrule that curls, a repository rule that downloads and executes,
    `--action_env`/`--remote_cache`/foreign `--registry`, a Trojan Source
    branch, a zero-width identifier, a Cyrillic homoglyph, a build file, a
    source file and a proof with one odd byte in a comment, two that start like
    a binary, a `genrule` in an `.scl` file, a prelude, an included
    `.MODULE.bazel` file, the same files under names in another case, under a name outside
    ASCII and behind links, names that would end a line of the report, a
    dependency behind a string, a symlink and a hard link escaping the prefix, `..` and absolute paths, setuid, a device node, an
    executable non-script, content after the end of the archive, a corrupt
    header, about a hundred archives with one odd header each, a committed ELF and `.so`, Zstandard, LZ4 and Brotli files, a program named `.png`, pictures
    that don't end where they should, a folder's files with one new, changed, renamed or missing, a 1.2 MB file, a base64 blob, a minified
    line, a new `net` capability in a patch version, `fs`/`os`/`net`/`env`
    imports hidden in nested `use std::{...}` groups (behind a raw identifier
    or a macro's `$a`, too, and pure ones that must not count), a group whose
    expansion passes its limit (`use-groups-large`: more than four times the
    file's squeezed size plus 64 KiB), an undisclosed
    `#[unconfined]` under a `#![total]` claim, an axiom, unproved modules,
    `proved = False`, foreign code, a tarball that differs from its tag, one
    missing a file of its tag, an empty one, the two tar readers disagreeing,
    every remaining build, flag, capability and claim rule, a missing and a
    non-gzip artifact, and a clean and an allowlisted module that must pass). `run_fixtures.py` checks
    each expected finding is reported, some near-misses are not (`axiom` in a
    comment; `tar-link-escape` for a link that stays inside the prefix, which is
    only a `tar-link`), and the clean cases pass;
  * differentially against `tools/ci/scan.py`, the copy CI runs: on every
    registry artifact (with provenance) and every fixture case, the two print
    byte-identical output (`tools/ci/differential.py`, which also covers
    `tools/check/testdata`);
  * by the archive fuzzer, which runs GNU tar and Python tarfile, plus
    BusyBox and bsdtar when installed. Each successful extraction must
    match the scanner. The fuzzer counts refusals separately, unless other
    files were unpacked by then, and fails on a signal or a timeout. Bazel and the Rattle comparison are opt-in. After a change
    to the archive reader, run this from the repository root on a fresh
    Linux box with the validator built.

        python3 -I tools/scan/testdata/fuzz_tar.py . /tmp/fuzz-tar --bazel 9.3.1 --bazel 9.4.0 --rattle bazel-bin/tools/validate/validate

* **The shell** (`tools/validate/src/scan.rt`) is not total and has no
  contracts beyond memory safety: it reads files, orders jobs, and prints.
* **`with_sets`**, which puts one finding for a whole folder in place of those
  it stands for when the allowlist has exactly that one, is tested. The proved
  verdict covers the findings it returns.
* **`seg_kind`**, which classifies one path segment as nothing, up or down, is
  tested; the walks over its output are proved.

## Files

* `src/lib.rt` — the crate.
* `specs/Lib.antt` — what the contracts mean: `member`, `unallowed`,
  `AllAllowed`, `stays_from`, `no_up_from`.
* `proofs/` — loop invariants (`Invariants.antt`) and the `all-allowed` lemma
  (`VerdictLaws.antt`).
* `fetch_upstream.py` — writes `<module>@<version>.tar` (git archive of the tag
  or mirror pin) for `--upstream`. Runs only `git ls-remote`, `git clone
  --no-checkout`, `git fetch` and `git archive`; `--cache <dir>` keeps the
  clones (CI caches them between runs).
* `testdata/make_fixtures.py`, `testdata/run_fixtures.py` — the malicious corpus
  (generated, so no binaries are committed) and its checker.
* `testdata/fuzz_tar.py` — looks for an archive that the scan accepts and that
  another program unpacks differently.
