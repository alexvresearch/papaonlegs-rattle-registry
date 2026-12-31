# Security

This registry indexes other people's code. A module here can be malicious, or
can become malicious in a later version. This file says what the registry
checks before it serves a version, what it does **not** check, how to
acknowledge a legitimate finding, and how to report a malicious module.

## The real guarantee, and what the scan adds

Rattle's own guarantee is strong but narrow. A crate marked `#![total]` is
checked by the compiler to terminate, never panic and **do no IO**; a function
that can touch the outside world has to say `#[unconfined]` in its own
signature, and a build fails unless every proof obligation is discharged. That,
plus reading a module's proofs, is the guarantee. Nothing below replaces it.

The scan covers what that guarantee does not reach:

| | What it looks at | Why the compiler cannot |
|---|---|---|
| 1 | **Build-time code execution**: `genrule`, `sh_binary`/`sh_test`, `ctx.actions.run`/`run_shell`, `repository_ctx.execute`/`download`, repository rules and module extensions, `local_path_override`/`local_repository`, `git_override`/`http_archive` and version overrides that name another registry or patch a module (and any override used under another name), `register_toolchains`, a `bazel_dep` on a module in neither this registry nor the BCR, files that decide which Bazel runs (`tools/bazel`, `.bazeliskrc`, a `.bazelversion` that is more than a version), and every `.bazelrc` flag but [a short list of harmless ones](#bazelrc-and-launchers), with `--registry` pointing anywhere unexpected | Bazel runs these before or around compilation; no proof covers them |
| 2 | **The capability surface of the code**: `#![dialect(Rust)]` and `.rs` files, `unsafe`, `extern`/`asm fn`/intrinsics, `#[unconfined]` and `#[partial]` items, and which std IO modules are imported (`std::fs`, `net`, `process`, `env`, `os::*`, `io`), including through nested `use std::{...}` groups (a file whose groups would expand past four times its size plus 64 KiB is reported as `use-groups-large` instead); a file whose `use` renames `std`, names `std::os` or `std::os::unix`, or takes all of one of the three with `*`, or where a macro's variable stands for part of such a path, counts as using all of them, since the other names aren't followed. The scan reads text and runs nothing, so a macro can still put a path together in ways it does not see — summarised per version as `pure` / `io` / `fs` / `net` / `process` / `env` / `os` / `unsafe` / `dialect`, and checked against the proof mark and caveats in `site/catalog.json` | `#[unconfined]` is allowed; the question is whether the module *says* it does IO |
| 3 | **Proof escape hatches**: `axiom` and `Prim.Axiom` in AnTT files; `axioms = [...]`, `unproved = [...]`, `unproved_tests = [...]`, `proved = False`, `proves_on_build = False` and `rattle_logic(...)` in Bazel files; foreign functions (`extern "C"`, `asm fn`), whose contracts become axioms | These are legitimate features; a verdict that rests on them trusts more than it appears to |
| 4 | **Supply-chain diffs**: each version's capabilities and escape hatches against the preceding version in release and prerelease order. A release also compares with the preceding release, skipping prereleases. Versions that differ only after a `+` rank the same, as in Bazel, and are not compared with each other | A patch release that quietly gains `net` is the classic attack |
| 5 | **Tarball hygiene**: one top-level directory equal to `strip_prefix`; no absolute paths or `..`; no symlink or hard link (`tar-link`: a link gives a file a second name, so a `BUILD.bazel` that points to `notes.txt` would be scanned as a text file), above all none resolving outside the prefix (`tar-link-escape`); no file name with a character outside ASCII (`tar-name-non-ascii`: a disk that ignores case, as a Mac's does, takes a few of them for plain letters, so `ſrc/lib.rt` opens as `src/lib.rt`); no device or FIFO entries; no setuid/setgid/sticky bits; no executable bit on a file that does not start with `#!`; no file that is neither text nor a picture or web font (`binary:<path>`, [below](#files-that-arent-text)); no program or archive of a known kind, by its first bytes or its extension (ELF, Mach-O, PE, `ar`, zip/jar/whl, gzip, xz, 7z, wasm; a build or source file that starts like one is read all the same); no file over 1 MiB; no run of 256+ base64 or hex characters; no line over 1000 bytes in a code file; nothing after the archive's end, no header that fails its checksum, headers in the supported formats (`tar-odd-header:<what>`, [below](#one-plain-form-of-archive)), and agreement between the registry's two tar readers on the sequence of member names and data offsets | An extractor, a build or a reviewer can be shown something different from what the scan read |
| 6 | **Text tricks** in every text file: Trojan Source bidi controls (U+202A–U+202E, U+2066–U+2069), zero-width characters (U+200B–U+200D, U+2060, and U+FEFF anywhere but the start), in code and build files also other characters that show as nothing or end a line unseen (U+00AD, U+034F, U+061C, U+115F, U+1160, U+17B4, U+17B5, U+180B–U+180F, U+200E, U+200F, U+2028, U+2029, U+2061–U+2064, U+206A–U+206F, U+2800, U+3164, U+FE00–U+FE0E, U+FFA0, U+FFF9–U+FFFB, U+E0000–U+E007F and U+E0100–U+E01EF, and U+FE0F where no picture stands before it: after ASCII, another selector or nothing), and words mixing ASCII letters with Cyrillic or Greek ones. A build or source file, C and assembly included, that isn't plain text (it holds a NUL, or a byte that isn't valid UTF-8) is reported as `text-odd-bytes` and read all the same; any other file that isn't text [is reported](#files-that-arent-text) and not searched for these | The compiler sees different code from the reviewer |
| 7 | **Provenance** compares each archive file by file against `git archive` of the author's `v<version>` tag or the mirror's pinned commit. Both use the repository and optional subdirectory in `metadata.json`'s `homepage`. When `site/catalog.json` names a `repo`, the validator checks that `homepage` links that same GitHub repository or a folder in it. | A release asset is uploaded separately from the tag, so it can differ from the reviewed source |

For a mirror, `mirror_pin` in `site/catalog.json` names the upstream commit,
also recorded in the mirror release notes. A single string covers every
version. An object covers only the versions it names. The commit must be
reachable from an upstream branch or tag, since GitHub can also serve fork
commits through the parent repository.

A modified mirror must describe the change in its version's `mirror_patch`
entry and ship the diff as `MIRROR.patch`. The module page shows the
description. A mirror with a missing or blank patch entry must match its
pin and contain no `MIRROR.patch` (`claim-mirror-*`).

The scan checks the downloaded archive. To limit how Bazel can change or
reinterpret it, `tools/validate` requires the release filename to end in
`.tar.gz` or `.tgz`. Each version directory may contain only `MODULE.bazel`
and `source.json`. The only fields allowed in `source.json` are `url`,
`integrity` and optional `strip_prefix`, all strings. This excludes fields
such as `patches`, `overlay`, `mirror_urls` and `archive_type`.

What a file is read as goes by its name, in any case: a disk that ignores case,
as a Mac's does, opens `build.bazel` when Bazel asks for `BUILD.bazel`. Such a
disk also takes `ſ` (U+017F) for `s` and the Kelvin sign (U+212A) for `k`, and so
does the scan.

Every finding has an id, `<rule>` or `<rule>:<path>` (for example `cap-net`,
`build-genrule:BUILD.bazel`, `tar-link-escape:escape`), and fails the scan
unless it is allowlisted. The scan prints each one as `allowed` or
`unacknowledged`, not as `FAIL`: a finding is something a reviewer has to look
at, not a verdict that the module is malicious. Many are disclosures (a
capability, a proof escape hatch, a `local_path_override`, another
file name outside ASCII) that need an allowlist entry with an honest reason. Others (provenance,
tar tricks, binaries, text tricks, names that can pass for another, build-time
execution, claim mismatches) are problems to fix. The `rattle-validate (droplet)` comment on a pull request
sorts them by module.

The comment flags every unacknowledged `tar-link` for manual review. A link
can point through other links, so the absence of `tar-link-escape` alone
does not establish where it ends. Check the entire chain and read the target
under every name the build can use. Only acknowledge a link that stays inside
the module and explain why it is safe. The comment offers no suggested
allowlist entry for links.

The report percent-encodes the bytes of control characters, U+2028, U+2029,
bidi controls and the zero-width characters U+200B–U+200D, U+2060 and
U+FEFF so a name stays on one line. It also
encodes literal percent signs and, for invalid UTF-8, every non-ASCII byte.
This keeps different findings distinct. For example, a newline appears as %0A
and the literal text %0A appears as %250A. Use the original name in JSON.
Labels also escape spaces and colons. Both validators escape @ inside each label
field so the separator remains unambiguous. Fix invalid UTF-8 upstream.

### One plain form of archive

Tar readers can disagree about names and sizes, so Bazel can unpack files
that the scan missed. To reduce that risk the scan checks a subset of the
formats used by `git archive` and GNU tar. Each `tar-odd-header:<what>`
finding identifies a rule in this table.

| `<what>` | What is accepted | What a difference looks like |
|---|---|---|
| `magic` | One of the two usual marks, POSIX `ustar` or GNU tar's old one, and the same one in the whole archive | The mark decides whether a field is part of the name |
| `number` | Octal digits, then spaces or NULs. The device major and minor fields may instead be all NULs | A size that starts with a space is 0 to one reader and 1024 to another |
| `field` | A name in every header, plain text in the first one that is not bzip2's mark, zero padding in text fields and the last 12 bytes, and no prefix in the old GNU format | Bazel's reader looks there for another kind of header, with a shorter prefix. bsdtar looks at the first bytes for another compressed file |
| `type` | Files, folders, links, and the records below | An old kind of file is a folder to some if its name ends in `/` |
| `size` | 0 for folders and links | Some skip a folder's data, others find members in it |
| `padding` | Zeros between a file's end and the next header | Nobody would see what else is there |
| `pax` | `path`, `linkpath`, `mtime`, `atime` and `ctime`, each once and plainly written | With a `size` record some find members in a file's data; `GNU.sparse.name` renames a file |
| `global` | Only the commit id that `git archive` writes | A global `path` renames every file, or none |
| `longname` | GNU tar's records of long names, as it writes them | A name with a NUL in it ends there for some |
| `names` | One record of each kind at most before a member and a member after each, not `x` together with GNU tar's, and a link target only on a hard or symbolic link | Of two names some take the first, others the last |
| `name` | UTF-8 paths without control characters or `\`. Each segment must be nonempty, differ from `.` and `..`, have no drive prefix such as `C:`, not start with `._` and be at most 255 bytes long, the path 4095. Only folders end in `/` | `src/./lib.rt` is a second `src/lib.rt` to Bazel. A Mac's tar unpacks `._x` into `x` |
| `link` | A hard link names an earlier file. A symbolic link uses the same segment rules as files, except that leading `..` segments and names that start with `._` are allowed. The target cannot start with the complete strip prefix as a path component | Bazel before 9.4 may remove that prefix from a relative target |
| `twice` | Each name once after folding ASCII `A`–`Z` to `a`–`z`, `ſ` to `s` and the Kelvin sign to `k`, nothing below a link or a file, and each folder written the same way everywhere, under that comparison | Of a link and a file with one name, GNU tar keeps the last and Bazel the link |
| `end` | Two blocks of zeros or more, and whole blocks | An archive that was cut short |

Names outside ASCII get a separate `tar-name-non-ascii` finding. For example,
`É.txt` and `é.txt` each get that finding even though they do not trigger
`twice`. Before allowlisting such a name, check it manually against the other
paths for collisions under Unicode case folding and normalization.

Read the other archive findings too. A failed checksum can stop the walk
with `tar-bad-header` before it sees the remaining files. `tar-trailing`
flags nonzero data after the end marker or an incomplete header block.
`tar-reader-disagree` means the
two registry readers saw different member names, counts or data offsets.
For example, `rattle_tar` counts a GNU long link target record (`K`) as a
member even when it meets the rules above. Tests compare sample archives
across extractors. Passing these checks cannot guarantee that every extractor
will see the same files.

If your archive fails, make it with `git archive`. With GNU tar, use a clean
checkout and `--owner=0 --group=0`, because a large user or group number gives
`number` or `pax`. A link such as `CLAUDE.md -> ./AGENTS.md` gives `link` with
either: change it to `AGENTS.md` in the repository, not only in the archive.

## How it runs

* **`tools/scan`** (Rattle) is the scanner. Its rules, the capability diff and
  the verdict are a `#![total]` crate, read archives in memory with
  `rattle_gzip` and `rattle_tar`, and extract nothing. The IO shell is
  `tools/validate --scan`. Run it from the registry checkout with a
  [complete archive cache](PUBLISHING.md#validate-and-open-a-pull-request),
  here at `/tmp/cache`.

  ```sh
  bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache --scan
  # Include provenance
  upstream=$(mktemp -d)
  python3 -I tools/scan/fetch_upstream.py . "$upstream" &&
      bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache --scan --upstream "$upstream"
  ```

  What is proved, and what is only tested, is in
  [`tools/scan/README.md`](tools/scan/README.md).

* **`tools/ci/scan.py`** runs on every pull request and every push to `main`,
  through `tools/ci/validate.py`, over every artifact. A hosted runner cannot
  build Rattle from source, and this public repository will not use a
  self-hosted runner, so CI runs a dependency-free Python copy of **every** rule,
  provenance included: CI resolves each tag with `git ls-remote`, archives that
  commit with `tools/scan/fetch_upstream.py` (clones are cached between runs,
  and only a missing commit is fetched), and compares file by file. The two
  print byte-identical output on the registry and on every fixture
  (`tools/ci/differential.py`, run where Rattle is built); when they disagree,
  the Rattle tool is right. CI also fails if `tools/scan` can report a finding
  `tools/ci/scan.py` cannot (`tools/ci/check_manifest.py`), checks that
  `security/capabilities.json` (which the site's badges are built from) matches
  the artifacts, and that every malicious fixture in `tools/scan/testdata` is
  caught.
* **The real Rattle validator also runs on the maintainers' build machine**
  for every pull request revision, and on main for the newest commit when a run
  starts; a commit that was overtaken before its turn gets no status of its own.
  It reports as the `rattle-validate (droplet)` commit status, while CI runs the
  Python port ([`tools/droplet-check`](tools/droplet-check)). It is driven from a
  maintainer's machine, so the build machine holds no GitHub token and the
  repository still has no self-hosted runner. Only trusted code is built
  there: `main`'s tools, or a pull request's own tools when it comes from the
  owner's branch. A fork's pull request contributes data only (plain files
  under `modules/`, `bazel_registry.json`, `site/catalog.json` and
  `security/`), and its changes to `tools/` are not run. Its data is checked as a merge
  onto main's: it may change only the modules whose directories it changes,
  and may only add allowlist entries for disclosures of those, never change
  main's. A finding that main's own data also has counts against it only if it
  is about something that it changes. No pull request, not even the owner's, may
  change the files of a version that is on `main`, except for the `url` in its
  `source.json`. Bazel's lockfile holds a hash of that file, so even this change
  stops a project that has a lockfile, on a machine that hasn't cached the old
  file, until the file's line is taken out of the lockfile. A module on `main`
  may only be changed by its `maintainers` in
  `metadata.json`, the owner of its `repo`, and the registry's owner, and only
  the last may remove a version.
  The comment lists changes outside the data paths. A pull request from
  anyone else fails if it mixes these changes with data changes. The check
  ignores `MODULES.md` in both cases, so the list can be updated alongside
  a module.

## What it does not check

This is a heuristic, and a determined author can get past it. In particular:

* It reads imports and attributes, not behaviour. `use std as s; s::fs` is
  caught only through `io`/`#[unconfined]`; code reached through a dependency is
  attributed to the dependency, not to the module that calls it.
* Capabilities are summarised for **shipped** code. Files under `tests/`,
  `test/`, `testdata/`, `examples/` and `benches/` are scanned for every other
  rule, and count towards a version's capabilities where shipped code takes from
  them: by a `mod` or a path attribute outside `#[cfg(test)]`, by a label in a
  `BUILD` file, or as the root of a library (a binary's relative `root` does not
  count). A `rattle_library` that isn't `testonly = True` counts wherever it
  stands. A label is read as written, and in a `BUILD` file also with its values
  filled in; one that Starlark puts together in another way is not followed.
* `BUILD` and `MODULE.bazel` files are expected in a plain form: calls and
  assignments of values written out, joined by `+`, or listed by a comprehension
  over a written list. The scan fills in the names and reads the result; a file
  in another form is `build-not-plain:<file>`. A call that is neither one of
  Rattle's rules nor one the scan knows as harmless or reports already is
  `build-call:<name>:<file>`, as is a harmless name loaded from another file than
  Rattle's. A name loaded under another name is `build-alias:<file>`, as is a
  module given the repository name `rattle`, and a `.bzl` file that defines a
  rule or uses one is `build-bzl:<file>`.
* <a id="bazelrc-and-launchers"></a>`.bazelrc` in a dependency has no effect
  on a consumer's build, and Bazel ignores overrides in a non-root module;
  both are still reported, because someone will build the module on its own.
  A `.bazelrc` is quiet only about `--incompatible_strict_action_env`,
  `--test_output`, `--test_timeout`, `--keep_going`, `--jobs`,
  `--experimental_convenience_symlinks`, `--enable_bzlmod`,
  `--sandbox_default_allow_network=false`, `--define=checked=off` (with
  `checked=take` Rattle would take proofs without checking them) and
  `--symlink_prefix` with `/` or a path that stays inside the folder, on a
  line for `build`, `test`, `common`, `run`, `query`, `fetch` or `mod`, and
  about a
  `--registry` that names a known one. Any other flag, and every `startup`
  flag, is `bazelrc-flag:<name>:<file>`.
* A `bazel_dep` is judged by name only: this registry's modules, `rattle`
  itself (which is in no registry), and the BCR modules listed in
  `security/allowlist.json` (CI checks that each exists in the BCR).
  Rattle has no version to name: a `bazel_dep` on `rattle` that gives one is
  `dep-rattle-version:<file>`, in the `MODULE.bazel` at the top and in any
  `*.MODULE.bazel`.
* Provenance trusts GitHub to serve the repository a module's `metadata.json`
  names: it shows the artifact is that tag's source, not that the tag's source
  is benign.
* It doesn't look inside pictures and web fonts, so other data can be stored in
  one that is well formed at its start and end.
* Nothing here reviews a module's proofs or specifications. A `#![total]` crate
  with a weak spec is still weak.

## Rust dialect

Any module may use `#![dialect(Rust)]` (or ship `.rs` files), the registry's
own included. It is accepted when it is disclosed, in three places:

* the scan's `dialect` capability, which the site shows as a badge on each
  version;
* an entry in `security/allowlist.json` for the `cap-dialect` finding, with an
  honest reason;
* `caveats` in `site/catalog.json` that say the module uses the Rust dialect
  (otherwise the scan also reports `claim-dialect-undisclosed`).

Rust-dialect code is unconfined by default, so a reader should weigh it like
`#[unconfined]` code. `rattle_crypto` 0.1.0 and 0.2.0, for example, are Rust
dialect and are marked that way.

## Files that aren't text

Every file that isn't UTF-8 text, or that holds a NUL byte, is reported as
`binary:<path>`, unless it is a PNG, JPEG, GIF, WebP, WOFF or WOFF2 file. That
goes by what the file holds: the format's mark at the start, and its end, or the
length it states, where the file ends. The scan doesn't look inside such a file.
The name can't help a file: a program called `logo.png` is reported, and so is a
picture called `logo.so`.
A build or source file that isn't text is reported as `text-odd-bytes` and read
all the same.

Test data can be many such files. One allowlist entry can stand for those
directly in one folder, except for programs and archives of a known kind, which
always need their own:

```
binary-set:<digest>:<folder>
```

The digest is the SHA-256 of the lines that `sha256sum` prints for the files,
in the byte order of their names. A new, changed, renamed or missing file gives
another digest. Then the entry fits no longer, and the scan reports each file
again. Files directly in the archive's top folder, and names with an ASCII
control character or a backslash, always need their own entry. An archive with two files
under one name, or with a file outside its top folder, can't have an entry for a
folder. This writes the finding for every folder that can have one, with the
files and their digests:

```bash
python3 -I tools/ci/scan.py . --artifacts /tmp/a --binary-sets-out /tmp/sets.json
```

Look at what the files are before you accept them, and unpack compressed ones.

## Acknowledging a finding

Add an entry to [`security/allowlist.json`](security/allowlist.json):

```json
{
  "module": "curdle",
  "version": "0.1.0",
  "finding": "cap-net",
  "reason": "curdle is an HTTP/1.1 + TLS 1.3 client: TcpStream in cli/src/main.rt is its purpose."
}
```

* The key is the module, the **exact** version and the exact finding id, with
  its percent-escapes undone: the scan prints `proofs/100%.antt` as
  `proofs/100%25.antt`, and the entry needs the first. There are no wildcards: a new version has to be acknowledged
  again, which is the point of the supply-chain diff.
* The `reason` is required (at least ten letters (a to z) or digits) and should say what the code
  does and why that is expected, so that a reviewer can check it.
  `tools/validate` rejects an allowlist with an entry that lacks one.
* In a pull request for your own module you can acknowledge its **disclosures**:
  `cap-*`, `hatch-*`, `claim-*-undisclosed`, `build-local-path`, and
  `tar-name-non-ascii` if the name can't pass for another. Any other finding is a
  problem, and only a maintainer of this registry can accept one, or add a name
  to `bcr_modules`.
  If the module needs it, explain why in the pull request. The registry owner
  can review the exact archive and submit the exception and version together.
  An exception on `main` for an unpublished version could accept a different
  archive with the same finding.
* Never allowlist something you have not read. If a finding looks deliberate —
  a capability the module has no business having, a binary nobody can explain,
  hidden text — do not allowlist it; report it.
* An IO capability in a module whose catalogue entry claims `#![total]` or
  `#![never_panics]` also needs the caveats to say so: the word `IO` for
  `io`/`fs`/`net`/`process`/`env`/`os`, `unsafe` and `dialect` for those, and
  `total(derives)` or `not total` for a library crate root that lacks the
  claimed mark. The mark is read from the root of every `rattle_library` that
  isn't `testonly`, outside every bracket; `claim-root-unread` means the scan
  couldn't tell which file that is. Fix the caveats rather than allowlisting a
  `claim-*` finding when the catalogue is simply out of date.
* After changing artifacts or rules, regenerate the site's capability data:
  `python3 -I tools/ci/scan.py . --artifacts <dir> --capabilities-out security/capabilities.json`.

## Reporting a malicious module

Please do not open a public issue for a module you believe is malicious.
Report it privately, with the module, the version, and what you found: through
GitHub's private vulnerability reporting on this repository
(**Security → Report a vulnerability**,
<https://github.com/papaonlegs/rattle-registry/security/advisories/new>).
For a first-party module, its own repository accepts private reports the same
way. Published versions are never rewritten; a confirmed malicious version
is yanked in its module's `metadata.json`, and its artifact's URL is reported
to the host. The site strikes a yanked version out, says why and links no
archive for it, and `install.sh` doesn't choose it.

A yank doesn't reach a project whose `MODULE.bazel.lock` was written before it:
Bazel goes on building the yanked version without saying so. To be told, run
`bazel mod deps --lockfile_mode=refresh`.

If the problem is in Rattle itself, report it to the Rattle project instead.
