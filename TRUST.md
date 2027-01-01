# How entries are trusted

Every check below, and the malicious-code scan with provenance, runs on every
entry, on every pull request and every push to `main` — nothing is taken on
faith. For each entry, `tools/validate` checks that:

* the registry has `bazel_registry.json`, a well-formed scan allowlist and a
  catalogue that parses, and each module's `metadata.json` parses and lists its
  versions;
* a version's folder holds `MODULE.bazel` and `source.json` and nothing else.
* `source.json` has just the string fields `url`, `integrity` and optionally
  `strip_prefix`. Extra fields such as `patches`, `overlay`, `mirror_urls`,
  `archive_type` or `type` could change what Bazel builds.
* the integrity is a well-formed `sha256-<base64>` string: Bazel refuses a
  malformed one (`Invalid SHA-256 SRI checksum`) for every consumer of the
  version;
* the url is exactly
  `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>`, in plain
  letters, digits and `-` `.` `_` `+`, so which repository hosts the archive can't
  be read in two ways;
* the release asset's name ends in `.tar.gz` or `.tgz`. Bazel uses the
  filename to choose how to unpack the archive.
* the release URL names this registry's own repository exactly when
  `mirror_pin` covers that version in `site/catalog.json`.
  For every other version, the validator compares the URL's owner and repository
  with the catalogue's `repo`, ignoring ASCII case, if `repo` is a nonempty
  string. A module with both mirrors and author releases must supply `repo`.
  A module with only author releases can omit it, in which case the validator
  has no catalogue repository to compare with.
* when the catalogue supplies `repo`, `homepage` in `metadata.json` links to
  that GitHub repository or a folder in it. This check includes mirrors.
* `MODULE.bazel` declares exactly that name and version, read from the
  `module(...)` call alone and not from a `bazel_dep` further down the file;
* the version appears in the module's `metadata.json`, and every version listed
  there has a directory;
* each version is a Bazel release or prerelease without a `+build` suffix.
  Bazel strips that suffix when it looks up an entry. Versions are listed
  in ascending order, each once, because the site shows the last one as
  the newest.
* the artifact's bytes hash to the recorded integrity;
* the archive opens, and contains `MODULE.bazel` at `strip_prefix`;
* **that `MODULE.bazel` is byte-for-byte the one recorded beside the entry.**

The last check is the one most registries do not make. Bazel resolves against
the registry's copy of a `MODULE.bazel` and then builds the archive, so if the
two disagree, consumers resolve one file and compile another. Checking only that
the file is *present* at `strip_prefix` cannot see that; this catches a single
added space.

```bash
bazel run //tools/validate:validate -- "$PWD"                                 # structure only
bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache          # also check every archive
bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/cache --scan   # also run the scan
```

Without `--artifacts`, the validator reports each entry as "integrity
unchecked". With `--artifacts`, the cache must contain every listed archive
under its URL filename. A missing file fails validation. CI also supplies
the [upstream sources](SECURITY.md#how-it-runs) for the provenance scan.

The site links to `repo` when given and falls back to `homepage` in
`metadata.json`. The [provenance check](SECURITY.md) takes its repository
and optional subdirectory from `homepage`. It compares files against the
pinned commit for a mirror and the `v<version>` tag for an author release.
Even a listing without `repo` needs a GitHub homepage for the upstream
fetcher to obtain those files.

**Where it runs.** `tools/validate` is written in Rattle. Rattle publishes no
prebuilt toolchain and bootstrapping one takes hours, so a hosted CI runner
cannot build it from source, and this public repository deliberately has no
self-hosted runner. CI therefore runs
[`tools/ci/validate.py`](tools/ci/validate.py), a standard-library copy that
makes every one of the same checks, reads JSON, gzip and tar the way the Rattle
libraries do, and prints the same bytes. It is kept honest three ways:

* `tools/ci/differential.py` runs both over the whole registry and every
  fixture on a machine with a bootstrapped Rattle and fails on any byte of
  difference (when they disagree, the Rattle tool is right);
* `tools/ci/checks.json` lists every check, and CI fails if the Rattle sources
  print a message or finding the Python copy cannot, or a check has no fixture;
* `tools/check/testdata` breaks a registry once per check, and CI shows each one
  rejected with its own message.

The real Rattle validator also runs on the maintainers' build machine for
every pull request revision and for the newest commit of `main`, and reports as the
`rattle-validate (droplet)` commit status, while CI runs the Python port
([`tools/droplet-check`](tools/droplet-check)). Pull requests from forks are
checked with `main`'s tools on their data only; the differential runs there on
the newest commit of `main` and on the owner's own pull requests, so a change to
`tools/` that alters a verdict without changing a message is caught on the
pull request that makes it.

## Entries the author approved

Listing a module here does not mean its author was asked. When the upstream
author has explicitly said yes to the listing, the catalogue records where,
and the site shows an **author approved** pill that links to it. This holds
for a mirror and for a module that points at the author's own release asset
alike:

```json
"author_approval": "https://github.com/<owner>/<repo>/issues/<n>#issuecomment-<id>"
```

The link is to one issue, pull request or comment:
`https://github.com/<owner>/<repo>/(issues|pull)/<n>`, optionally followed by
`#issuecomment-<id>` and nothing else. Link the comment where the author said
yes; link the bare issue or pull request only when the author opened it
themselves and it records their agreement. `tools/validate` (and its Python
copy) accepts nothing after `<n>` but that one fragment, and only a link in a
repository of the module's upstream owner, the owner in its catalogue `repo`.
Each has a fixture in `tools/check/testdata`.

What it means: the upstream author agreed to this listing, where it links. What
it does not mean: it does not make the author a maintainer of the entry, which
only `maintainers` in `metadata.json` does. That stays empty, on a mirror too,
unless the author has agreed in public to be named there, and it names the
GitHub account that said so. A reaction, a thank-you or a merged packaging pull
request does not establish approval. Even explicit approval of a listing says
nothing about whether the author reviewed a repack. When the author starts
publishing release assets, new versions point at those. Previously mirrored
versions keep their archives and pins, and the listing keeps its approval.

`"mirror": true` means at least one version is a mirror. The **mirrored**
badge in the page header follows the last version listed in `metadata.json`.
When the page has both kinds of version, the version table marks each mirror.

## Proof results anybody can check

[`site/proofs.json`](site/proofs.json) holds what came of building listed
versions with their proofs on. The [`proofs`](.github/workflows/proofs.yml)
workflow builds them on GitHub's machines, one version to a machine, and each
result links its run. It writes nothing here: results come in by pull request,
and a failed build, or a version that runs code while it is loaded or built,
is read by a person first. A version that was proved, or that builds with
nothing proved, says so on its library's page; a failed build is on no page.
The site serves the file as
[`/proofs.json`](https://rattle.onle.gs/proofs.json). The file's `about` says what each word means. In
short:

* **proved** means that the contracts hold, not that they say enough. An
  entry's `assumptions` (axioms, unproved parts, the Rust dialect, `unsafe`)
  are taken on trust.
* **failed**, in a run, means that at least one target of the version didn't
  build with this registry's pinned compiler. The listed library itself may be
  fine: if a version has a target with the module's name, the entry's note says
  whether that target was built. In the file it reads `not-with-this-compiler`.
* A time limit or a lost machine is no result, and says nothing about the
  version.

To run one yourself, use a machine that you can throw away, since it builds
other people's code. You need Bazel, and beside the checkout
[anthropics/rattle](https://github.com/anthropics/rattle) at the entry's
`compiler`, with its compiler built. Building the compiler takes hours, and the
run itself is not quick: with nothing from a cache, `rattle_words` 0.2.0 took
about 50 minutes on 4 processors and 8 GB.

```sh
git clone https://github.com/papaonlegs/rattle-registry && cd rattle-registry
python3 tools/proofs/proofs.py run NAME@VERSION --root . --toolchain ../rattle/rattle --work /tmp/proof --out row.json
```
