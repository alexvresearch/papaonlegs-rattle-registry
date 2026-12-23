# How entries are trusted

Every check below, and the malicious-code scan with provenance, runs on every
entry, on every pull request and every push to `main` — nothing is taken on
faith. For each entry, `tools/validate` checks that:

* the registry has `bazel_registry.json`, a well-formed scan allowlist and a
  catalogue that parses, and each module's `metadata.json` parses and lists its
  versions;
* a version's folder holds `MODULE.bazel` and `source.json` and nothing else;
* `source.json` parses, carries `url` and `integrity`, and holds nothing else but
  `strip_prefix`: Bazel would also obey `patches`, `overlay`, `mirror_urls`,
  `archive_type` or `type`, any of which can change what a consumer builds, and no
  check reads them;
* the integrity is a well-formed `sha256-<base64>` string — a malformed one is a
  *worse* failure than a wrong one, because Bazel reports it as a download error
  and sends whoever hits it looking at their network;
* the url is exactly
  `https://github.com/<owner>/<repo>/releases/download/<tag>/<file>`, in plain
  letters, digits and `-` `.` `_` `+`, so which repository hosts the archive can't
  be read in two ways;
* that file's name ends in `.tar.gz` or `.tgz`: Bazel unpacks an archive by its
  name, and one file can be a gzipped tar read from its start and a zip read from
  its end;
* the archive is hosted in this registry's own repository exactly when the
  catalogue says the version is a mirror (`mirror_pin` covers it); any other
  version is a release asset of the repository the catalogue names (`repo`),
  which the site shows as upstream;
* `homepage` in `metadata.json` links that same repository, or a folder in it:
  the scan compares every release with the source there, so if the two could
  differ, a fork's code would be shown as the upstream author's;
* `MODULE.bazel` declares exactly that name and version, read from the
  `module(...)` call alone and not from a `bazel_dep` further down the file;
* the version appears in the module's `metadata.json`, and every version listed
  there has a directory;
* those versions are listed in the order Bazel resolves them by, lowest first and
  each once, because the site shows the last one as the newest;
* the artifact's bytes hash to the recorded integrity;
* the archive opens, and contains `MODULE.bazel` at `strip_prefix`;
* **that `MODULE.bazel` is byte-for-byte the one recorded beside the entry.**

The last check is the one most registries do not make. Bazel resolves against
the registry's copy of a `MODULE.bazel` and then builds the archive, so if the
two disagree, consumers resolve one file and compile another. Checking only that
the file is *present* at `strip_prefix` cannot see that; this catches a single
added space.

```bash
bazel run //tools/validate:validate -- .                                 # structure only
bazel run //tools/validate:validate -- . --artifacts /tmp/cache          # and every archive
bazel run //tools/validate:validate -- . --artifacts /tmp/cache --scan   # and the scan
```

The scan checks provenance too when it is given the upstream sources
([SECURITY.md](SECURITY.md#how-it-runs)); CI runs all of it. Without
`--artifacts` it reports each entry as "integrity unchecked". With
`--artifacts`, an artifact that is *missing* from the cache is a **failure**, not
a skipped check — asking for integrity checking and then silently not doing it is
how a validator comes to vouch for something it never looked at.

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
every pull request revision and every push to `main`, and reports as the
`rattle-validate (droplet)` commit status, while CI runs the Python port
([`tools/droplet-check`](tools/droplet-check)). Pull requests from forks are
checked with `main`'s tools on their data only; the differential runs there on
every push to `main` and on the owner's own pull requests, so a change to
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
only `maintainers` in `metadata.json` does, and that stays empty unless the
author asks to maintain it. On a mirror (`"mirror": true`, shown as
**mirrored**) the author has also not reviewed the repack, and the mirrored
version is not a release of theirs: its archive is still hosted by this
registry, under the same checks as every other mirror. An explicit yes counts; a
reaction, a thank-you, or merging a packaging pull request does not. When the
author starts publishing release assets, new versions point at those, the
versions already mirrored stay as they are (`mirror_pin` then names them, one by
one), and the field stays: the new versions are not mirrors, but the listing is
still an approved one.
