# How entries are trusted

Every check below, and the malicious-code scan with provenance, runs on every
entry, on every pull request and every push to `main` — nothing is taken on
faith. For each entry, `tools/validate` checks that:

* the registry has `bazel_registry.json`, a well-formed scan allowlist and a
  catalogue that parses, and each module's `metadata.json` parses and lists its
  versions;
* `source.json` parses and carries `url` and `integrity`;
* the integrity is a well-formed `sha256-<base64>` string — a malformed one is a
  *worse* failure than a wrong one, because Bazel reports it as a download error
  and sends whoever hits it looking at their network;
* `MODULE.bazel` declares exactly that name and version, read from the
  `module(...)` call alone and not from a `bazel_dep` further down the file;
* the version appears in the module's `metadata.json`, and every version listed
  there has a directory;
* the artifact's bytes hash to the recorded integrity;
* the archive opens, and contains `MODULE.bazel` at `strip_prefix`;
* **that `MODULE.bazel` is byte-for-byte the one recorded beside the entry.**

The last check is the one most registries do not make. Bazel resolves against
the registry's copy of a `MODULE.bazel` and then builds the archive, so if the
two disagree, consumers resolve one file and compile another. Checking only that
the file is *present* at `strip_prefix` cannot see that; this catches a single
added space.

```bash
bazel run //tools/validate:validate -- .                          # structure only
bazel run //tools/validate:validate -- . --artifacts /tmp/cache   # everything
```

Without `--artifacts` it reports each entry as "integrity unchecked". With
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

## Mirrors the author approved

A mirror (`"mirror": true` in `site/catalog.json`) says where the bytes come
from: upstream publishes no release asset, so this registry hosts a repack of a
pinned commit. It does not say the author was asked. When the upstream author
has explicitly said yes to the listing, the catalogue records where, and the
site shows an **author approved** pill next to **mirrored** that links to it:

```json
"mirror_approval": "https://github.com/<owner>/<repo>/issues/<n>#issuecomment-<id>"
```

`tools/validate` (and its Python copy) accepts it only on a mirror, only as a
link to one comment (`issues/<n>` or `pull/<n>`, nothing after the comment id),
and only in a repository of the module's upstream owner, the owner in its
catalogue `repo`. Each has a fixture in `tools/check/testdata`.

What it means: the upstream author agreed to this listing, in the comment it
links. What it does not mean: the author does not maintain the entry, has not
reviewed the repack, and has not published a release; the archive is still
this registry's, under the same checks as every other mirror. An explicit yes
counts; a reaction, a thank-you, or merging a packaging pull request does not.
`maintainers` in `metadata.json` stays empty unless the author asks to maintain
the entry, and a module that moves to the author's own release asset stops
being a mirror and drops the field.
