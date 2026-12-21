# rattle-registry

A lightweight [Bazel module registry](https://bazel.build/external/registry) for
[Rattle](https://github.com/anthropics/rattle) packages.

Rattle's own README lists this as an open question — *"Rattle currently assumes a
monorepo-like setup driven by Bazel and doesn't provide any package registry"* —
so depending on a Rattle library today means a `git_override` with a pinned commit
in every consumer. This registry makes `bazel_dep(name = "…", version = "…")`
resolve instead.

**There is no server.** A Bazel registry is just a directory of JSON and
`MODULE.bazel` files served over HTTP, so this one is served straight from GitHub.
Nothing to deploy, nothing to keep up, no attack surface, and it works from any
fork or mirror.

## Use it

Add the registry to your `.bazelrc` (keep the central registry too, for
`rules_cc` and friends — the order is the lookup order):

```
common --registry=https://raw.githubusercontent.com/papaonlegs/rattle-registry/main
common --registry=https://bcr.bazel.build
```

Then depend on a module normally:

```starlark
# MODULE.bazel
bazel_dep(name = "rattle_crypto", version = "0.3.0")

# The Rattle toolchain itself publishes no versioned releases yet, so it still
# needs an override. Point it at a pinned commit, or a local checkout:
bazel_dep(name = "rattle")
git_override(
    module_name = "rattle",
    remote = "https://github.com/anthropics/rattle.git",
    commit = "<pin a commit>",
    strip_prefix = "rattle",
)
```

## What's in it

| Module | Versions | What |
|---|---|---|
| [`rattle_crypto`](https://github.com/papaonlegs/rattle-crypto) | 0.1.0, 0.2.0, 0.3.0 | SHA-256, HMAC-SHA256, base64 (both alphabets), constant-time compare — plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_tar`](https://github.com/papaonlegs/rattle-tar) | 0.1.0, 0.2.0 | ustar reader: prefix split, pax_global_header, GNU `L` and PAX `x` long names — plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_gzip`](https://github.com/papaonlegs/rattle-gzip) | 0.1.0 | gzip (RFC 1952) framing and CRC-32 around Rattle's verified DEFLATE decoder — plain Rattle, `#![total]` + `#![never_panics]` |

## Publish a version

```bash
python3 tools/publish.py \
    --module rattle_crypto --version 0.2.0 \
    --url https://github.com/you/your-module/releases/download/v0.2.0/your-module-0.2.0.tar.gz
python3 tools/validate.py
```

then open a pull request. `publish.py` downloads the artifact, computes its
integrity, and takes `MODULE.bazel` **out of the archive itself** rather than from
a pasted copy — so a registry entry cannot silently drift from the source it
points at. It refuses to record a version the module does not itself declare.

## How entries are trusted

`tools/validate.py` runs on every pull request and push, and it does not take the
recorded values on faith. For each entry it downloads the artifact, recomputes the
sha256, compares it with the recorded integrity, checks `MODULE.bazel` declares
exactly that name and version, checks the version is listed in `metadata.json`,
and opens the archive to confirm `MODULE.bazel` is really at `strip_prefix`.

That last check matters: a wrong `strip_prefix` passes every hash check and then
fails at the consumer as an unhelpful "module not found".

```bash
python3 tools/validate.py            # fetches and verifies everything
python3 tools/validate.py --offline  # structure only, no network
```

## Two deliberate choices

**Release assets, not auto-generated tarballs.** GitHub's
`/archive/refs/tags/*.tar.gz` URLs are not guaranteed byte-stable — recompression
has changed their hashes before, which would break every pinned integrity at once.
Entries here point at uploaded release assets, which are immutable.

**Versions are never rewritten.** A published `modules/<name>/<version>/` is
immutable; to fix a bad release, publish a new version and add the old one to
`yanked_versions` in `metadata.json`. Consumers pin integrity hashes, so editing a
version in place breaks their builds rather than fixing anything.

## Layout

Standard Bazel registry layout, so any Bazel-compatible tool can read it:

```
bazel_registry.json                        # mirrors (none)
modules/<name>/metadata.json               # homepage, maintainers, versions
modules/<name>/<version>/MODULE.bazel      # taken from the archive
modules/<name>/<version>/source.json       # url + integrity + strip_prefix
```

## Licence

MIT. The modules it indexes carry their own licences.
