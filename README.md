# rattle-registry

> **Unofficial.** This is a community registry. It is not affiliated with or
> endorsed by Anthropic or the Rattle project.

A lightweight [Bazel module registry](https://bazel.build/external/registry) for
[Rattle](https://github.com/anthropics/rattle) packages.

**Browse it: https://rattle.onle.gs** — the same origin serves
the registry and the site, so `--registry=<that URL>` works and a human gets a
page at the same address.

Rattle's own README lists this as an open question — *"Rattle currently assumes a
monorepo-like setup driven by Bazel and doesn't provide any package registry"* —
so depending on a Rattle library today means a `git_override` with a pinned commit
in every consumer. This registry makes `bazel_dep(name = "…", version = "…")`
resolve instead.

**There is no server.** A Bazel registry is just a directory of JSON and
`MODULE.bazel` files served over HTTP, so this one is static files on Firebase
Hosting, generated from this repository. Nothing runs server-side, and the same
files work from any fork or mirror (the repository's raw files on GitHub are a
complete copy).

## Use it

Add the registry to your `.bazelrc` (keep the central registry too, for
`rules_cc` and friends — the order is the lookup order, for each version by
itself, so a dependency that asks for a version only the central registry has
gets it from there):

```
common --registry=https://rattle.onle.gs
common --registry=https://bcr.bazel.build
```

Then depend on a module normally:

```starlark
# MODULE.bazel
bazel_dep(name = "rattle_crypto", version = "0.3.0")

# Rattle itself publishes no versioned releases, and a fresh clone has no compiler
# until ./bootstrap.sh has run, so it has to be a local checkout. Keep this in
# your own MODULE.bazel: bzlmod honours overrides only from the root module.
bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "../rattle/rattle",  # wherever your checkout is
)
```

To get that checkout, beside your project:

```sh
git clone https://github.com/anthropics/rattle.git ../rattle
git -C ../rattle checkout 3237c1496bb7566637d2bacf51c67d8c984d4e56
(cd ../rattle/rattle && ./bootstrap.sh)
```

That is the commit the registry's own tools are built with. A library may need
another one.

## What's in it

See [MODULES.md](MODULES.md), or browse <https://rattle.onle.gs>.

## Publish a version

See [PUBLISHING.md](PUBLISHING.md).

## How entries are trusted

See [TRUST.md](TRUST.md).

## Malicious-code scan

Integrity says an artifact is the one recorded; it says nothing about what is
in it. Every version is also scanned for build-time code execution, its
capability surface (checked against the proof mark it claims), proof escape
hatches, new capabilities since its previous version, tarball tricks, hidden
text, and whether it is exactly the source its tag or mirror pin says. Each
version's capabilities appear as badges on its module page and as a filter on
the front page. [SECURITY.md](SECURITY.md) has what is
checked, what is not, how to acknowledge a finding, and how to report a
malicious module.

## The tooling is Rattle

`tools/validate` is written in [Rattle](https://github.com/anthropics/rattle),
and split in two:

| | What | Marks |
|---|---|---|
| [`tools/check`](tools/check) | every judgement the registry makes, as pure functions | `#![total]` — proved to terminate and never panic |
| [`tools/scan`](tools/scan) | the malicious-code scan's rules, verdict and capability diff, as pure functions | `#![total]`, with the verdict, the capability diff and the path rules proved as contracts |
| [`tools/validate`](tools/validate) | the IO shell: walks directories, reads files, prints lines | none — it cannot have any |
| [`tools/ci`](tools/ci) | a standard-library Python copy of all three, which CI runs because a hosted runner cannot build Rattle | none — differentially tested: on the fixtures and the listed versions it prints the same bytes as the Rattle tools |
| [`tools/droplet-check`](tools/droplet-check) | Python that builds and runs the real `tools/validate` on the maintainers' build machine for every PR revision and for the newest commit of `main`, and posts the `rattle-validate (droplet)` status | none — tested against recorded GitHub responses and a fake build machine |

That split is forced, not stylistic. Rattle's `#[total]` means "it doesn't panic,
and it ends", and the reference adds that total code does no IO; `std::fs::read_dir`
is `#[partial] #[unconfined]`. So the shell *cannot* be total, and the useful
response is to make it as thin as possible. The part that could reach a wrong
verdict is proved; the part left unproved only moves bytes. Rattle makes that
boundary explicit rather than notional — `#[unconfined]` is per-function, so
every function that can touch the filesystem says so in its own signature.

It is built from the modules it validates, resolved through this registry. If an
entry here is wrong, the validator does not build.

## Two deliberate choices

**Release assets, not auto-generated tarballs.** GitHub's
`/archive/refs/tags/*.tar.gz` URLs are not guaranteed byte-stable — recompression
has changed their hashes before, which would break every pinned integrity at once.
Entries here point at uploaded release assets. The releases that this repository publishes from 29 December 2026 on are
immutable. An older one, or an author's where their repository doesn't make releases immutable, can still be replaced;
the recorded integrity hash then refuses the new bytes.

**Versions are never rewritten.** A published `modules/<name>/<version>/` is
immutable; to fix a bad release, publish a new version and open an issue that asks
for the old one to be yanked. The registry's owner then adds it to
`yanked_versions` in `metadata.json`. Editing a version in place fixes nothing:
a consumer with a `MODULE.bazel.lock` gets a checksum error, and one without takes the changed entry without a word.

## Download stats

Download stats are counted against the site, <https://rattle.onle.gs>, not
against this repository.

## Layout

Standard Bazel registry layout, so any Bazel-compatible tool can read it:

```
bazel_registry.json                        # mirrors (none)
modules/<name>/metadata.json               # homepage, maintainers, versions
modules/<name>/<version>/MODULE.bazel      # taken from the archive
modules/<name>/<version>/source.json       # url + integrity + strip_prefix
```

Everything else is tooling and is not part of the registry data: `tools/`,
`site/` (including `site/catalog.json`, the descriptions and tags the web pages
are generated from), `security/` (the scan's allowlist and capability
summary), `third_party/`, the root `MODULE.bazel` and `.bazelrc`. A consumer fetches only
the paths above.

## Licence

MIT. The modules it indexes carry their own licences.
