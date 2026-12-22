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
`rules_cc` and friends — the order is the lookup order):

```
common --registry=https://rattle.onle.gs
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
| [`rattle_crypto`](https://github.com/papaonlegs/rattle-crypto) | 0.1.0, 0.2.0, 0.3.0, 0.3.1 | SHA-256, HMAC-SHA256, base64 (both alphabets), constant-time compare — 0.1.0 and 0.2.0 Rust dialect; from 0.3.0 plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_tar`](https://github.com/papaonlegs/rattle-tar) | 0.1.0, 0.2.0, 0.2.1 | ustar reader: prefix split, pax_global_header, GNU `L` and PAX `x` long names — plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_gzip`](https://github.com/papaonlegs/rattle-gzip) | 0.1.0, 0.1.1 | gzip (RFC 1952) framing and CRC-32 around Rattle's verified DEFLATE decoder — plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_journal`](https://github.com/papaonlegs/rattle-journal) | 0.1.0, 0.2.0, 0.2.1 | durable append-only journal: framing, CRC-32C, torn-tail recovery, crash-atomic batches (0.2.0), atomic snapshots — pure half `#![total]` |
| [`rattle_http`](https://github.com/papaonlegs/rattle-http) | 0.1.0 | routing table (404/405 with `allow`) and urlencoded form decoding on top of `exo_http_rt` — pure, every function `#[total]` |
| [`rattle_time`](https://github.com/papaonlegs/rattle-time) | 0.1.0, 0.1.1 | UTC civil dates: epoch ↔ Gregorian, strict RFC 3339 format/parse, weekdays, leap years — plain Rattle, `#![total]` + `#![never_panics]` |
| [`rattle_mcp`](https://github.com/papaonlegs/rattle-mcp) | 0.2.0, 0.2.1 | Model Context Protocol server: JSON-RPC 2.0, lifecycle, tools with JSON Schema, stdio and Streamable HTTP — core `#![total]`, IO shell not; JSON from `coilson` |
| [`rattle_store`](https://github.com/papaonlegs/rattle-store) | 0.1.0 | durable typed record store on `rattle_journal`: composite keys, unique and secondary indexes, atomic multi-table batches, recovery, checkpoints — pure core `#![total]` |
| [`rattle_toml`](https://github.com/papaonlegs/rattle-toml) | 0.1.0, 0.1.1 | TOML 1.0 parser: value tree, typed getters, line/column errors, proved distinct keys — plain Rattle, `#![total]` + `#![never_panics]`; floats via `coilson` |
| [`coilson`](https://github.com/iluebbe/coilson) | 0.1.2 | verified JSON (RFC 8259), `#![total]` — **mirrored**, upstream publishes no release asset |
| [`curdle`](https://github.com/oddurs/curdle) | 0.1.0 | verified HTTP/1.1 + TLS 1.3 client, `#![never_panics]` — **mirrored** |
| [`exo_http_rt`](https://github.com/bigthonk/exograph/tree/main/rattle/rt/crates/exo_http) | 0.1.0 | verified HTTP/1.1 server transport (RFC 9112 parser, responses, keep-alive) — parse/response/policy `#[total]` — **mirrored**, standalone repack of a monorepo folder |
| [`coilregex`](https://github.com/iluebbe/coilregex) | 0.1.0 | verified byte regex engine, POSIX leftmost-longest, `#![total]` — **mirrored**, upstream publishes no release asset |

## Publish a version

Fetch the artifact, then publish it:

```bash
curdle -L -o /tmp/a/your-module-0.4.0.tar.gz \
    https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz

bazel run //tools/publish:publish -- \
    --module your_module --version 0.4.0 \
    --url https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz \
    --artifact /tmp/a/your-module-0.4.0.tar.gz \
    --registry $PWD

bazel run //tools/validate:validate -- . --artifacts /tmp/a --scan
```

`--scan` runs the malicious-code scan described in [SECURITY.md](SECURITY.md)
over every artifact. Any finding fails it until it is fixed or acknowledged,
with a reason, in `security/allowlist.json`. Then refresh the capability
badges the site shows:

```bash
python3 -I tools/ci/scan.py . --artifacts /tmp/a --capabilities-out security/capabilities.json
```

Then add the module to `site/catalog.json` — a description, two to four
`tags` saying what kind of library it is (the site's front page filters on
them; reuse existing tags where they fit), and the `proof` mark its source
declares — and open a pull request. The catalogue's own `_comment` and
[the add page](https://rattle.onle.gs/add/#catalog) say what each field means.

Any module may use `#![dialect(Rust)]` if it says so: the scan's `dialect`
badge shows it, a `cap-dialect` entry in `security/allowlist.json` gives an
honest reason, and the catalogue `caveats` say it is Rust dialect. See
[SECURITY.md](SECURITY.md#rust-dialect).

`publish` takes the artifact as a **local file** rather than downloading it.
Fetching is [`curdle`](https://github.com/oddurs/curdle)'s job — a formally
verified Rattle HTTP/1.1 + TLS 1.3 client that already does redirect following,
CA loading and chunked decoding, all proved. Writing any of that here would mean
owning unproved network code in order to replace proved network code.

It takes `MODULE.bazel` **out of the archive itself**, never from a copy supplied
alongside, so an entry cannot begin life already drifted from the source it
points at. **It refuses to record a version the module does not itself declare**,
and refuses to overwrite a `metadata.json` it cannot parse — the difference
between creating a module and destroying one.

Members of `metadata.json` that `publish` does not know about — `maintainers`,
`repository`, `yanked_versions`, anything added later — are read and written back
through the JSON tree, so they survive untouched. Their formatting becomes
canonical rather than pretty, since the writer is canonical; the structure is
preserved exactly.

## How entries are trusted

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
| [`tools/ci`](tools/ci) | a standard-library Python copy of all three, which CI runs because a hosted runner cannot build Rattle | none — differentially tested against the Rattle tools, byte for byte |
| [`tools/droplet-check`](tools/droplet-check) | Python that builds and runs the real `tools/validate` on the maintainers' build machine for every PR revision and push to `main`, and posts the `rattle-validate (droplet)` status | none — tested against recorded GitHub responses and a fake build machine |

That split is forced, not stylistic. Rattle's `#[total]` means "it doesn't panic,
and it ends", and the reference adds that total code does no IO; `std::fs::read_dir`
is `#[partial] #[unconfined]`. So the shell *cannot* be total, and the useful
response is to make it as thin as possible. The part that could reach a wrong
verdict is proved; the part left unproved only moves bytes. Rattle makes that
boundary explicit rather than notional — `#[unconfined]` is per-function, so
every function that can touch the filesystem says so in its own signature.

It is built from the modules it validates, resolved through this registry. If an
entry here is wrong, the validator does not build.

### Before the Python validator was deleted

The Rattle one was checked against it on the real registry — same verdicts, and
then seven deliberately corrupted copies, each of which must be caught with the
right diagnosis:

| Corruption | Caught as |
|---|---|
| one flipped byte in an artifact | integrity mismatch |
| the recorded `MODULE.bazel` drifts by a single added space | the entry has drifted from its source |
| `strip_prefix` off by a version suffix (passes every hash check) | no `MODULE.bazel` at `strip_prefix` |
| `MODULE.bazel` declaring `9.9.9` in a `0.1.0` directory | declares version "9.9.9", expected "0.1.0" |
| a version on disk that `metadata.json` omits | not listed in metadata.json versions |
| `sha256:` written for `sha256-` | not a well-formed `sha256-<base64>` string |
| `metadata.json` listing a version with no directory | listed but has no directory |

All seven fail with exit 1; the untouched registry passes with exit 0.

## Two deliberate choices

**Release assets, not auto-generated tarballs.** GitHub's
`/archive/refs/tags/*.tar.gz` URLs are not guaranteed byte-stable — recompression
has changed their hashes before, which would break every pinned integrity at once.
Entries here point at uploaded release assets, which are immutable.

**Versions are never rewritten.** A published `modules/<name>/<version>/` is
immutable; to fix a bad release, publish a new version and add the old one to
`yanked_versions` in `metadata.json`. Consumers pin integrity hashes, so editing a
version in place breaks their builds rather than fixing anything.

## Download stats

The site orders modules by downloads and shows each module's counts, top
country and a sparkline. A download is a successful `GET` of a version's
`source.json` from `https://rattle.onle.gs` (which Bazel fetches when it
resolves that version through this registry), from Firebase Hosting's request
log, with the registry's own CI, builds and tests excluded. The numbers live
in a SQLite database on the maintainer's machine, not in git, and the site
generator reads it with [`rattle_sqlite`](https://github.com/papaonlegs/rattle-sqlite).
Anyone pointing `--registry` at the repository's raw files on
raw.githubusercontent.com instead (which also works) is not seen. See
[`tools/stats/README.md`](tools/stats/README.md) for the definition, the
exclusions, what one real Bazel build produces, and how the IPs are kept.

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
