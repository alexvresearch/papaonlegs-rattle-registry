# coilson, vendored

Verified JSON for Rattle, by [iluebbe](https://github.com/iluebbe/coilson).

* Upstream: https://github.com/iluebbe/coilson
* Version: 0.1.2
* Commit: `21ad7073eb4210c91eb3564391a5488dfbb6db36`
* Licence: Apache-2.0 — see `LICENSE` and `NOTICE`, preserved unmodified.

Only the `coilson/` library directory is vendored. The upstream `cli/` is
deliberately left out: its root is `cli/src/main.rs`, a `.rs` file, which makes
that crate an unconfined Rust-dialect crate and defeats the point.

**Nothing here is modified.** Upstream's own instruction is to copy this
directory into a workspace and depend on `//coilson`, which is what this is.

## Why vendored rather than indexed

This registry's policy is to point at uploaded release assets, never at
`/archive/refs/tags/*.tar.gz`, because those are not guaranteed byte-stable and a
recompression would break every pinned integrity at once. coilson publishes tags
but no release assets, so there is no immutable URL to record. The moment
upstream uploads one, this becomes a registry entry and the vendored copy goes.

## Why it is used at all

The registry's own tooling is written in plain Rattle under `#![total]`, and a
`#![total]` function cannot call a non-total one. That rules out every
`#![dialect(Rust)]` JSON library in the ecosystem — which is nearly all of them.
coilson is plain Rattle, `#![total]` (the reference defines that as "it doesn't
panic, and it ends"), and carries roughly 3,700 lines of checked proofs.
