# What's in it

The modules this registry serves. Each has a page at
<https://rattle.onle.gs>, with its versions, proof mark, capabilities and caveats.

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
| [`rattle_dataframe`](https://github.com/alexvresearch/rattle-dataframe) | 0.1.1 | DataFrames with CSV, JSON Lines, Arrow IPC, Parquet, lazy queries, joins and time windows — Rust dialect; selected operations proved, codecs and lazy execution tested |
| [`rattle_parallel`](https://github.com/alexvresearch/rattle-parallel) | 0.1.0 | Rayon-style parallel collections, reductions, search and stable sorting — Rust dialect; `layout` and `gather` proved, public target `proved = False` |
| [`rattle_machine_learning`](https://github.com/alexvresearch/rattle-machine-learning) | 0.1.0 | classical ML: linear and ridge, k-NN, trees, forests, k-means, pipelines, persistence — Rust dialect; `holdout` `#![total]`, public target `proved = False` |
