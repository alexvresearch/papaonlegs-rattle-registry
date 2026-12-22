# Publish a version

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
