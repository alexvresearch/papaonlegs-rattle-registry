# Publish a version

Fetch the artifact, then publish it:

```bash
curdle -L -o /tmp/a/your-module-0.4.0.tar.gz \
    https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz

bazel run //tools/publish:publish -- \
    --module your_module --version 0.4.0 \
    --url https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz \
    --artifact /tmp/a/your-module-0.4.0.tar.gz \
    --registry $PWD \
    --homepage https://github.com/you/your-module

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
them; reuse existing tags where they fit), the `proof` mark its source
declares, and its repository as `repo` — and open a pull request. `homepage` in
`metadata.json` must link that repository, or, if the module is a folder of it,
`https://github.com/<repo>/tree/<branch>/<folder>`. The catalogue's own `_comment` and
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
refuses a `--url` that is not exactly the link to a GitHub release asset, as
above, or does not name a `.tar.gz` or `.tgz` file, and refuses to overwrite a
`metadata.json` it cannot parse — the difference between creating a module and
destroying one.

Members of `metadata.json` that `publish` does not know about — `maintainers`,
`repository`, `yanked_versions`, anything added later — are read and written back
through the JSON tree, so they survive untouched. Their formatting becomes
canonical rather than pretty, since the writer is canonical; the structure is
preserved exactly.

## If this registry already mirrors your module

A module marked **mirrored** is one this registry repacked because upstream had
no release asset. Once you publish one, new versions can point at it: add the
version as above, and in `site/catalog.json` say which versions are still our
mirrors by turning `mirror_pin` from one text into an object:

```json
"mirror": true,
"mirror_pin": {"0.0.0-20261222": "<the text mirror_pin had>"}
```

Drop any remark in that text, or in the module's `caveats`, that your release
makes untrue, such as "upstream has no tag or release": the module's page prints
both.

Every version the object leaves out is your own release, and the scan compares
it with your `v<version>` tag, in the repository (and folder) that `homepage` in
`metadata.json` names, so tag your releases there. The validator checks the
object against each version's `source.json`: a version is a mirror exactly when
its archive is hosted in this registry's repository, and any other must be a
release asset of the repository that `repo` in the catalogue names. The mirrored
versions stay, because a published version is never changed or removed.
