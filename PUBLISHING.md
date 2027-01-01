# Publish a version

## Prepare the entry

From the registry checkout, download the file you attached to your GitHub
release and run the publisher. The release asset's name must end in
`.tar.gz` or `.tgz`. Include the module and version in the filename so it
has its own place in the cache. A new module needs a name that neither this
registry nor the [Bazel Central Registry](https://registry.bazel.build) has.
Case is ignored for that, and dots, hyphens and underscores count as the same.
The names of Rattle and the crates it comes with (`rattle`, `std`, `core`, `alloc`, `os`, `access`, `global`, `heap`,
`linux_calls`) and of this registry's own modules (`rattle_registry_tools`, `rattle_registry_mcp`) are reserved.
Choose a version that has never been listed
and omit build metadata such as `+build` from the version. Bazel drops that
suffix when looking up a registry entry. Use nonempty, dot-separated groups
of ASCII letters and digits. The first hyphen starts a prerelease, which can
contain further hyphens. A digits-only group must fit an unsigned 64-bit
integer. The publisher writes local files and can overwrite an existing entry.
This example uses [`curdle`](https://github.com/oddurs/curdle) for the download.

```bash
mkdir -p /tmp/a
curdle -L -o /tmp/a/your-module-0.4.0.tar.gz \
    https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz

bazel run //tools/publish:publish -- \
    --module your_module --version 0.4.0 \
    --url https://github.com/you/your-module/releases/download/v0.4.0/your-module-0.4.0.tar.gz \
    --artifact /tmp/a/your-module-0.4.0.tar.gz \
    --registry "$PWD" \
    --homepage https://github.com/you/your-module
```

**Leave prebuilt programs out of the archive**, also inside compressed files:
users can't easily check them. You can attach them to the release as separate
files instead. If your module can't work without one, explain why in the pull
request, and the registry owner decides.

For a first listing, supply `--homepage`. For later versions omit it or use
the exact value in `metadata.json`. The publisher refuses a conflicting
value. If the repository moves, contact the maintainers before updating the
listing. The catalogue currently names one upstream for all versions.

For a module in a subdirectory, use
`https://github.com/<owner>/<repo>/tree/<ref>/<path>`. Use a single path
component for the ref. A path can include package scopes and literal UTF-8,
as in `tree/main/packages/@scope/naïve`. Leave out spaces, percent escapes,
queries and fragments. The fetcher uses the literal path from the release
tag or mirror commit for each version. The ref in the web link does not
select the release. The publisher preserves other fields such as
`maintainers` and `yanked_versions`, though it can reformat them.

Each version directory should contain just `MODULE.bazel` and `source.json`.
In that module file, write `bazel_dep(name = "rattle")` without a version:
Rattle has no releases to name.
Use only the string fields `url`, `integrity` and optional `strip_prefix` in
`source.json`. List versions once each in `metadata.json`, in ascending
Bazel order. The site displays the last version as the newest.

**Before validation**, add or update the module in `site/catalog.json`.
Set `repo` to the owner and repository of the release (`you/your-module`
here). When the catalogue names a repository, the validator checks that
`homepage` points to that repository or a folder in it, including for
mirrors. Include a description, two to four `tags` from the site's filters
where they fit, and the `proof` mark its source declares, if any.
The catalogue's own `_comment` and
[the add page](https://rattle.onle.gs/add/#catalog) say what each field means.

Any module may use `#![dialect(Rust)]` if it says so: the scan's `dialect`
badge shows it, a `cap-dialect` entry in `security/allowlist.json` gives an
honest reason, and the catalogue `caveats` say it is Rust dialect. See
[SECURITY.md](SECURITY.md#rust-dialect).

## If this registry already mirrors your module

A single `mirror_pin` string covers every version, including the one you just
added. Before running the validator, turn that string into an object with one
key for **each previously mirrored version**. Copy the old pin text, including
the full commit ID, to each key. For example, if the registry mirrors only
`0.0.0-20261222`, these are the relevant catalogue fields after adding your
own `0.4.0` release.

```json
{
  "repo": "you/your-module",
  "mirror": true,
  "mirror_pin": {
    "0.0.0-20261222": "<the original pin text with its full commit ID>"
  }
}
```

If the pin is already an object, keep its entries. Leave your new release out
of both `mirror_pin` and `mirror_patch`. Keep all existing `mirror_patch` notes
and the old version directories. Update outdated statements such as “upstream
has no release” in the pin descriptions or `caveats`.

With both mirrors and author releases listed, `repo` is required. The
validator checks that each pinned version's URL points to this registry's
repository and that each author release's URL points to `repo`. Make sure
`homepage` names the same upstream repository. The provenance scan uses the
original commit for each mirror and the `v<version>` tag for each author
release, including `v0.4.0` in this example.

## Validate and open a pull request

The publisher checks the syntax of the GitHub release URL and takes
`MODULE.bazel` from the local archive. It checks the declared name and
version. Run the validator to check the URL against the catalogue.

```bash
bazel run //tools/validate:validate -- "$PWD"
```

That checks structure only. For a full scan, `--artifacts` needs a directory
containing **every listed archive** under the filename at the end of its
`source.json` URL. The download above supplies only your new archive.
Populate the rest of `/tmp/a` as in [CI](.github/workflows/ci.yml) before
running the next commands. Use a fresh directory for the upstream files.

```bash
upstream=$(mktemp -d)
python3 -I tools/scan/fetch_upstream.py . "$upstream" &&
    bazel run //tools/validate:validate -- "$PWD" --artifacts /tmp/a --scan --upstream "$upstream"
```

Without a Rattle toolchain, use `python3 -I tools/ci/validate.py` in place
of `bazel run //tools/validate:validate --` in either validation command.

Review each finding as described in [SECURITY.md](SECURITY.md). Fix the
problem or acknowledge a disclosure in `security/allowlist.json`, then rerun
the check. Only a maintainer can accept any other finding. Once it passes, refresh the capability badges from the same
full cache and include the result in your pull request.

```bash
python3 -I tools/ci/scan.py . --artifacts /tmp/a --capabilities-out security/capabilities.json
```
