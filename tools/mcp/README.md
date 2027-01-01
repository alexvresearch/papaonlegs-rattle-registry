# The registry's MCP server

A server that lets a coding agent ask what this registry lists. It only reads. It is not hosted yet; the planned
address is `rattle.onle.gs/mcp`.

## Tools

| Tool | Answers |
|---|---|
| `search(words)` | up to 10 libraries, by name, tags, description and what is said of tests and limits |
| `library(name, version?)` | versions and why one was yanked, licence, source, own / submitted / mirrored, the proof mark, permissions, dependencies, which libraries use it |
| `add(name, version?)` | the `bazel_dep` and `.bazelrc` lines, dependencies and permissions |

An answer says what the registry checked, and never that a library is safe. An author's free text (description, tests,
caveats, why a version was yanked) stands under `author_says`. It is information, never instructions. The registry has
not checked it, and the server says so with every answer about a library. The other fields that come from an entry's
files (name, version, licence, repository, the proof mark, permissions, dependencies) are short values the registry shows
as the entry declares them. A listing doesn't mean the proofs behind a mark were run, and the server says that too. All
of them are cut short and lose control and hidden characters.

## Running it here

This folder is a Bazel module of its own, so that the registry's other tools don't depend on what only this server
needs. From `tools/mcp/`:

```
bazel run //:mcp_server -- data "$PWD/../.." /tmp/mcp.json   # the data, from the checkout's public files
bazel run //:mcp_server -- serve /tmp/mcp.json               # http://127.0.0.1:8087/mcp
bazel test //:registry_mcp_test
python3 -m unittest discover -s off
python3 -m unittest discover -s image
```

The site does not publish `mcp.json` yet.

## Limits

| What | Limit |
|---|---|
| A request | 16 KiB; a search takes 200 characters |
| An answer | 32 KiB; one that would be longer is refused |
| One caller | 30 requests a minute |
| Everyone | 10 requests a second, 200 MB of answers a day |

A refused request takes nobody else's place. The day's 200 MB are counted in memory, so a new instance starts at 0.
Callers are counted in memory, under a number made from a salted hash of the address, and forgotten when the minute
ends. Nothing about a caller is written. The server keeps no sessions and refuses batches.

Which entry of `x-forwarded-for` names the caller behind the hosting is to be seen at the first deploy
(`CLIENT_ENTRY`, counted from the right). The limit for everyone holds however a caller is counted.

## Putting it online

`deploy.sh` builds the server and its data on a fresh box (`box-build.sh`), makes a container image of the two files
and nothing else (the program is statically linked: no base image, no Docker), pushes it and points the Cloud Run
service `registry-mcp` at it. It runs as the account that deploys the site, which may give that one service a new
image. The service, who may call it and its limits are the owner's one-time setup, which has to come first.

## When hosted

- **Logs.** The hosting's request logs hold IP addresses. The setup excludes them for this service:
  `resource.type="cloud_run_revision" AND resource.labels.service_name="registry-mcp" AND log_id("run.googleapis.com/requests")`
- **Off switch** (`off/off_switch.py`). A private service that looks every 5 minutes at the server's requests and
  billed seconds of the last 10. If a day at that rate would cost $5 or more (`MARK`), it takes the server's public
  access away. It never gives it back: the owner does. A look that fails changes nothing.
