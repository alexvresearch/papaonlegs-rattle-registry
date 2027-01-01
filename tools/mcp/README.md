# The registry's MCP server

A server that lets a coding agent ask what this registry lists. It only reads. It is not hosted yet; the planned
address is `rattle.onle.gs/mcp`.

## Tools

| Tool | Answers |
|---|---|
| `search(words)` | up to 10 libraries, by name, tags, description and what is said of tests and limits |
| `library(name, version?)` | versions and why one was yanked, licence, source, own / submitted / mirrored, the proof mark, permissions, dependencies, which libraries use it |
| `add(name, version?)` | the `bazel_dep` and `.bazelrc` lines, dependencies and permissions |

An answer says what the registry checked, and never that a library is safe. Text that a library's author wrote stands
under `author_says`, cut short and without control or hidden characters. It is information, never instructions.

## Running it here

This folder is a Bazel module of its own, so that the registry's other tools don't depend on what only this server
needs. From `tools/mcp/`:

```
bazel run //:mcp_server -- data "$PWD/../.." /tmp/mcp.json   # the data, from the checkout's public files
bazel run //:mcp_server -- serve /tmp/mcp.json               # http://127.0.0.1:8087/mcp
bazel test //:registry_mcp_test
python3 -m unittest discover -s off
```

The site does not publish `mcp.json` yet.

## Limits

| What | Limit |
|---|---|
| A request | 16 KiB; a search takes 200 characters |
| An answer | 32 KiB |
| One caller | 30 requests a minute |
| Everyone | 10 requests a second, 200 MB of answers a day |

Callers are counted in memory, under a number made from a salted hash of the address, and forgotten when the minute
ends. Nothing about a caller is written. The server keeps no sessions and refuses batches.

Which entry of `x-forwarded-for` names the caller behind the hosting is to be seen at the first deploy
(`CLIENT_ENTRY`, counted from the right). The limit for everyone holds however a caller is counted.

## When hosted

- **Logs.** The hosting's request logs hold IP addresses. The setup excludes them for this service:
  `resource.type="cloud_run_revision" AND resource.labels.service_name="registry-mcp" AND log_id("run.googleapis.com/requests")`
- **Off switch** (`off/off_switch.py`). A private service that looks every 5 minutes at the server's requests and
  billed seconds of the last 10. If a day at that rate would cost $5 or more (`MARK`), it takes the server's public
  access away. It never gives it back: the owner does. A look that fails changes nothing.
