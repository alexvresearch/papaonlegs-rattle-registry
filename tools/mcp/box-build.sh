#!/bin/bash
# Builds the server and its data from this checkout and leaves both in mcp-out/ at the checkout's root.
# For a box with Rattle beside the checkout (~/work/rattle), never for the machine that holds the accounts.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
out=$root/mcp-out
cd "$root/tools/mcp"
cp "$root/../rattle/rattle/.bazelversion" .
bazel test //:registry_mcp_test
bazel build //:mcp_server
mkdir -p "$out"
cp -f bazel-bin/mcp_server "$out/mcp_server"
bazel-bin/mcp_server data "$root" "$out/mcp.json"
