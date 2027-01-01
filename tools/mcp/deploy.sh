#!/bin/bash
# Puts this checkout's MCP server online: builds it on a fresh box, makes the image from the program and its data,
# pushes that and points the Cloud Run service at it. It changes that one service's image and nothing else: who may
# call it, and every limit, were set by the owner. Needs burst, python3, and gcloud signed in as the account that
# deploys the site. Run from a clean checkout of main.
set -euo pipefail
cd "$(dirname "$0")/../.."

P=${PROJECT:-rattle-registry-261221}
R=us-central1
SERVICE=registry-mcp
IMAGE=${IMAGE:-$R-docker.pkg.dev/$P/registry-mcp/server}
export CLOUDSDK_CORE_DISABLE_PROMPTS=1 CLOUDSDK_CORE_SHOULD_PROMPT_TO_ENABLE_API=false

# Before a box is paid for.
gcloud run services describe "$SERVICE" --region "$R" --project "$P" --format='value(status.url)' > /dev/null \
    || { echo "No service $SERVICE to deploy to: the owner's setup comes first."; exit 1; }

rm -f mcp-out/mcp_server mcp-out/mcp.json
burst run --fresh --size m --pull mcp-out -- bash tools/mcp/box-build.sh
[ -s mcp-out/mcp_server ] && [ -s mcp-out/mcp.json ] || { echo "nothing came back from the box"; exit 1; }

token=$(gcloud auth print-access-token)
image=$(REGISTRY_TOKEN=$token python3 -I tools/mcp/image/image.py push mcp-out/mcp_server mcp-out/mcp.json "$IMAGE")
echo "pushed $image"
gcloud run deploy "$SERVICE" --project "$P" --region "$R" --image "$image"
echo "deployed $image"
