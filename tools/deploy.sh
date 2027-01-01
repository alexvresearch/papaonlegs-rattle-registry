#!/bin/sh
# Deploy the generated site to Firebase Hosting.
#
#   tools/deploy.sh [public directory] [project id]
#
# Uses the Hosting REST API with a gcloud access token rather than
# firebase-tools, because gcloud is already authenticated here and
# firebase-tools keeps its own separate login. Needs curl, jq and gzip.
#
# The headers in firebase.json are for firebase-tools; the REST API carries them
# in the version config instead, so they are repeated below. Keep the two in
# step --- if you change one, change the other.

set -eu

PUBLIC="${1:-public}"
PROJECT="${2:-rattle-registry-261221}"
API="https://firebasehosting.googleapis.com/v1beta1"

command -v jq   >/dev/null 2>&1 || { echo "error: jq is required" >&2; exit 1; }
command -v gzip >/dev/null 2>&1 || { echo "error: gzip is required" >&2; exit 1; }
[ -d "$PUBLIC" ] || { echo "error: no such directory: $PUBLIC" >&2; exit 1; }
[ -f "$PUBLIC/index.html" ] || { echo "error: $PUBLIC has no index.html --- run the generator first" >&2; exit 1; }

# Plain names only, of real files and folders: the lists below are lines of text, and `find` doesn't follow links.
if [ -L "$PUBLIC" ] || [ -n "$(LC_ALL=C find "$PUBLIC" -mindepth 1 \
    \( -name '*[!A-Za-z0-9._+-]*' -o ! \( -type f -o -type d \) \) -print | head -c 1)" ]; then
  echo "error: $PUBLIC must hold only real files and folders, with names of A-Z a-z 0-9 . _ + -" >&2
  exit 1
fi

# When the newest versions reached main, for the pages' "listed less than 72 hours ago" mark. Never stops a deploy.
python3 -I tools/listed/listed.py "$PUBLIC" || echo "warning: no listed.js, so no mark on new versions" >&2

TOKEN="$(gcloud auth print-access-token)"
SITE="$PROJECT"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
# curl reads the token from a file in this folder of our own: on a command line, anybody on the machine could read it.
printf 'Authorization: Bearer %s\n' "$TOKEN" > "$WORK/auth"
auth() { curl -sS -H @"$WORK/auth" -H "X-Goog-User-Project: $PROJECT" "$@"; }

# --- 1. a version, with the headers Bazel needs ---------------------------
#
# MODULE.bazel is Starlark and not JSON, so it gets text/plain. A short cache
# because a registry gains a version and the lookup has to see it; these files
# are a few hundred bytes behind a CDN, so a long TTL buys nothing.

CSP="$(jq -r '.hosting.headers[] | select(.source == "**") | .headers[] | select(.key == "Content-Security-Policy") | .value' firebase.json 2>/dev/null || true)"
[ -n "$CSP" ] || { echo "error: could not read the CSP out of firebase.json" >&2; exit 1; }

cat > "$WORK/config.json" <<JSON
{
  "config": {
    "cleanUrls": false,
    "trailingSlashBehavior": "ADD",
    "rewrites": [
      { "glob": "/mcp", "run": { "serviceId": "registry-mcp", "region": "us-central1" } },
      { "glob": "/mcp/", "run": { "serviceId": "registry-mcp", "region": "us-central1" } }
    ],
    "headers": [
      { "glob": "/modules/**/*.json",
        "headers": { "Content-Type": "application/json; charset=utf-8",
                     "Cache-Control": "public, max-age=300",
                     "Access-Control-Allow-Origin": "*" } },
      { "glob": "/modules/**/MODULE.bazel",
        "headers": { "Content-Type": "text/plain; charset=utf-8",
                     "Cache-Control": "public, max-age=300",
                     "Access-Control-Allow-Origin": "*" } },
      { "glob": "/bazel_registry.json",
        "headers": { "Content-Type": "application/json; charset=utf-8",
                     "Cache-Control": "public, max-age=300",
                     "Access-Control-Allow-Origin": "*" } },
      { "glob": "/install.sh",
        "headers": { "Content-Type": "text/plain; charset=utf-8",
                     "Cache-Control": "public, max-age=300" } },
      { "glob": "**/*.@(css|js)",
        "headers": { "Cache-Control": "public, max-age=3600" } },
      { "glob": "**",
        "headers": { "Cache-Control": "public, max-age=300",
                     "Content-Security-Policy": $(printf '%s' "$CSP" | jq -Rs .),
                     "X-Content-Type-Options": "nosniff",
                     "Referrer-Policy": "no-referrer" } }
    ]
  }
}
JSON

echo "Creating a version on $SITE"
VERSION="$(auth -X POST "$API/sites/$SITE/versions" \
  -H "Content-Type: application/json" -d @"$WORK/config.json" | jq -r '.name')"
case "$VERSION" in
  sites/*) ;;
  *) echo "error: could not create a version: $VERSION" >&2; exit 1 ;;
esac
echo "  $VERSION"

# --- 2. hash every file, gzipped, as the API expects -----------------------

echo "Hashing files"
: > "$WORK/pairs"
find "$PUBLIC" -type f | while read -r f; do
  rel="${f#$PUBLIC}"
  gzip -9 -n < "$f" > "$WORK/gz"
  hash="$(sha256sum "$WORK/gz" | cut -d' ' -f1)"
  cp "$WORK/gz" "$WORK/blob-$hash"
  printf '%s\t%s\n' "$rel" "$hash" >> "$WORK/pairs"
done
COUNT="$(wc -l < "$WORK/pairs" | tr -d ' ')"
echo "  $COUNT files"

jq -Rn --rawfile pairs "$WORK/pairs" \
  '{files: ($pairs | rtrimstr("\n") | split("\n") | map(split("\t")) | map({(.[0]): .[1]}) | add)}' \
  > "$WORK/files.json"

# --- 3. populate, then upload only what the API asks for -------------------

echo "Telling the API what we have"
POP="$(auth -X POST "$API/$VERSION:populateFiles" \
  -H "Content-Type: application/json" -d @"$WORK/files.json")"
UPLOAD_URL="$(printf '%s' "$POP" | jq -r '.uploadUrl // empty')"
printf '%s' "$POP" | jq -r '.uploadRequiredHashes[]? // empty' > "$WORK/required"
REQUIRED="$(wc -l < "$WORK/required" | tr -d ' ')"

if [ -z "$UPLOAD_URL" ]; then
  echo "error: no uploadUrl in the response:" >&2
  printf '%s\n' "$POP" | head -20 >&2
  exit 1
fi

echo "  $REQUIRED of $COUNT need uploading (the rest it already has)"
n=0
while read -r hash; do
  [ -n "$hash" ] || continue
  n=$((n + 1))
  code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST "$UPLOAD_URL/$hash" \
    -H @"$WORK/auth" \
    -H "Content-Type: application/octet-stream" \
    --data-binary @"$WORK/blob-$hash")"
  [ "$code" = "200" ] || { echo "error: upload of $hash returned HTTP $code" >&2; exit 1; }
  printf '\r  uploaded %s/%s' "$n" "$REQUIRED"
done < "$WORK/required"
[ "$REQUIRED" -gt 0 ] && echo ""

# --- 4. finalize and release ----------------------------------------------

# A refused call still answers, with an error where the result should be. Then nothing new is online, so say so and fail.
echo "Finalizing"
STATUS="$(auth -X PATCH "$API/$VERSION?update_mask=status" \
  -H "Content-Type: application/json" -d '{"status": "FINALIZED"}' \
  | jq -r '.status // "unknown"')"
echo "  $STATUS"
[ "$STATUS" = FINALIZED ] || { echo "error: the version was not finalized: nothing new is online" >&2; exit 1; }

echo "Releasing"
RELEASE="$(auth -X POST "$API/sites/$SITE/releases?versionName=$VERSION" \
  -H "Content-Type: application/json" -d '{}' \
  | jq -r '.name // empty')"
[ -n "$RELEASE" ] || { echo "error: the release failed: nothing new is online" >&2; exit 1; }
echo "  release $RELEASE"

echo ""
echo "Live at https://$SITE.web.app"
echo ""
echo "Check it is serving as a registry, not just as a site:"
echo "  curl -sS -A rattle-registry-deploy/1 https://$SITE.web.app/bazel_registry.json"
echo "  curl -sSI -A rattle-registry-deploy/1 https://$SITE.web.app/modules/rattle_crypto/0.3.0/MODULE.bazel | grep -i content-type"
