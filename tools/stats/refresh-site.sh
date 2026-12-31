#!/bin/bash
# Refresh the download stats and redeploy the site.
#
#   tools/stats/refresh-site.sh [registry checkout] [--no-deploy] [--check]
#
#   1. ingest new hosting-log entries into ~/.local/share/rattle-registry/stats.db
#   2. (gone: the droplet's addresses are no longer excluded after the
#      2026-12-22T12:30Z cut-over; see tools/stats/README.md)
#   3. refresh GitHub stars and last release (read-only API calls)
#   4. update the checkout to origin/main (fast-forward only; refuses a dirty tree)
#   5. write an IP-free copy of the database (stats.py export-site)
#   6. send the checkout and that copy to the droplet, build //tools/site there
#      and render the site (Bazel runs only on the droplet, never here)
#   7. bring the rendered site back and deploy it with tools/deploy.sh
#
# --no-deploy stops after 6 and leaves the site in $OUT (printed). --check
# compares the rendered pages with the database (tools/stats/check_render.py).
# The raw database, with addresses, never leaves this machine.
#
# Everything this does is registry work, so none of it may be counted as a
# download: the droplet build resolves through .bazelrc (raw GitHub, never
# rattle.onle.gs), and the one check against the site uses the reserved host
# rattle-registry-261221.web.app and the rattle-registry-deploy/1 user agent.
#
# Environment: STATS_DB, OUT (where the rendered site lands), DROPLET (default
# "burst", a throwaway box; or an ssh target), and for an ssh target DROPLET_DIR (default /root/site-refresh, removed
# afterwards), OUTPUT_BASE (default /root/.cache/bazel/site-refresh, kept so
# the next run is quick), RATTLE_SRC (default /root/rattle-src/rattle).

set -euo pipefail
# Temporary files include the stats export; keep everything private.
umask 077

CHECKOUT=""
DEPLOY=1
CHECK=0
for a in "$@"; do
  case "$a" in
    --no-deploy) DEPLOY=0 ;;
    --check) CHECK=1 ;;
    -*) echo "unknown option $a" >&2; exit 2 ;;
    *) CHECKOUT="$a" ;;
  esac
done
HERE="$(cd "$(dirname "$0")" && pwd)"
CHECKOUT="${CHECKOUT:-$(cd "$HERE/../.." && pwd)}"
STATS_DB="${STATS_DB:-$HOME/.local/share/rattle-registry/stats.db}"
DROPLET="${DROPLET:-burst}"
DROPLET_DIR="${DROPLET_DIR:-/root/site-refresh}"
RATTLE_SRC="${RATTLE_SRC:-/root/rattle-src/rattle}"
OUTPUT_BASE="${OUTPUT_BASE:-/root/.cache/bazel/site-refresh}"
UA="rattle-registry-deploy/1"
CHECK_HOST="rattle-registry-261221.web.app"
# Use the stats tool from the checkout when it has one, else the installed copy.
STATS_PY="$CHECKOUT/tools/stats/stats.py"
[ -f "$STATS_PY" ] || STATS_PY="$HOME/.local/share/rattle-registry/bin/stats.py"
stats() { python3 "$STATS_PY" --db "$STATS_DB" "$@"; }
remote() { timeout 1800 tailscale ssh "$DROPLET" -- "$@"; }

echo "== 1. ingest"
stats ingest

echo "== 3. GitHub facts"
stats meta --root "$CHECKOUT" || echo "  warning: meta refresh failed; keeping the stored values" >&2

echo "== 4. checkout"
if [ -n "$(git -C "$CHECKOUT" status --porcelain --untracked-files=no)" ]; then
  echo "error: $CHECKOUT has uncommitted changes; refusing to deploy from it" >&2
  exit 1
fi
if [ "$DEPLOY" = 1 ]; then
  git -C "$CHECKOUT" fetch -q origin main
  git -C "$CHECKOUT" checkout -q --detach origin/main
fi
echo "  $(git -C "$CHECKOUT" rev-parse --short HEAD)"

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
echo "== 5. export"
stats export-site "$WORK/site.db"
git -C "$CHECKOUT" archive --format=tar HEAD > "$WORK/src.tar"
tar -C "$WORK" -cf "$WORK/bundle.tar" src.tar site.db
want=$(sha256sum "$WORK/bundle.tar" | cut -d' ' -f1)

echo "== 6. render on $DROPLET"
if [ "$DROPLET" = burst ]; then
  # A new throwaway box: burst copies this folder there, runs the job and brings public.tgz back.
  JOB="$WORK/site-refresh"
  mkdir "$JOB" && mv "$WORK/bundle.tar" "$JOB/"
  (cd "$JOB" && timeout 9000 burst run --fresh --size "${BURST_SIZE:-m}" --pull public.tgz --pull public.sum -- "set -eo pipefail
    echo '$want  bundle.tar' | sha256sum -c --quiet
    rm -rf work && mkdir -p work/src && tar xf bundle.tar -C work && tar xf work/src.tar -C work/src && cd work/src
    timeout 1700 bazel --output_base=\$HOME/site-refresh-output build --disk_cache=\$HOME/bazel-disk \\
      --override_module=rattle=\$HOME/work/rattle/rattle //tools/site:site 2>&1 | tail -3
    ./bazel-bin/tools/site/site . ../public ../site.db | tail -4
    cd .. && tar -czf ../public.tgz public && sha256sum ../public.tgz | cut -d' ' -f1 > ../public.sum")
  mv "$JOB/public.tgz" "$WORK/public.tgz"
  [ "$(sha256sum "$WORK/public.tgz" | cut -d' ' -f1)" = "$(cat "$JOB/public.sum")" ] \
    || { echo "error: public.tgz checksum mismatch" >&2; exit 1; }
else
remote "rm -rf $DROPLET_DIR && mkdir -p $DROPLET_DIR" 
remote "cat > $DROPLET_DIR/bundle.tar" < "$WORK/bundle.tar"
got=$(remote "sha256sum $DROPLET_DIR/bundle.tar | cut -d' ' -f1")
[ "$got" = "$want" ] || { echo "error: bundle checksum mismatch after transfer" >&2; exit 1; }
remote "set -eo pipefail; export PATH=/usr/local/bin:\$PATH; cd $DROPLET_DIR && tar xf bundle.tar && mkdir src && tar xf src.tar -C src && cd src && \
  timeout 1700 bazel --output_base=$OUTPUT_BASE build --jobs=4 --disk_cache=/root/.cache/bazel-disk \
    --override_module=rattle=$RATTLE_SRC //tools/site:site 2>&1 | tail -3 && \
  ./bazel-bin/tools/site/site . ../public ../site.db | tail -4 && \
  bazel --output_base=$OUTPUT_BASE shutdown && \
  tar -C .. -czf ../public.tgz public && sha256sum ../public.tgz | cut -d' ' -f1 > ../public.sum"
remote "cat $DROPLET_DIR/public.tgz" > "$WORK/public.tgz"
[ "$(sha256sum "$WORK/public.tgz" | cut -d' ' -f1)" = "$(remote "cat $DROPLET_DIR/public.sum")" ] \
  || { echo "error: public.tgz checksum mismatch" >&2; exit 1; }
remote "rm -rf $DROPLET_DIR"
fi
OUT="${OUT:-$HOME/.local/share/rattle-registry/public}"
rm -rf "$OUT" && mkdir -p "$OUT"
tar -xzf "$WORK/public.tgz" -C "$OUT" --strip-components=1
echo "  rendered into $OUT"
# What Bazel and install.sh read is only copied there, so it must still be the commit's own.
mkdir "$WORK/sent" && tar -xf "$WORK/src.tar" -C "$WORK/sent"
python3 -I "$CHECKOUT/tools/stats/check_copies.py" "$WORK/sent" "$OUT"

if [ "$CHECK" = 1 ]; then
  echo "== check"
  python3 "$CHECKOUT/tools/stats/check_render.py" --db "$WORK/site.db" --root "$CHECKOUT" "$OUT"
fi

if [ "$DEPLOY" = 0 ]; then
  echo "== not deployed (--no-deploy)"
  exit 0
fi

echo "== 7. deploy"
(cd "$CHECKOUT" && tools/deploy.sh "$OUT")
code=$(curl -s -o /dev/null -w '%{http_code}' -A "$UA" "https://$CHECK_HOST/bazel_registry.json")
echo "  https://$CHECK_HOST/bazel_registry.json: HTTP $code"
[ "$code" = 200 ]
