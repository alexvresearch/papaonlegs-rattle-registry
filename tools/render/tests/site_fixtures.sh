#!/bin/sh
# End-to-end: the real site generator over each fixture database, checked
# against the same database by tools/stats/check_render.py.
#
#   python3 tools/stats/testdata/make_render_fixtures.py /tmp/fx
#   bazel build //tools/site:site
#   tools/render/tests/site_fixtures.sh bazel-bin/tools/site/site /tmp/fx
#
# Needs a built generator, so it runs where Rattle is bootstrapped. Exits
# non-zero on the first failure.

set -eu
SITE="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
FX="$(cd "$2" && pwd)"
ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

ok() { echo "  ok   $1"; }
no() { echo "  FAIL $1"; exit 1; }

# No database: every row says so, and the order is by name.
"$SITE" "$ROOT" "$WORK/none" > /dev/null
modules=$(ls -d "$ROOT"/modules/*/ | wc -l | tr -d ' ')
n=$(grep -o "No download data yet" "$WORK/none/index.html" | wc -l | tr -d ' ')
[ "$n" -ge "$modules" ] && ok "no database: every row says no download data" || no "no database: $n of $modules rows"
first=$(grep -o 'data-name="[a-z0-9_]*"' "$WORK/none/index.html" | head -1 | sed 's/data-name="//; s/"$//')
[ "$first" = "$(ls "$ROOT/modules" | sort | head -1)" ] && ok "no database: name order" || no "no database: first row is $first"

for db in empty partial many newmodule ipv6; do
  "$SITE" "$ROOT" "$WORK/$db" "$FX/$db.db" > /dev/null || no "$db: the generator failed"
  python3 "$ROOT/tools/stats/check_render.py" --db "$FX/$db.db" --root "$ROOT" "$WORK/$db" > "$WORK/$db.log" \
    && ok "$db: $(tail -1 "$WORK/$db.log")" || { cat "$WORK/$db.log"; no "$db: pages disagree with the database"; }
  for p in index.html sort/updated/index.html sort/name/index.html; do
    c=$(grep -o '<li class="module"' "$WORK/$db/$p" | wc -l | tr -d ' ')
    [ "$c" = "$modules" ] || no "$db: $p lists $c modules, not $modules"
  done
  ok "$db: all three orders list each module once"
done

# A small registry with mirrored versions, the author's own releases, and both
# in one module: check_render.py checks which rows are marked, and each mirrored
# version is shown with its own pin.
cp -r "$FX/mixed" "$WORK/registry"
cp -r "$ROOT/site/templates" "$WORK/registry/site/templates"
"$SITE" "$WORK/registry" "$WORK/mixed" "$FX/mixed.db" > /dev/null || no "mixed: the generator failed"
python3 "$ROOT/tools/stats/check_render.py" --db "$FX/mixed.db" --root "$WORK/registry" "$WORK/mixed" > "$WORK/mixed.log" \
  && ok "mixed: $(tail -1 "$WORK/mixed.log")" || { cat "$WORK/mixed.log"; no "mixed: pages disagree with the registry"; }
shows() {
  n=$(grep -o ' repack of <code>[^<]*' "$WORK/mixed/m/$1/index.html" | sed 's/.*>//' | tr '\n' ';')
  [ "$n" = "$2" ] && ok "mixed: $1 shows ${2:-no pin}" || no "mixed: $1 shows '$n', not '$2'"
}
shows fx_moved "pin of fx_moved;"
shows fx_back "pin of fx_back;"
shows fx_pins "second pin;first pin;"
shows fx_text "pin of fx_text;"
shows fx_own ""

# Refused: a WAL with frames, and garbage. The generator must fail, not render
# a site with no numbers.
for db in wal-frames garbage; do
  if "$SITE" "$ROOT" "$WORK/$db" "$FX/$db.db" > "$WORK/$db.out"; then
    no "$db: the generator should have refused it"
  fi
  ok "$db: refused ($(grep -o 'error: .*' "$WORK/$db.out" | head -1 | cut -c1-90))"
done
