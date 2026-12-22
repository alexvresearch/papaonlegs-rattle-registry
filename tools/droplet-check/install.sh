#!/bin/sh
# Install the droplet check for the current user, and enable its timer.
#
#   tools/droplet-check/install.sh
#
# Copies droplet_check.py and remote.py to
# ~/.local/share/rattle-registry/droplet-check, so the timer does not run
# whatever a checkout happens to hold, and the units to ~/.config/systemd/user.
#
# gh needs a token in the service's environment. If
# ~/.config/rattle-registry/droplet-check.env does not exist and GH_TOKEN is
# set while this runs, it is written there (mode 0600, directory 0700). A
# fine-grained token limited to papaonlegs/rattle-registry with "Commit
# statuses: write" and "Pull requests: write" is enough; replace the file's
# GH_TOKEN with one. The token stays on this machine: the droplet never gets it.
#
# A user timer runs without a login session only if lingering is on; this
# reports it and does not change it.

set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
LIB="$HOME/.local/share/rattle-registry/droplet-check"
UNITS="$HOME/.config/systemd/user"
CONF="$HOME/.config/rattle-registry"

mkdir -p "$LIB" "$UNITS" "$CONF"
# The data directory also holds the stats database, which has raw client IPs.
chmod 700 "$HOME/.local/share/rattle-registry" "$CONF"
install -m 0644 "$HERE/droplet_check.py" "$HERE/remote.py" "$LIB/"
install -m 0644 "$HERE/systemd/rattle-droplet-check.service" "$HERE/systemd/rattle-droplet-check.timer" "$UNITS/"

if [ ! -e "$CONF/droplet-check.env" ]; then
  if [ -n "${GH_TOKEN:-}" ]; then
    (umask 077 && printf 'GH_TOKEN=%s\n' "$GH_TOKEN" > "$CONF/droplet-check.env")
    echo "wrote GH_TOKEN to $CONF/droplet-check.env (0600)"
  else
    echo "no GH_TOKEN: put GH_TOKEN=<token> in $CONF/droplet-check.env (mode 0600) before the first run"
  fi
fi

systemctl --user daemon-reload
systemctl --user enable --now rattle-droplet-check.timer
echo "enabled rattle-droplet-check.timer (every ten minutes)"
echo "lingering: $(loginctl show-user "$(id -un)" -p Linger 2>/dev/null || echo unknown)"
