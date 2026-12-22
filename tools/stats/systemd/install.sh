#!/bin/sh
# Install the stats tooling for the current user, and enable the hourly ingest.
#
#   tools/stats/systemd/install.sh
#
# Copies stats.py, countries.py and refresh-site.sh to
# ~/.local/share/rattle-registry/bin, so the timers do not depend on whichever
# checkout ran this, and the unit files to ~/.config/systemd/user. Enables
# rattle-stats-ingest.timer only. rattle-site-refresh.timer is installed but
# left disabled; see tools/stats/README.md.
#
# A user timer runs only while the user has a session unless lingering is on
# (`loginctl show-user "$USER" -p Linger`). This script reports it and does not
# change it: `sudo loginctl enable-linger "$USER"` is the maintainer's call.

set -eu
HERE="$(cd "$(dirname "$0")" && pwd)"
STATS="$(dirname "$HERE")"
BIN="$HOME/.local/share/rattle-registry/bin"
UNITS="$HOME/.config/systemd/user"

mkdir -p "$BIN" "$UNITS"
# The data directory holds the stats database, which has raw client IPs.
chmod 700 "$HOME/.local/share/rattle-registry"
install -m 0644 "$STATS/stats.py" "$STATS/countries.py" "$BIN/"
install -m 0755 "$STATS/refresh-site.sh" "$BIN/"
for u in rattle-stats-ingest.service rattle-stats-ingest.timer \
         rattle-site-refresh.service rattle-site-refresh.timer; do
  install -m 0644 "$HERE/$u" "$UNITS/$u"
done

systemctl --user daemon-reload
systemctl --user enable --now rattle-stats-ingest.timer
echo "enabled rattle-stats-ingest.timer (hourly)"
echo "installed, NOT enabled: rattle-site-refresh.timer (daily ingest + render + production deploy)"
echo "  it renders from the checkout at ~/.local/share/rattle-registry/checkout; create it with"
echo "    git clone https://github.com/papaonlegs/rattle-registry ~/.local/share/rattle-registry/checkout"
echo "  then: systemctl --user enable --now rattle-site-refresh.timer"
echo "lingering: $(loginctl show-user "$(id -un)" -p Linger 2>/dev/null || echo unknown)"
