#!/usr/bin/env sh
# Installs trapscan for the current user. Uses pipx if available, otherwise pip --user.
set -e
cd "$(dirname "$0")"
if command -v pipx >/dev/null 2>&1; then
  pipx install --force .
else
  python3 -m pip install --user .
fi
echo "Installed. Try: trapscan --help"
