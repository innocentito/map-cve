#!/bin/bash

set -e

candidates=()

NMAP_BIN=$(type -P nmap || true)
if [ -n "$NMAP_BIN" ]; then
    PREFIX=$(dirname "$(dirname "$NMAP_BIN")")
    candidates+=("$PREFIX/share/nmap/scripts/nvd-cve.nse")
fi

candidates+=(
    "/opt/homebrew/share/nmap/scripts/nvd-cve.nse"
    "/usr/local/share/nmap/scripts/nvd-cve.nse"
    "/usr/share/nmap/scripts/nvd-cve.nse"
    "$HOME/.nmap/scripts/nvd-cve.nse"
)

removed=0
for candidate in "${candidates[@]}"; do
    if [ -f "$candidate" ]; then
        rm -f "$candidate"
        echo "Removed $candidate"
        removed=1
    fi
done

# Clean up legacy shell-wrapper install from previous versions, if present.
if [ -d "$HOME/.nmap-cve" ]; then
    rm -rf "$HOME/.nmap-cve"
    echo "Removed legacy $HOME/.nmap-cve"
fi
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.bash_profile"; do
    if [ -f "$rc" ] && grep -q "# nmap-cve wrapper" "$rc"; then
        tmp=$(mktemp)
        awk '
            /^# nmap-cve wrapper$/ { pending = 0; skip = 1; next }
            skip && /^}$/ { skip = 0; next }
            skip { next }
            /^$/ { pending++; next }
            { while (pending-- > 0) print ""; pending = 0; print }
            END { while (pending-- > 0) print ""; }
        ' "$rc" > "$tmp"
        cat "$tmp" > "$rc"   # keeps permissions and symlinks
        rm -f "$tmp"
        echo "Removed legacy shell function from $rc"
    fi
done

nmap --script-updatedb >/dev/null 2>&1 || true

if [ "$removed" -eq 0 ]; then
    echo "nvd-cve.nse not found in any known location"
else
    echo "Uninstalled."
fi
