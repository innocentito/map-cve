#!/bin/bash

set -e

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

NSE_DIR=""

NMAP_BIN=$(type -P nmap || true)
if [ -z "$NMAP_BIN" ]; then
    echo "Warning: nmap not found in PATH, install it before using the script" >&2
else
    PREFIX=$(dirname "$(dirname "$NMAP_BIN")")
    if [ -d "$PREFIX/share/nmap/scripts" ] && [ -w "$PREFIX/share/nmap/scripts" ]; then
        NSE_DIR="$PREFIX/share/nmap/scripts"
    fi
fi

if [ -z "$NSE_DIR" ]; then
    for candidate in \
        "/opt/homebrew/share/nmap/scripts" \
        "/usr/local/share/nmap/scripts" \
        "/usr/share/nmap/scripts"; do
        if [ -d "$candidate" ] && [ -w "$candidate" ]; then
            NSE_DIR="$candidate"
            break
        fi
    done
fi

if [ -z "$NSE_DIR" ]; then
    NSE_DIR="$HOME/.nmap/scripts"
    mkdir -p "$NSE_DIR"
fi

cp "$SCRIPT_DIR/nvd-cve.nse" "$NSE_DIR/"
nmap --script-updatedb >/dev/null 2>&1 || true

echo "Installed nvd-cve.nse to $NSE_DIR"
echo "Usage: nmap -sV --script nvd-cve <target>"
echo "Optional: export NVD_API_KEY=<your-key>   # raises rate limit 5/30s -> 50/30s"
