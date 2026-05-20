#!/bin/bash

set -e

INSTALL_DIR="$HOME/.nmap-cve"

if [[ "$SHELL" == *zsh ]]; then
    RC_FILE="$HOME/.zshrc"
elif [[ "$SHELL" == *bash ]]; then
    if [[ "$OSTYPE" == "darwin"* ]]; then
        RC_FILE="$HOME/.bash_profile"
    else
        RC_FILE="$HOME/.bashrc"
    fi
else
    echo "Unsupported shell: $SHELL"
    exit 1
fi

if [ -d "$INSTALL_DIR" ]; then
    rm -rf "$INSTALL_DIR"
fi

if [ -f "$RC_FILE" ] && grep -q "# nmap-cve wrapper" "$RC_FILE"; then
    tmp=$(mktemp)
    awk '
        /^# nmap-cve wrapper$/ { skip=1 }
        skip && /^}$/ { skip=0; next }
        !skip { print }
    ' "$RC_FILE" > "$tmp"
    mv "$tmp" "$RC_FILE"
fi

echo "Uninstalled. Run: source $RC_FILE"
