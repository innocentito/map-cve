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

if grep -q "# nmap-cve wrapper" "$RC_FILE" 2>/dev/null; then
    echo "Already installed in $RC_FILE"
    SKIP_FUNC=1
fi

mkdir -p "$INSTALL_DIR"
cp nmap_cve.py "$INSTALL_DIR/"
cp -r modules "$INSTALL_DIR/"

if ! pip3 install --quiet -r requirements.txt 2>/dev/null; then
    if ! pip3 install --quiet --user -r requirements.txt 2>/dev/null; then
        echo "pip install failed (likely PEP 668 / externally-managed-environment)."
        echo "Try one of:"
        echo "  pipx install requests"
        echo "  pip3 install --break-system-packages -r requirements.txt"
        echo "  python3 -m venv ~/.nmap-cve/venv && ~/.nmap-cve/venv/bin/pip install -r requirements.txt"
        exit 1
    fi
fi

if [ -z "$SKIP_FUNC" ]; then
    cat >> "$RC_FILE" << 'EOF'

# nmap-cve wrapper
nmap() {
    local args=()
    local has_cve=0
    for a in "$@"; do
        if [[ "$a" == "--cve" ]]; then
            has_cve=1
        else
            args+=("$a")
        fi
    done

    if [[ $has_cve -eq 1 ]]; then
        local xml_file
        xml_file=$(mktemp -t nmap_cve.XXXXXX)
        command nmap "${args[@]}" -oX "$xml_file"
        if [ -s "$xml_file" ]; then
            python3 ~/.nmap-cve/nmap_cve.py "$xml_file"
        else
            echo "nmap did not produce XML output"
        fi
        rm -f "$xml_file"
    else
        command nmap "$@"
    fi
}
EOF
fi

echo "Installed. Run: source $RC_FILE"
