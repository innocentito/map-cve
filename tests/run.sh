#!/bin/bash
# Runs nvd-cve.nse with a real nmap against a local fake NVD (no internet).
# Needs nmap and python3. Takes a few minutes because retries really wait.

cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
unset NVD_API_KEY
API_PORT=${API_PORT:-19000}
WEB_PORT=${WEB_PORT:-8080}
TMP=$(mktemp -d)
MOCK=""
FAILED=0
trap '[ -n "$MOCK" ] && kill "$MOCK" 2>/dev/null; rm -rf "$TMP"' EXIT

scan() { # <scenario> <server banner>
    echo "== $1 ($2)"
    python3 tests/mock_nvd.py "$1" "$2" "$API_PORT" "$WEB_PORT" >"$TMP/requests" 2>/dev/null &
    MOCK=$!
    sleep 1
    nmap -Pn -n -sV -p "$WEB_PORT" --script ./nvd-cve.nse \
        --script-args "nvd-cve.api-url=http://127.0.0.1:$API_PORT/" \
        -oX "$TMP/xml" 127.0.0.1 >"$TMP/out" 2>&1
    kill "$MOCK" 2>/dev/null
    wait "$MOCK" 2>/dev/null
    MOCK=""
}
report() { if [ "$1" -eq 0 ]; then echo "   ok    $2"; else echo "   FAIL  $2"; FAILED=1; fi; }
has()  { grep -qF -- "$1" "$TMP/out"; report $? "shows: $1"; }
hasnt() { ! grep -qF -- "$1" "$TMP/out"; report $? "does not show: $1"; }
reqs() { [ "$(grep -c REQ "$TMP/requests")" -eq "$1" ]; report $? "$1 API request(s)"; }

scan big "Apache/2.4.7";     has "5 of 200 vulnerabilities"
scan paging "Apache/2.4.7";  has "[CRITICAL 10.0] CVE-2026-1"; has "5 of 701"; reqs 2
scan huge "Apache/2.4.7";    has "CVE-2026-1"; has "1001 older CVEs were not examined"; reqs 4
scan metrics "Apache/2.4.7"; has "[CRITICAL 9.3] CVE-1-V4"; hasnt "REJECTED"
grep -q '<elem key="id">CVE-1-V4</elem>' "$TMP/xml"; report $? "structured XML output"
scan alias "nginx/1.18.0";   has "1 vulnerability found"; has "CVE-1-ALIAS"
scan ranges "nginx/1.18.0";  has "4 vulnerabilities"; hasnt "CVE-NO-"
scan none "Apache/2.4.7";    hasnt "nvd-cve:"
scan none "Apache";          has "No exact version detected for Apache httpd"; reqs 0
scan badkey "Apache/2.4.7";  has "HTTP 404 - Invalid apiKey."
scan retry "Apache/2.4.7";   has "CVE-1-RETRY"; hasnt "ERROR"; reqs 2
scan partial "Apache/2.4.7"; has "Results below are incomplete."; has "5 of 500"
scan down "Apache/2.4.7";    has "ERROR: NVD lookup for Apache httpd 2.4.7 failed (HTTP 403)"; reqs 3

[ "$FAILED" -eq 0 ] && echo "All tests passed." || echo "Some tests failed."
exit "$FAILED"
