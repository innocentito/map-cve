# nmap-cve

A small wrapper around `nmap` that pulls CVEs for the services it finds. You just add `--cve` to your normal nmap command and you get the usual scan output plus a list of known vulnerabilities for each service.

## What it does

```bash
nmap -sV scanme.nmap.org --cve
```

Runs nmap like usual, then looks up CVEs on the NVD (National Vulnerability Database) for every open port it finds. Output looks something like:

```
[+] Port 80 - http (Apache httpd 2.4.7)
    !!! CVE-2021-44224  HIGH  CVSS: 8.2
        A crafted URI sent to httpd configured as a forward proxy...
        https://nvd.nist.gov/vuln/detail/CVE-2021-44224
    showing 5 of 23 results
```

Severities are color-coded in the terminal (red = CRITICAL, orange = HIGH, yellow = MEDIUM, green = LOW).

If you don't pass `--cve`, nmap behaves exactly as it always did.

## Install

```bash
git clone https://github.com/innocentito/nmap-cve.git
cd nmap-cve
./install.sh
source ~/.zshrc   # or ~/.bashrc / ~/.bash_profile
```

The install script figures out your shell, copies the files to `~/.nmap-cve/`, installs the `requests` Python package, and adds a small shell function to your rc file that intercepts the `--cve` flag.

On newer macOS/Linux setups pip might refuse to install into the system Python (PEP 668, "externally-managed-environment"). The install script will fall back to `pip3 install --user` automatically. If even that fails it'll tell you and you can pick: `pipx`, `--break-system-packages`, or a venv.

## NVD API key (optional but recommended)

Without an API key, NVD lets you do **5 requests per 30 seconds**. With a key it's **50 per 30s**. If you scan more than a handful of services, the rate limiter will start slowing you down without a key.

Grab a free key here: https://nvd.nist.gov/developers/request-an-api-key

Then add this to your `~/.zshrc` (or wherever your shell loads env vars from):

```bash
export NVD_API_KEY="your-key-here"
```

`source` your rc file again and you're done. The script picks it up automatically.

## How it works

1. The shell function catches `--cve` in your nmap command
2. Runs real nmap with `-oX /tmp/nmap_cve_output.xml`
3. A Python script reads that XML, pulls out open ports + service info + CPE
4. For each service it hits the NVD API (CPE lookup if available, keyword search as fallback)
5. Prints the top CVEs sorted by CVSS score

Rate limiting is done with a sliding window — first N requests go through instantly, after that it only sleeps long enough to free up the next slot. No fixed `sleep(6)` between every call.

## Files

```
nmap-cve/
├── nmap_cve.py        main script
├── install.sh         installer
├── modules/
│   ├── parser.py      nmap XML parser
│   └── cve.py         NVD API client
```

## Notes

- Tested on macOS with zsh. Should work on Linux/bash too.
- The CPE lookup uses NVD's `virtualMatchString` which is way more precise than keyword search. Falls back to keyword search if nmap doesn't give a CPE.
- Results are capped at 5 per service by default. If there are more, you'll see a "showing X of Y" line.

## Stuff that might come later

- `--exploit` flag to show matching Metasploit modules
- PDF report generation
- Local CVE cache so you don't re-query the same thing
