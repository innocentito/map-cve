import sys
from modules.parser import parse_xml
from modules.cve import get_cves

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
RED = "\033[31m"
ORANGE = "\033[38;5;208m"
YELLOW = "\033[33m"
GREEN = "\033[32m"
GREY = "\033[90m"

SEVERITY_COLOR = {
    "CRITICAL": RED,
    "HIGH": ORANGE,
    "MEDIUM": YELLOW,
    "LOW": GREEN,
}

LINE = "─" * 60
DESC_MAX = 180


def shorten(text, n=DESC_MAX):
    text = " ".join(text.split())
    return text if len(text) <= n else text[: n - 1].rstrip() + "…"


def color(text, code):
    return f"{code}{text}{RESET}"


def main():
    xml_file = sys.argv[1]
    ports = parse_xml(xml_file)

    print()
    print(color(LINE, GREY))
    print(color(f"{BOLD}nmap-cve results", ""))
    print(color(LINE, GREY))

    total_cves = 0
    services_with_cves = 0

    for p in ports:
        product = p.get("product") or ""
        version = p.get("version") or ""
        bits = [b for b in (product, version) if b]
        label = " ".join(bits) if bits else "unknown"

        print(f"\n{color('[+]', GREEN)} Port {BOLD}{p['port']}{RESET} - {p['service']} {color(f'({label})', GREY)}")

        if not (p.get("cpe") or (product and version)):
            print(color("    no version info, skipping", GREY))
            continue

        cves, total = get_cves(
            product=product or None,
            version=version or None,
            cpe=p.get("cpe"),
        )

        if not cves:
            print(color("    no CVEs found", GREY))
            continue

        services_with_cves += 1
        for c in cves:
            total_cves += 1
            sev = c["severity"] or "UNKNOWN"
            sev_color = SEVERITY_COLOR.get(sev, GREY)
            score = c["score"] if c["score"] is not None else "?"
            print(f"    {color('!!!', sev_color)} {BOLD}{c['id']}{RESET}  {color(sev, sev_color)}  CVSS: {score}")
            print(f"        {shorten(c['description'])}")
            print(color(f"        https://nvd.nist.gov/vuln/detail/{c['id']}", GREY))

        if total > len(cves):
            print(color(f"    showing {len(cves)} of {total} results", GREY))

    print()
    print(color(LINE, GREY))
    print(color(f"{total_cves} CVEs found across {services_with_cves} services", BOLD))
    print(color(LINE, GREY))


if __name__ == "__main__":
    main()
