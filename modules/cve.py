import os
import time
import requests

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_API_KEY = os.environ.get("NVD_API_KEY")

RATE_LIMIT = 50 if NVD_API_KEY else 5
RATE_WINDOW = 30

_request_times = []


def _throttle():
    while True:
        now = time.time()
        while _request_times and now - _request_times[0] > RATE_WINDOW:
            _request_times.pop(0)
        if len(_request_times) < RATE_LIMIT:
            _request_times.append(now)
            return
        wait = RATE_WINDOW - (now - _request_times[0]) + 0.1
        if wait > 0:
            time.sleep(wait)


def _request(url):
    _throttle()
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    try:
        return requests.get(url, headers=headers, timeout=15)
    except requests.RequestException:
        return None


def cpe22_to_23(cpe22):
    parts = cpe22.replace("cpe:/", "").split(":")
    while len(parts) < 11:
        parts.append("*")
    return "cpe:2.3:" + ":".join(parts)


def _version_matches(cve, version):
    if not version:
        return True
    configs = cve.get("configurations") or []
    criteria = []
    range_fields = ("versionStartIncluding", "versionStartExcluding",
                    "versionEndIncluding", "versionEndExcluding")
    for cfg in configs:
        for node in cfg.get("nodes", []):
            for m in node.get("cpeMatch", []):
                if any(m.get(f) for f in range_fields):
                    return True
                c = m.get("criteria")
                if c:
                    criteria.append(c)
    if not criteria:
        return True
    return any(f":{version}:" in c or c.endswith(f":{version}") for c in criteria)


def _parse_response(data, version=None):
    results = []
    for v in data.get("vulnerabilities", []):
        cve = v["cve"]
        if not _version_matches(cve, version):
            continue
        cve_id = cve["id"]
        descriptions = cve.get("descriptions") or []
        description = descriptions[0]["value"] if descriptions else ""

        metrics = cve.get("metrics") or {}
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0]["cvssData"]
            score = cvss_data["baseScore"]
            severity = cvss_data["baseSeverity"]
        elif "cvssMetricV2" in metrics:
            metric = metrics["cvssMetricV2"][0]
            score = metric["cvssData"]["baseScore"]
            severity = metric.get("baseSeverity")
        else:
            score = None
            severity = None

        results.append({
            "id": cve_id,
            "description": description,
            "score": score,
            "severity": severity,
        })

    results.sort(key=lambda c: c["score"] or 0, reverse=True)
    return results, data.get("totalResults", 0)


def get_cves_by_cpe(cpe, limit=5):
    cpe23 = cpe22_to_23(cpe) if cpe.startswith("cpe:/") else cpe
    match = ":".join(cpe23.split(":")[:6])
    url = f"{NVD_URL}?virtualMatchString={match}&resultsPerPage={limit}"
    response = _request(url)
    if response is None or response.status_code != 200:
        return [], 0
    return _parse_response(response.json())


def get_cves_by_keyword(product, version, limit=5):
    query = f"{product} {version}".replace(" ", "+")
    url = f"{NVD_URL}?keywordSearch={query}&resultsPerPage={limit}"
    response = _request(url)
    if response is None or response.status_code != 200:
        return [], 0
    return _parse_response(response.json(), version=version)


def get_cves(product=None, version=None, cpe=None, limit=5):
    if cpe:
        cves, total = get_cves_by_cpe(cpe, limit=limit)
        if cves:
            return cves, total
    if product and version:
        return get_cves_by_keyword(product, version, limit=limit)
    return [], 0


if __name__ == "__main__":
    import sys
    cves, total = get_cves(product=sys.argv[1], version=sys.argv[2])
    print(f"API key: {'yes' if NVD_API_KEY else 'no'} (rate limit: {RATE_LIMIT}/{RATE_WINDOW}s)")
    print(f"Total: {total}, showing {len(cves)}")
    for c in cves:
        print(c)
