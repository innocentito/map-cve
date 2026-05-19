import requests

def get_cves(product, version):
    results = []
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={product}+{version}&resultsPerPage=3"
    response = requests.get(url)
    data = response.json()
    for v in data["vulnerabilities"]:
        cve = v["cve"]
        cve_id = cve["id"]
        description = cve["descriptions"][0]["value"]

        metrics = cve["metrics"]
        if "cvssMetricV31" in metrics:
            cvss = metrics["cvssMetricV31"][0]["cvssData"]
        elif "cvssMetricV2" in metrics:
            cvss = metrics["cvssMetricV2"][0]["cvssData"]
        else:
            cvss = None
        results.append({
            "id": cve_id,
            "description": description,
            "score": cvss["baseScore"] if cvss else None,
            "severity": cvss["baseSeverity"] if cvss else None,
        })
    return results

if __name__ == "__main__":
    cves = get_cves("vsftpd", "2.3.4")
    for c in cves:
        print(c)
