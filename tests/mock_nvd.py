#!/usr/bin/env python3
"""Fake NVD API plus a fake web server whose Server header nmap detects.

Usage: mock_nvd.py <scenario> <server banner> <api port> <web port>
Prints one line per API request.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

scenario, banner = sys.argv[1], sys.argv[2]
api_port, web_port = int(sys.argv[3]), int(sys.argv[4])
requests = 0


def v3(score, severity):
    return {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": severity}}]}


def cve(cve_id, metrics, desc="test", status="Analyzed", **cpe_match):
    c = {"id": cve_id, "vulnStatus": status, "metrics": metrics,
         "descriptions": [{"lang": "en", "value": desc}]}
    if cpe_match:
        c["configurations"] = [{"nodes": [{"cpeMatch": [cpe_match]}]}]
    return {"cve": c}


ANY = "cpe:2.3:a:x:y:*:*:*:*:*:*:*:*"


def results(query):
    cpe = query.get("virtualMatchString", "")
    if scenario == "big":
        return [cve(f"CVE-2020-{i}", v3(9.8, "CRITICAL"), "x" * 12000) for i in range(200)]
    if scenario in ("paging", "partial"):
        return [cve(f"CVE-2010-{i}", v3(5.0, "MEDIUM")) for i in range(700)] + [cve("CVE-2026-1", v3(10, "CRITICAL"))]
    if scenario == "huge":
        return [cve(f"CVE-2010-{i}", v3(5.0, "MEDIUM")) for i in range(3000)] + [cve("CVE-2026-1", v3(10, "CRITICAL"))]
    if scenario == "metrics":
        return [cve("CVE-1-LOW", v3(3.1, "LOW")),
                cve("CVE-1-V4", {"cvssMetricV40": [{"type": "Secondary", "cvssData": {"baseScore": 9.3, "baseSeverity": "CRITICAL"}}]}),
                cve("CVE-1-REJECTED", {}, status="Rejected")]
    if scenario == "alias":
        return [cve("CVE-1-ALIAS", v3(7.7, "HIGH"))] if ":f5:nginx:1.18.0" in cpe else []
    if scenario == "ranges" and "keywordSearch" in query:
        m = v3(5.0, "MEDIUM")
        return [cve("CVE-NO-OLD", m, criteria=ANY, versionEndExcluding="1.0"),
                cve("CVE-NO-NEW", m, criteria=ANY, versionStartIncluding="1.19"),
                cve("CVE-NO-FIXED", m, criteria=ANY, versionEndExcluding="1.18.0"),
                cve("CVE-NO-EXACT", m, criteria="cpe:2.3:a:x:y:1.1:*:*:*:*:*:*:*"),
                cve("CVE-NO-PLATFORM", m, criteria=ANY, vulnerable=False),
                cve("CVE-YES-RANGE", m, criteria=ANY, versionStartIncluding="1.9", versionEndExcluding="1.18.1"),
                cve("CVE-YES-LAST", m, criteria=ANY, versionEndIncluding="1.18"),
                cve("CVE-YES-EXACT", m, criteria="cpe:2.3:a:x:y:1.18.0:*:*:*:*:*:*:*"),
                cve("CVE-YES-UNANALYSED", m)]
    if scenario == "retry":
        return [cve("CVE-1-RETRY", v3(7.7, "HIGH"))]
    return []


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        global requests
        requests += 1
        query = {k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()}
        print("REQ", json.dumps(query), flush=True)
        start, size = int(query.get("startIndex", 0)), int(query["resultsPerPage"])
        status = 200
        if scenario == "down" or (scenario == "retry" and requests == 1) or (scenario == "partial" and start > 0):
            status = 403
        if scenario == "badkey":
            status = 404
        found = results(query)
        body = b""
        if status == 200:
            body = json.dumps({"totalResults": len(found), "vulnerabilities": found[start:start + size]}).encode()
        self.send_response(status)
        if scenario == "badkey":
            self.send_header("message", "Invalid apiKey.")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class Web(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        return banner

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")


web = ThreadingHTTPServer(("127.0.0.1", web_port), Web)
threading.Thread(target=web.serve_forever, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", api_port), Api).serve_forever()
