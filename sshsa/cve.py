"""CVE enrichment. Remote banner matching is intentionally non-authoritative."""
from __future__ import annotations
import json
import urllib.parse
import urllib.request
from datetime import datetime, timezone

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"


def _http_json(url: str, timeout: float = 15.0, data: dict | None = None) -> dict:
    body = None if data is None else json.dumps(data).encode("utf-8")
    headers = {"User-Agent": "ssh-security-auditor/0.1.0", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read(5 * 1024 * 1024 + 1)
        if len(raw) > 5 * 1024 * 1024:
            raise ValueError("Vulnerability provider response exceeds 5 MiB limit")
        return json.loads(raw.decode("utf-8"))


def query_nvd(keyword: str = "OpenSSH", limit: int = 20) -> dict:
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": min(max(limit, 1), 100)})
    try:
        data = _http_json(f"{NVD_URL}?{params}")
        items = []
        for entry in data.get("vulnerabilities", []):
            cve = entry.get("cve", {})
            descriptions = cve.get("descriptions", [])
            en = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
            metrics = cve.get("metrics", {})
            items.append({"id": cve.get("id"), "published": cve.get("published"), "last_modified": cve.get("lastModified"), "description": en, "source": "NVD", "status": "CANDIDATE_REQUIRES_VERSION_AND_VENDOR_VALIDATION", "metrics_present": bool(metrics)})
        return {"source": "NVD", "retrieved_at": datetime.now(timezone.utc).isoformat(), "items": items, "error": None}
    except Exception as exc:
        return {"source": "NVD", "retrieved_at": datetime.now(timezone.utc).isoformat(), "items": [], "error": str(exc)}


def query_osv(package: str, ecosystem: str, version: str) -> dict:
    """Query OSV package advisories; supported ecosystem/package naming varies."""
    try:
        data = _http_json(OSV_URL, data={"package": {"name": package, "ecosystem": ecosystem}, "version": version})
        items = []
        for vuln in data.get("vulns", []):
            items.append({"id": vuln.get("id"), "summary": vuln.get("summary"), "details": vuln.get("details", "")[:2000], "source": f"OSV/{ecosystem}", "status": "OSV_MATCH_FOR_SUPPLIED_PACKAGE_VERSION", "modified": vuln.get("modified")})
        return {"source": f"OSV/{ecosystem}", "retrieved_at": datetime.now(timezone.utc).isoformat(), "items": items, "error": None}
    except Exception as exc:
        return {"source": f"OSV/{ecosystem}", "retrieved_at": datetime.now(timezone.utc).isoformat(), "items": [], "error": str(exc)}


def collect_cve_data(product: str, package: str | None = None, ecosystem: str | None = None, package_version: str | None = None) -> dict:
    result = {"nvd": query_nvd(product), "vendor_advisories": None, "important_limitation": "NVD keyword matches are leads, not proof of applicability. OSV matches apply only to the exact package ecosystem/name/version supplied by the operator; a remote SSH banner is not sufficient to establish these values."}
    if package and ecosystem and package_version:
        result["vendor_advisories"] = query_osv(package, ecosystem, package_version)
    return result
