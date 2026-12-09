"""Version-aware CVE enrichment for SSH banners.

NVD CPE version ranges are compared with the upstream version advertised by
SSH. Results are estimates, never proof of vulnerability or patch status.
Distribution backports cannot be established from an SSH banner alone.
"""
from __future__ import annotations

import json
import math
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

from .banner import parse_ssh_banner

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"
MAX_RESPONSE_BYTES = 5 * 1024 * 1024
HTTP_TIMEOUT = 15
NVD_RESULTS_PER_PAGE = 200

NVD_METRIC_PREFERENCE = (
    "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2",
)

PRODUCT_CPE = {
    "OpenSSH": {("openbsd", "openssh"), ("openbsd", "openssh-portable")},
    "Dropbear": {("matt_johnston", "dropbear"), ("dropbear", "dropbear")},
    "libssh": {("libssh", "libssh"), ("libssh", "libssh_server")},
}

APPLICABILITY_STATES = {
    "LIKELY_AFFECTED", "LIKELY_NOT_AFFECTED", "POTENTIAL", "UNKNOWN",
    "VENDOR_FIXED_UNCONFIRMED",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _http_json(url: str, timeout: float = HTTP_TIMEOUT, data: dict | None = None) -> dict:
    body = None if data is None else json.dumps(data).encode("utf-8")
    headers = {"User-Agent": "ssh-security-auditor/0.2.0", "Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("Vulnerability provider response exceeds 5 MiB limit")
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("Vulnerability provider returned invalid JSON")
    return parsed


def _normalize_severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    return {
        "CRITICAL": "CRITICAL", "HIGH": "HIGH", "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM", "LOW": "LOW", "NONE": "NONE",
    }.get(value.strip().upper())


def _severity_from_score(score: float) -> str:
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _valid_score(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    try:
        score = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return score if math.isfinite(score) and 0.0 <= score <= 10.0 else None


def _extract_nvd_cvss(metrics: dict) -> dict:
    if not isinstance(metrics, dict):
        metrics = {}
    for metric_name in NVD_METRIC_PREFERENCE:
        entries = metrics.get(metric_name)
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            cvss_data = entry.get("cvssData")
            if not isinstance(cvss_data, dict):
                continue
            score = _valid_score(cvss_data.get("baseScore"))
            if score is None:
                continue
            version = cvss_data.get("version")
            if not isinstance(version, str):
                version = metric_name.replace("cvssMetric", "")
            severity = (
                _normalize_severity(cvss_data.get("baseSeverity"))
                or _normalize_severity(entry.get("baseSeverity"))
                or _severity_from_score(score)
            )
            vector = cvss_data.get("vectorString")
            return {
                "cvss_version": version, "cvss_score": score,
                "cvss_severity": severity,
                "cvss_vector": vector if isinstance(vector, str) else None,
            }
    return {"cvss_version": None, "cvss_score": None,
            "cvss_severity": None, "cvss_vector": None}


def _extract_osv_cvss(vulnerability: dict) -> dict:
    result = {"cvss_version": None, "cvss_score": None,
              "cvss_severity": None, "cvss_vector": None}
    severity_entries = vulnerability.get("severity", [])
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if not isinstance(entry, dict):
                continue
            score_text = entry.get("score")
            if isinstance(score_text, str) and score_text.startswith("CVSS:"):
                result["cvss_vector"] = score_text
                parts = score_text.split("/", 1)[0].split(":")
                if len(parts) > 1:
                    result["cvss_version"] = parts[1]
                break
    database_specific = vulnerability.get("database_specific", {})
    if isinstance(database_specific, dict):
        for key in ("cvss_score", "cvssScore", "baseScore", "base_score"):
            score = _valid_score(database_specific.get(key))
            if score is not None:
                result["cvss_score"] = score
                result["cvss_severity"] = _severity_from_score(score)
                break
        if result["cvss_severity"] is None:
            result["cvss_severity"] = _normalize_severity(database_specific.get("severity"))
    return result


def _version_tokens(value: str) -> tuple[tuple[int, Any], ...] | None:
    """Tokenize common upstream versions without imposing distro semantics."""
    if not isinstance(value, str) or not re.match(r"^\s*\d", value):
        return None
    parts = re.findall(r"[0-9]+|[A-Za-z]+", value.strip().lower())
    if not parts:
        return None
    return tuple((0, int(part)) if part.isdigit() else (1, part) for part in parts)


def compare_versions(left: str, right: str) -> int | None:
    """Compare simple upstream version tokens; return None if unparseable."""
    a, b = _version_tokens(left), _version_tokens(right)
    if a is None or b is None:
        return None
    # Pad with numeric zeroes so 9.8 and 9.8.0 compare equally.
    length = max(len(a), len(b))
    zero = (0, 0)
    a = a + (zero,) * (length - len(a))
    b = b + (zero,) * (length - len(b))
    return (a > b) - (a < b)


def _cpe_vendor_product(criteria: str) -> tuple[str, str, str] | None:
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:"):
        return None
    parts = criteria.split(":")
    if len(parts) < 6:
        return None
    return parts[3].lower(), parts[4].lower(), parts[5]


def _walk_cpe_matches(value: Any):
    if isinstance(value, dict):
        cpe_matches = value.get("cpeMatch")
        if isinstance(cpe_matches, list):
            for item in cpe_matches:
                if isinstance(item, dict):
                    yield item
        for key, child in value.items():
            if key == "cpeMatch":
                continue
            if isinstance(child, (dict, list)):
                yield from _walk_cpe_matches(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_cpe_matches(child)


def _has_and_cpe_condition(value: Any) -> bool:
    """Flag conjunctions that may require additional, unobserved host CPEs."""
    if isinstance(value, dict):
        if str(value.get("operator", "")).upper() == "AND":
            if value.get("cpeMatch") or value.get("nodes") or value.get("children"):
                return True
        return any(_has_and_cpe_condition(child) for key, child in value.items()
                   if key != "cpeMatch" and isinstance(child, (dict, list)))
    if isinstance(value, list):
        return any(_has_and_cpe_condition(child) for child in value)
    return False


def _version_in_cpe_range(version: str, cpe_match: dict) -> bool | None:
    """Return True/False for a determinate CPE range, else None."""
    if cpe_match.get("vulnerable") is not True:
        return None
    criteria = cpe_match.get("criteria") or cpe_match.get("cpe23Uri")
    parsed = _cpe_vendor_product(criteria)
    if parsed is None:
        return None
    cpe_version = parsed[2]
    start_i = cpe_match.get("versionStartIncluding")
    start_e = cpe_match.get("versionStartExcluding")
    end_i = cpe_match.get("versionEndIncluding")
    end_e = cpe_match.get("versionEndExcluding")

    if cpe_version == "-":
        return None
    if cpe_version != "*":
        exact = compare_versions(version, cpe_version)
        if exact is None:
            return None
        # A concrete CPE version is an exact match unless explicit bounds
        # additionally constrain it.
        if exact != 0:
            return False

    for bound, inclusive, lower in (
        (start_i, True, True), (start_e, False, True),
        (end_i, True, False), (end_e, False, False),
    ):
        if not isinstance(bound, str) or not bound:
            continue
        comparison = compare_versions(version, bound)
        if comparison is None:
            return None
        if lower and (comparison < 0 or (comparison == 0 and not inclusive)):
            return False
        if not lower and (comparison > 0 or (comparison == 0 and not inclusive)):
            return False
    return True


def assess_cve_applicability(cve: dict, banner_info: dict) -> dict:
    """Assess NVD CPE applicability against the upstream version in a banner."""
    product = banner_info.get("product")
    version = banner_info.get("upstream_version")
    accepted = PRODUCT_CPE.get(product, set())
    outcomes: list[bool | None] = []
    matched_cpes: list[str] = []
    configurations = cve.get("configurations", [])
    for match in _walk_cpe_matches(configurations):
        if match.get("vulnerable") is False:
            continue
        criteria = match.get("criteria") or match.get("cpe23Uri")
        parsed = _cpe_vendor_product(criteria)
        if parsed is None or (parsed[0], parsed[1]) not in accepted:
            continue
        matched_cpes.append(criteria)
        outcomes.append(_version_in_cpe_range(version or "", match))
    conjunction_requires_context = _has_and_cpe_condition(configurations)

    if not outcomes:
        status = "UNKNOWN"
        rationale = "NVD did not provide a matching vulnerable CPE product/version range; no applicability claim is made."
    elif any(outcome is True for outcome in outcomes):
        if banner_info.get("vendor_hint") or conjunction_requires_context:
            status = "POTENTIAL"
            rationale = (
                "The upstream banner version falls inside an NVD affected range, but additional vendor or CPE configuration context is required. "
                "Backported fixes, package revisions, and conjunctive platform conditions cannot be verified remotely from this banner."
            )
        else:
            status = "LIKELY_AFFECTED"
            rationale = "The upstream banner version falls inside an NVD vulnerable CPE range; this is a likely match, not proof of exploitability."
    elif all(outcome is False for outcome in outcomes):
        status = "LIKELY_NOT_AFFECTED"
        rationale = "The upstream banner version falls outside the matching NVD vulnerable CPE ranges; vendor-specific packaging may still differ."
    else:
        status = "UNKNOWN"
        rationale = "NVD CPE version bounds could not be fully evaluated against the banner version."

    return {
        "applicability": status,
        "applicability_rationale": rationale,
        "matched_cpe": matched_cpes,
        "detected_product": product,
        "detected_upstream_version": version,
        "detected_vendor_hint": banner_info.get("vendor_hint"),
        "package_version_verified": False,
    }


def _extract_nvd_item(entry: dict, banner_info: dict | None = None) -> dict | None:
    cve = entry.get("cve")
    if not isinstance(cve, dict):
        return None
    descriptions = cve.get("descriptions", [])
    if not isinstance(descriptions, list):
        descriptions = []
    description = next((d.get("value", "") for d in descriptions
                        if isinstance(d, dict) and d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    item = {
        "id": cve.get("id"), "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "description": description, "source": "NVD",
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve.get('id')}" if cve.get("id") else None,
        "metrics_present": bool(metrics), **_extract_nvd_cvss(metrics),
    }
    if banner_info is None:
        item["status"] = "CANDIDATE_REQUIRES_VERSION_AND_VENDOR_VALIDATION"
    else:
        item.update(assess_cve_applicability(cve, banner_info))
        item["status"] = item["applicability"]
    return item


def query_nvd(keyword: str = "OpenSSH", limit: int = 20, banner_info: dict | None = None) -> dict:
    """Query NVD; when banner_info is supplied, return only product CPE matches."""
    limit = min(max(int(limit), 1), 2000)
    params = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": limit})
    try:
        data = _http_json(f"{NVD_URL}?{params}")
        vulnerabilities = data.get("vulnerabilities", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("NVD returned an invalid vulnerabilities field")
        items = []
        unmatched = 0
        for entry in vulnerabilities:
            if not isinstance(entry, dict):
                continue
            item = _extract_nvd_item(entry, banner_info)
            if item is None:
                continue
            if banner_info is not None:
                if not item.get("matched_cpe"):
                    unmatched += 1
                    continue
                # A matched product with indeterminate range remains visible
                # as UNKNOWN, but generic keyword-only hits are never shown.
            items.append(item)
        counts = {state: sum(1 for item in items if item.get("applicability") == state)
                  for state in sorted(APPLICABILITY_STATES)}
        return {
            "source": "NVD", "retrieved_at": _now(), "query": keyword,
            "items": items, "matched_product_records": len(items),
            "unmatched_keyword_candidates": unmatched,
            "applicability_counts": counts, "error": None,
        }
    except Exception as exc:
        return {
            "source": "NVD", "retrieved_at": _now(), "query": keyword,
            "items": [], "matched_product_records": 0,
            "unmatched_keyword_candidates": 0, "applicability_counts": {},
            "error": str(exc),
        }


def query_osv(package: str, ecosystem: str, version: str) -> dict:
    """Query OSV for exact package metadata explicitly supplied by operator."""
    try:
        data = _http_json(OSV_URL, data={
            "package": {"name": package, "ecosystem": ecosystem},
            "version": version,
        })
        vulnerabilities = data.get("vulns", [])
        if not isinstance(vulnerabilities, list):
            raise ValueError("OSV returned an invalid vulns field")
        items = []
        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                continue
            items.append({
                "id": vuln.get("id"), "summary": vuln.get("summary"),
                "details": str(vuln.get("details", ""))[:2000],
                "source": f"OSV/{ecosystem}",
                "status": "OSV_MATCH_FOR_SUPPLIED_PACKAGE_VERSION",
                "modified": vuln.get("modified"), **_extract_osv_cvss(vuln),
            })
        return {"source": f"OSV/{ecosystem}", "retrieved_at": _now(),
                "package": package, "package_version": version,
                "items": items, "error": None}
    except Exception as exc:
        return {"source": f"OSV/{ecosystem}", "retrieved_at": _now(),
                "package": package, "package_version": version,
                "items": [], "error": str(exc)}


def collect_cve_data(
    product: str,
    package: str | None = None,
    ecosystem: str | None = None,
    package_version: str | None = None,
    banner: str | dict | None = None,
) -> dict:
    """Collect banner-filtered NVD data and optional exact-coordinate OSV data.

    The original positional arguments remain supported. Passing no banner
    retains legacy keyword-candidate behavior for external callers; the CLI
    always passes the observed banner and therefore uses version applicability.
    """
    banner_info = banner if isinstance(banner, dict) else parse_ssh_banner(banner)
    supported = bool(banner_info.get("supported_for_nvd_matching"))
    detected_product = banner_info.get("product")
    nvd_keyword = detected_product or product or "SSH"
    if supported:
        nvd = query_nvd(nvd_keyword, NVD_RESULTS_PER_PAGE, banner_info)
    elif banner is None:
        nvd = query_nvd(nvd_keyword)
    else:
        nvd = {
            "source": "NVD", "retrieved_at": _now(), "query": nvd_keyword,
            "items": [], "matched_product_records": 0,
            "unmatched_keyword_candidates": 0, "applicability_counts": {},
            "error": None,
            "note": "Product/version not confidently recognized; product-specific CVE matching was skipped.",
        }

    result = {
        "nvd": nvd, "vendor_advisories": None,
        "banner_assessment": banner_info,
        "important_limitation": (
            "CVE applicability is estimated from the SSH software/version banner and NVD CPE ranges. "
            "It is not proof of vulnerability or exploitability. Distribution backports, package revisions, "
            "build options and vendor patches cannot be verified from a remote banner. "
            "OSV is queried only when the operator supplies exact package name, ecosystem and installed version."
        ),
    }
    if package and ecosystem and package_version:
        result["vendor_advisories"] = query_osv(package, ecosystem, package_version)
    return result
