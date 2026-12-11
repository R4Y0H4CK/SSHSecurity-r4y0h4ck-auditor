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
    from . import __version__
    headers = {"User-Agent": f"ssh-security-auditor/{__version__}", "Accept": "application/json"}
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
    if cpe_version == "*":
        if not any(isinstance(bound, str) and bound for bound in (
            start_i, start_e, end_i, end_e
        )):
            return None
    else:
        exact = compare_versions(version, cpe_version)
        if exact is None:
            return None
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


def _tri_and(values: list[bool | None]) -> bool | None:
    if any(value is False for value in values):
        return False
    if all(value is True for value in values):
        return True
    return None


def _tri_or(values: list[bool | None]) -> bool | None:
    if any(value is True for value in values):
        return True
    if all(value is False for value in values):
        return False
    return None


def _banner_vendor_family(vendor_hint: str | None) -> str | None:
    if not isinstance(vendor_hint, str):
        return None
    lowered = vendor_hint.lower()
    if lowered in {"debian", "ubuntu", "kali"}:
        return "debian-family"
    if lowered in {"red hat", "centos", "rocky linux", "almalinux"}:
        return "redhat-family"
    if lowered == "microsoft windows":
        return "windows-family"
    if lowered == "amazon linux":
        return "amazon-family"
    if lowered == "alpine linux":
        return "alpine-family"
    if lowered == "freebsd":
        return "freebsd-family"
    if lowered == "openbsd":
        return "openbsd-family"
    return None


def _cpe_vendor_family(parsed: tuple[str, str, str] | None) -> str | None:
    if parsed is None:
        return None
    vendor, product, _version = parsed
    vendor = vendor.lower()
    product = product.lower()
    if vendor in {"debian", "canonical", "kali"}:
        return "debian-family"
    if vendor in {"redhat", "red_hat", "centos", "rocky", "almalinux"}:
        return "redhat-family"
    if vendor in {"microsoft", "microsoft_corporation"} or "windows" in product:
        return "windows-family"
    if vendor in {"amazon", "amazon_linux"}:
        return "amazon-family"
    if vendor in {"alpine", "alpinelinux"}:
        return "alpine-family"
    if vendor in {"freebsd"}:
        return "freebsd-family"
    if vendor in {"openbsd"}:
        return "openbsd-family"
    return None


def _evaluate_cpe_match(
    match: dict,
    product: str | None,
    version: str | None,
    matched_cpes: list[str],
    contextual_cpes: list[str],
    vendor_hint: str | None,
    vendor_mismatches: list[str],
) -> bool | None:
    """Evaluate one CPE predicate using only evidence present in the banner."""
    criteria = match.get("criteria") or match.get("cpe23Uri")
    parsed = _cpe_vendor_product(criteria)
    if parsed is None:
        return None

    accepted = PRODUCT_CPE.get(product, set())
    is_target_product = (parsed[0], parsed[1]) in accepted

    if is_target_product and match.get("vulnerable") is True:
        if isinstance(criteria, str) and criteria not in matched_cpes:
            matched_cpes.append(criteria)
        if not version:
            return None
        return _version_in_cpe_range(version, match)

    if match.get("vulnerable") is False:
        if isinstance(criteria, str) and criteria not in contextual_cpes:
            contextual_cpes.append(criteria)
        banner_family = _banner_vendor_family(vendor_hint)
        cpe_family = _cpe_vendor_family(parsed)
        if banner_family and cpe_family and banner_family != cpe_family:
            if isinstance(criteria, str) and criteria not in vendor_mismatches:
                vendor_mismatches.append(criteria)
            return False
        return None

    return None


def _evaluate_cpe_node(
    node: Any,
    product: str | None,
    version: str | None,
    matched_cpes: list[str],
    contextual_cpes: list[str],
    negated_nodes: list[bool],
    vendor_hint: str | None,
    vendor_mismatches: list[str],
) -> bool | None:
    """Recursively evaluate NVD AND/OR nodes with three-valued logic."""
    if isinstance(node, list):
        return _tri_or([
            _evaluate_cpe_node(
                child, product, version, matched_cpes, contextual_cpes, negated_nodes,
                vendor_hint, vendor_mismatches,
            )
            for child in node
        ]) if node else None
    if not isinstance(node, dict):
        return None

    predicates: list[bool | None] = []
    cpe_matches = node.get("cpeMatch")
    if isinstance(cpe_matches, list):
        predicates.extend(
            _evaluate_cpe_match(
                match, product, version, matched_cpes, contextual_cpes,
                vendor_hint, vendor_mismatches,
            )
            for match in cpe_matches if isinstance(match, dict)
        )

    for child_key in ("nodes", "children"):
        children = node.get(child_key)
        if isinstance(children, list):
            predicates.extend(
                _evaluate_cpe_node(
                    child, product, version, matched_cpes, contextual_cpes, negated_nodes,
                    vendor_hint, vendor_mismatches,
                )
                for child in children
            )

    if not predicates:
        return None

    operator = str(node.get("operator", "OR")).upper()
    result = _tri_and(predicates) if operator == "AND" else _tri_or(predicates)
    if node.get("negate") is True:
        negated_nodes.append(True)
        return None if result is None else not result
    return result


def assess_cve_applicability(cve: dict, banner_info: dict) -> dict:
    """Assess NVD applicability without flattening AND/OR CPE semantics."""
    product = banner_info.get("product")
    version = banner_info.get("upstream_version")
    matched_cpes: list[str] = []
    contextual_cpes: list[str] = []
    negated_nodes: list[bool] = []
    vendor_mismatches: list[str] = []
    vendor_hint = banner_info.get("vendor_hint")
    configurations = cve.get("configurations", [])

    configuration_results: list[bool | None] = []
    if isinstance(configurations, list):
        for configuration in configurations:
            configuration_results.append(
                _evaluate_cpe_node(
                    configuration, product, version, matched_cpes, contextual_cpes,
                    negated_nodes, vendor_hint, vendor_mismatches,
                )
            )
    elif isinstance(configurations, dict):
        configuration_results.append(
            _evaluate_cpe_node(
                configurations, product, version, matched_cpes, contextual_cpes,
                negated_nodes, vendor_hint, vendor_mismatches,
            )
        )

    overall = _tri_or(configuration_results) if configuration_results else None
    # Negated NVD predicates are retained as indeterminate for this product
    # banner-only evaluator; avoid turning a negated match into a positive CVE.
    if negated_nodes and overall is True:
        overall = None

    target_version_matches = any(
        _version_in_cpe_range(version or "", match) is True
        for match in _walk_cpe_matches(configurations)
        if match.get("vulnerable") is True
        and (
            (_cpe_vendor_product(match.get("criteria") or match.get("cpe23Uri")) or (None, None, None))[:2]
            in PRODUCT_CPE.get(product, set())
        )
    )

    if not matched_cpes:
        status = "UNKNOWN"
        rationale = (
            "NVD did not provide a matching vulnerable CPE for the detected SSH product. "
            "No applicability conclusion can be made."
        )
    elif overall is True:
        if banner_info.get("vendor_hint"):
            status = "POTENTIAL"
            rationale = (
                "The SSH product/version predicate matches an NVD affected range, but vendor "
                "package state or additional AND-context CPE predicates cannot be validated "
                "from the remote banner. Distribution backported fixes and package revisions remain unknown."
            )
        else:
            status = "LIKELY_AFFECTED"
            rationale = (
                "The upstream banner version satisfies an NVD vulnerable CPE configuration. "
                "This is a likely applicability match, not proof of exploitability or installed package state."
            )
    elif overall is False:
        status = "LIKELY_NOT_AFFECTED"
        rationale = (
            "All evaluable NVD configuration branches are false for the upstream banner version "
            "or the advertised vendor hint conflicts with a required platform CPE. "
            "The vendor hint is not authoritative package metadata."
        )
    elif target_version_matches:
        status = "POTENTIAL"
        rationale = (
            "The target product/version range matches, but one or more required CPE context "
            "predicates are unknown. The configuration cannot be confirmed without platform evidence."
        )
    else:
        status = "UNKNOWN"
        rationale = (
            "NVD CPE version bounds or one or more required configuration predicates could not "
            "be evaluated from the available SSH banner."
        )

    return {
        "applicability": status,
        "applicability_rationale": rationale,
        "matched_cpe": matched_cpes,
        "contextual_cpe": contextual_cpes,
        "vendor_context_mismatch_cpe": vendor_mismatches,
        "configuration_result": (
            "TRUE" if overall is True else "FALSE" if overall is False else "UNKNOWN"
        ),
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
    """Query every NVD page for a keyword and optionally filter by product CPE.

    ``limit`` is the page size (bounded by NVD's 2000-record API maximum),
    not a total-result cap. All pages reported by NVD are processed.
    """
    page_size = min(max(int(limit), 1), 2000)
    items: list[dict] = []
    unmatched = 0
    total_results: int | None = None
    start_index = 0
    error = None

    try:
        while total_results is None or start_index < total_results:
            params = urllib.parse.urlencode({
                "keywordSearch": keyword,
                "resultsPerPage": page_size,
                "startIndex": start_index,
            })
            data = _http_json(f"{NVD_URL}?{params}")
            vulnerabilities = data.get("vulnerabilities", [])
            if not isinstance(vulnerabilities, list):
                raise ValueError("NVD returned an invalid vulnerabilities field")

            reported_total = data.get("totalResults")
            if isinstance(reported_total, int) and reported_total >= 0:
                total_results = reported_total
            elif total_results is None:
                total_results = len(vulnerabilities)

            for entry in vulnerabilities:
                if not isinstance(entry, dict):
                    continue
                item = _extract_nvd_item(entry, banner_info)
                if item is None:
                    continue
                if banner_info is not None and not item.get("matched_cpe"):
                    unmatched += 1
                    continue
                items.append(item)

            if not vulnerabilities:
                break
            start_index += len(vulnerabilities)
            if len(vulnerabilities) < page_size:
                break

    except Exception as exc:
        error = str(exc)

    counts = {
        state: sum(1 for item in items if item.get("applicability") == state)
        for state in sorted(APPLICABILITY_STATES)
    }
    return {
        "source": "NVD", "retrieved_at": _now(), "query": keyword,
        "items": items, "matched_product_records": len(items),
        "unmatched_keyword_candidates": unmatched,
        "applicability_counts": counts, "error": error,
        "total_results_reported": total_results,
        "results_processed": start_index,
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
