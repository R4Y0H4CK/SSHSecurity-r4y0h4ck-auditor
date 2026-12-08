
"""CVE enrichment with normalized CVSS data.

Remote banner matching is intentionally non-authoritative.
NVD keyword matches are candidates, not proof of applicability.
"""
from __future__ import annotations

import json
import math
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_URL = "https://api.osv.dev/v1/query"

MAX_RESPONSE_BYTES = 5 * 1024 * 1024
HTTP_TIMEOUT = 15

# Prefer the newest available CVSS specification.
NVD_METRIC_PREFERENCE = (
    "cvssMetricV40",
    "cvssMetricV31",
    "cvssMetricV30",
    "cvssMetricV2",
)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _http_json(
    url: str,
    timeout: float = HTTP_TIMEOUT,
    data: dict | None = None,
) -> dict:
    body = None if data is None else json.dumps(data).encode("utf-8")

    headers = {
        "User-Agent": "ssh-security-auditor/0.2.0",
        "Accept": "application/json",
    }

    if body is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=body, headers=headers)

    with urllib.request.urlopen(req, timeout=timeout) as response:
        raw = response.read(MAX_RESPONSE_BYTES + 1)

        if len(raw) > MAX_RESPONSE_BYTES:
            raise ValueError(
                "Vulnerability provider response exceeds 5 MiB limit"
            )

        parsed = json.loads(raw.decode("utf-8"))

        if not isinstance(parsed, dict):
            raise ValueError("Vulnerability provider returned invalid JSON")

        return parsed


def _normalize_severity(value: Any) -> str | None:
    if not isinstance(value, str):
        return None

    severity = value.strip().upper()

    aliases = {
        "CRITICAL": "CRITICAL",
        "HIGH": "HIGH",
        "MEDIUM": "MEDIUM",
        "MODERATE": "MEDIUM",
        "LOW": "LOW",
        "NONE": "NONE",
    }

    return aliases.get(severity)


def _severity_from_score(score: float) -> str:
    """Apply the report's documented CVSS severity bands."""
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

    if not math.isfinite(score) or not 0.0 <= score <= 10.0:
        return None

    return score


def _extract_nvd_cvss(metrics: dict) -> dict:
    """Extract the highest-preference available NVD CVSS metric."""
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
                "cvss_version": version,
                "cvss_score": score,
                "cvss_severity": severity,
                "cvss_vector": vector if isinstance(vector, str) else None,
            }

    return {
        "cvss_version": None,
        "cvss_score": None,
        "cvss_severity": None,
        "cvss_vector": None,
    }


def _extract_osv_cvss(vulnerability: dict) -> dict:
    """
    Extract explicit numeric CVSS data from OSV.

    OSV commonly supplies a CVSS vector instead of a numeric score.
    This function deliberately does not calculate a score from a vector.
    """
    result = {
        "cvss_version": None,
        "cvss_score": None,
        "cvss_severity": None,
        "cvss_vector": None,
    }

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
        possible_scores = (
            "cvss_score",
            "cvssScore",
            "baseScore",
            "base_score",
        )

        for key in possible_scores:
            score = _valid_score(database_specific.get(key))

            if score is not None:
                result["cvss_score"] = score
                result["cvss_severity"] = _severity_from_score(score)
                break

        if result["cvss_severity"] is None:
            result["cvss_severity"] = _normalize_severity(
                database_specific.get("severity")
            )

    return result


def query_nvd(keyword: str = "OpenSSH", limit: int = 20) -> dict:
    limit = min(max(int(limit), 1), 100)

    params = urllib.parse.urlencode({
        "keywordSearch": keyword,
        "resultsPerPage": limit,
    })

    try:
        data = _http_json(f"{NVD_URL}?{params}")
        items = []

        vulnerabilities = data.get("vulnerabilities", [])

        if not isinstance(vulnerabilities, list):
            raise ValueError("NVD returned an invalid vulnerabilities field")

        for entry in vulnerabilities:
            if not isinstance(entry, dict):
                continue

            cve = entry.get("cve", {})

            if not isinstance(cve, dict):
                continue

            descriptions = cve.get("descriptions", [])

            if not isinstance(descriptions, list):
                descriptions = []

            english_description = next(
                (
                    description.get("value", "")
                    for description in descriptions
                    if isinstance(description, dict)
                    and description.get("lang") == "en"
                ),
                "",
            )

            metrics = cve.get("metrics", {})
            cvss = _extract_nvd_cvss(metrics)

            items.append({
                "id": cve.get("id"),
                "published": cve.get("published"),
                "last_modified": cve.get("lastModified"),
                "description": english_description,
                "source": "NVD",
                "status": "CANDIDATE_REQUIRES_VERSION_AND_VENDOR_VALIDATION",
                "metrics_present": bool(metrics),
                **cvss,
            })

        return {
            "source": "NVD",
            "retrieved_at": _now(),
            "items": items,
            "error": None,
        }

    except Exception as exc:
        return {
            "source": "NVD",
            "retrieved_at": _now(),
            "items": [],
            "error": str(exc),
        }


def query_osv(package: str, ecosystem: str, version: str) -> dict:
    """Query OSV advisories for an exact package ecosystem and version."""
    try:
        data = _http_json(
            OSV_URL,
            data={
                "package": {
                    "name": package,
                    "ecosystem": ecosystem,
                },
                "version": version,
            },
        )

        items = []

        vulnerabilities = data.get("vulns", [])

        if not isinstance(vulnerabilities, list):
            raise ValueError("OSV returned an invalid vulns field")

        for vuln in vulnerabilities:
            if not isinstance(vuln, dict):
                continue

            items.append({
                "id": vuln.get("id"),
                "summary": vuln.get("summary"),
                "details": str(vuln.get("details", ""))[:2000],
                "source": f"OSV/{ecosystem}",
                "status": "OSV_MATCH_FOR_SUPPLIED_PACKAGE_VERSION",
                "modified": vuln.get("modified"),
                **_extract_osv_cvss(vuln),
            })

        return {
            "source": f"OSV/{ecosystem}",
            "retrieved_at": _now(),
            "items": items,
            "error": None,
        }

    except Exception as exc:
        return {
            "source": f"OSV/{ecosystem}",
            "retrieved_at": _now(),
            "items": [],
            "error": str(exc),
        }


def collect_cve_data(
    product: str,
    package: str | None = None,
    ecosystem: str | None = None,
    package_version: str | None = None,
) -> dict:
    result = {
        "nvd": query_nvd(product),
        "vendor_advisories": None,
        "important_limitation": (
            "NVD keyword matches are leads, not proof of applicability. "
            "OSV matches apply only to the exact package ecosystem/name/version "
            "supplied by the operator; a remote SSH banner is not sufficient "
            "to establish these values. CVSS scores describe vulnerability "
            "severity, not whether the audited target is affected."
        ),
    }

    if package and ecosystem and package_version:
        result["vendor_advisories"] = query_osv(
            package,
            ecosystem,
            package_version,
        )

    return result

