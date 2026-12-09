from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


CLASSIFICATION_COLORS = {
    "RECOMENDADO": "\033[32m", "SEGURO": "\033[92m",
    "DÉBIL": "\033[38;5;208m", "DEBIL": "\033[38;5;208m",
    "INSEGURO": "\033[38;5;196m",
}
CVSS_COLORS = {
    "CRITICAL": "\033[38;5;88m", "HIGH": "\033[38;5;196m",
    "MEDIUM": "\033[38;5;208m", "LOW": "\033[38;5;220m",
}
RESET = "\033[0m"
HTML_CLASSIFICATION_COLORS = {
    "RECOMENDADO": "#00C853", "SEGURO": "#8BCF9B",
    "DÉBIL": "#FF9800", "DEBIL": "#FF9800", "INSEGURO": "#FF1744",
}
HTML_CVSS_COLORS = {
    "CRITICAL": "#8B0000", "HIGH": "#FF1744",
    "MEDIUM": "#FF9800", "LOW": "#FFC107",
}


def supports_color() -> bool:
    if "NO_COLOR" in os.environ or os.environ.get("TERM", "").lower() == "dumb":
        return False
    return bool(getattr(__import__("sys").stdout, "isatty", lambda: False)())


def _colorize(text: str, color: str | None, enabled: bool) -> str:
    return f"{color}{text}{RESET}" if enabled and color else text


def _cvss_severity(item: dict) -> str | None:
    severity = item.get("cvss_severity")
    if isinstance(severity, str) and severity.upper() in CVSS_COLORS:
        return severity.upper()
    score = item.get("cvss_score")
    if isinstance(score, bool):
        return None
    try:
        score = float(score)
    except (TypeError, ValueError, OverflowError):
        return None
    if not 0.0 <= score <= 10.0:
        return None
    if score == 0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


def _cvss_label(item: dict) -> str:
    score, version, severity = item.get("cvss_score"), item.get("cvss_version"), _cvss_severity(item)
    if score is None or severity is None:
        return "CVSS: NOT SCORED"
    try:
        score_text = f"{float(score):.1f}"
    except (TypeError, ValueError, OverflowError):
        return "CVSS: NOT SCORED"
    return f"CVSS v{version or 'unknown'}: {score_text} ({severity})"


def _format_cve_line(item: dict, description: str) -> str:
    return f"  - {item.get('id') or 'Unknown ID'}: {_cvss_label(item)} | {description[:220]}"


def _render_banner_assessment(info: dict) -> list[str]:
    if not info:
        return ["Banner assessment    : unavailable"]
    return [
        "BANNER PRODUCT ASSESSMENT",
        f"SSH software          : {info.get('software') or 'Unknown'}",
        f"Product               : {info.get('product') or 'Unknown'}",
        f"Upstream version      : {info.get('upstream_version') or 'Unknown'}",
        f"Vendor hint           : {info.get('vendor_hint') or 'Unknown'}",
        f"OS family hint        : {info.get('os_family_hint') or 'Unknown'}",
        "Installed package     : NOT VERIFIED FROM REMOTE BANNER",
    ]


def render_console(data: dict, color: bool = False) -> str:
    evaluation = data.get("evaluation", {})
    posture = str(evaluation.get("posture", "NOT EVALUATED"))
    lines = [
        "=" * 76, "                     SSH SECURITY AUDITOR", "=" * 76,
        f"TARGET       : {data.get('target', 'Unknown')}:{data.get('port', 22)}",
        f"BANNER       : {data.get('banner') or 'Unavailable'}",
        f"POSTURE      : {_colorize(posture, CLASSIFICATION_COLORS.get(posture.upper()), color)}",
        "", "CRYPTOGRAPHIC ALGORITHMS",
    ]
    for item in evaluation.get("findings", []):
        classification = str(item.get("classification", "UNKNOWN")).upper()
        label = _colorize(f"[{classification:<11}]", CLASSIFICATION_COLORS.get(classification), color)
        lines.append(f"{label} {item.get('type', 'N/A'):<8} {item.get('algorithm', 'N/A')}")

    pqc = evaluation.get("pqc", {})
    prediction = data.get("negotiation_prediction") or {}
    lines += ["", "NEGOTIATION PREDICTION (NOT PROOF)"]
    for field, value in prediction.get("selections", {}).items():
        lines.append(f"{field:<48}: {value or 'NO COMMON ALGORITHM'}")
    lines += [
        "", "POST-QUANTUM ASSESSMENT",
        f"Hybrid KEX advertised : {pqc.get('hybrid_kex_advertised')}",
        f"Negotiation verified  : {pqc.get('negotiation_verified')}",
        f"Hybrid KEX negotiated : {pqc.get('hybrid_kex_negotiated')}",
        f"PQ identity proven    : {pqc.get('fully_post_quantum_identity')}",
        f"Note                  : {pqc.get('note', '')}",
    ]
    handshake = data.get("handshake_verification")
    if handshake:
        host_key = handshake.get("host_key", {})
        lines += [
            "", "COMPLETED UNAUTHENTICATED HANDSHAKE",
            f"Handshake completed  : {handshake.get('completed')}",
            f"Host-key algorithm    : {host_key.get('algorithm')}",
            f"Host-key bits         : {host_key.get('bits')}",
            f"Host-key fingerprint  : {host_key.get('fingerprint_sha256')}",
            f"Identity validated    : {handshake.get('server_identity_validated')}",
        ]
        for field, value in handshake.get("negotiated", {}).items():
            lines.append(f"{field:<32}: {value}")
    if data.get("handshake_error"):
        lines += ["", f"Handshake verification error: {data['handshake_error']}"]

    lines += [""] + _render_banner_assessment(data.get("banner_assessment", {}))
    lines += ["", "CVE APPLICABILITY — BANNER/CPE ESTIMATE"]
    cve_data = data.get("cve", {})
    nvd = cve_data.get("nvd", {})
    nvd_items = nvd.get("items", [])
    lines.append(f"NVD product matches   : {nvd.get('matched_product_records', len(nvd_items))}")
    counts = nvd.get("applicability_counts", {})
    if counts:
        for state in ("LIKELY_AFFECTED", "POTENTIAL", "UNKNOWN", "LIKELY_NOT_AFFECTED", "VENDOR_FIXED_UNCONFIRMED"):
            if counts.get(state):
                lines.append(f"{state:<25}: {counts[state]}")
    elif nvd_items:
        lines.append(f"NVD records            : {len(nvd_items)}")

    # Do not display generic keyword-only or non-applicable NVD records
    # as target vulnerabilities.
    for item in nvd_items[:50]:
        status = item.get("applicability") or item.get("status") or "CANDIDATE"
        status = str(status).upper()

        # Keep these records in the summary counts, but exclude them
        # from the detailed vulnerability section.
        if status == "LIKELY_NOT_AFFECTED":
            continue

        if status == "CANDIDATE_REQUIRES_VERSION_AND_VENDOR_VALIDATION":
            line = _format_cve_line(item, item.get("description", ""))
            lines.append(_colorize(line, CVSS_COLORS.get(_cvss_severity(item)), color))
            continue

        description = item.get("description", "")
        line = _format_cve_line(item, description)
        lines.append(f"[{status}] {line.strip()}")

        rationale = item.get("applicability_rationale")
        if rationale:
            lines.append(f"    Rationale: {rationale}")

        if item.get("source_url"):
            lines.append(f"    Source: {item['source_url']}")

    if nvd.get("unmatched_keyword_candidates"):
        lines.append(f"Generic keyword hits excluded: {nvd['unmatched_keyword_candidates']}")
    if nvd.get("note"):
        lines.append(f"NVD note               : {nvd['note']}")
    if nvd.get("error"):
        lines.append(f"NVD query error        : {nvd['error']}")
    if cve_data.get("important_limitation"):
        lines.append(f"Limitation             : {cve_data['important_limitation']}")

    vendor = cve_data.get("vendor_advisories")
    if vendor:
        vendor_items = vendor.get("items", [])
        lines += ["", f"EXACT-PACKAGE ADVISORIES ({vendor.get('source', 'OSV')})",
                  f"Package                : {vendor.get('package')}",
                  f"Package version        : {vendor.get('package_version')}",
                  f"Advisory records       : {len(vendor_items)}"]
        for item in vendor_items[:50]:
            description = item.get("summary") or item.get("details", "")
            line = _format_cve_line(item, description)
            lines.append(_colorize(line, CVSS_COLORS.get(_cvss_severity(item)), color))
        if vendor.get("error"):
            lines.append(f"OSV query error         : {vendor['error']}")

    lines += [
        "", "MILITARY-GRADE CLAIM",
        "NOT CERTIFIED: no military certification is issued by this tool.",
        "", "Note: remote KEXINIT advertisement is not proof of negotiated algorithms.",
        "CVE applicability is an estimate; CVSS severity does not prove target impact.",
        "=" * 76,
    ]
    return "\n".join(lines)


def _safe_target_name(target: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9.-]+", "_", str(target))
    return safe.strip("._-") or "unknown-target"


def _execution_timestamp(data: dict) -> datetime:
    generated_at = data.get("generated_at")
    if generated_at:
        try:
            timestamp = datetime.fromisoformat(str(generated_at).replace("Z", "+00:00"))
            if timestamp.tzinfo is None:
                timestamp = timestamp.replace(tzinfo=timezone.utc)
            return timestamp.astimezone()
        except (TypeError, ValueError):
            pass
    return datetime.now().astimezone()


def _report_path(base: Path, extension: str) -> Path:
    return Path(f"{base}.{extension}")


def _reserve_report_paths(directory: Path, target: str, timestamp: datetime,
                          formats: list[str]) -> tuple[Path, dict[str, Path]]:
    safe_target = _safe_target_name(target)
    date_time = timestamp.strftime("%Y-%m-%d_%H-%M-%S")
    base_name = f"SSH_report_{safe_target}_{date_time}"
    supported_formats = [ext for ext in ("html", "json") if ext in formats]
    if not supported_formats:
        raise ValueError("At least one supported report format is required")
    counter = 0
    while True:
        suffix = "" if counter == 0 else f"_{counter:02d}"
        base = directory / f"{base_name}{suffix}"
        paths = {ext: _report_path(base, ext) for ext in supported_formats}
        reserved = []
        try:
            for path in paths.values():
                handle = path.open("x", encoding="utf-8")
                handle.close()
                reserved.append(path)
            return base, paths
        except FileExistsError:
            for path in reserved:
                path.unlink(missing_ok=True)
            counter += 1
        except Exception:
            for path in reserved:
                path.unlink(missing_ok=True)
            raise


def _render_html(data: dict) -> str:
    plain_text = render_console(data, color=False)
    cve_items = {}
    cve_data = data.get("cve", {})
    for item in cve_data.get("nvd", {}).get("items", []):
        if item.get("id"):
            cve_items[item["id"]] = item
    vendor = cve_data.get("vendor_advisories") or {}
    for item in vendor.get("items", []):
        if item.get("id"):
            cve_items[item["id"]] = item
    rendered_lines = []
    for line in plain_text.splitlines():
        escaped = html.escape(line)
        css_color = None
        classification_match = re.match(r"^\[(RECOMENDADO|SEGURO|DÉBIL|DEBIL|INSEGURO)\s*\]", line, re.IGNORECASE)
        if classification_match:
            css_color = HTML_CLASSIFICATION_COLORS.get(classification_match.group(1).upper())
        if line.startswith("POSTURE"):
            posture = str(data.get("evaluation", {}).get("posture", "")).upper()
            css_color = HTML_CLASSIFICATION_COLORS.get(posture)
        match = re.search(r"\bCVE-\d{4}-\d+\b", line)
        if match and match.group(0) in cve_items:
            css_color = HTML_CVSS_COLORS.get(_cvss_severity(cve_items[match.group(0)]))
        if css_color:
            escaped = f"<span style='color:{css_color};font-weight:700'>{escaped}</span>"
        rendered_lines.append(escaped)
    body = "\n".join(rendered_lines)
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        "<title>SSH Security Auditor</title><style>"
        "body{font:15px system-ui;max-width:1100px;margin:3rem auto;padding:0 1rem;background:#f8fafc;color:#111827}"
        "h1{font-size:1.7rem}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#111827;color:#e5e7eb;padding:1.5rem;border-radius:10px;line-height:1.6}"
        "</style></head><body><h1>SSH Security Auditor</h1>"
        f"<pre>{body}</pre></body></html>"
    )


def write_reports(data: dict, output: str, formats: list[str]) -> list[str]:
    """Write HTML and/or JSON reports without overwriting prior reports."""
    directory = Path(output)
    directory.mkdir(parents=True, exist_ok=True)
    normalized_formats = list(dict.fromkeys(formats))
    invalid = set(normalized_formats) - {"html", "json"}
    if invalid:
        raise ValueError(f"Unsupported report formats: {', '.join(sorted(invalid))}")
    if not normalized_formats:
        return []
    timestamp = _execution_timestamp(data)
    _, paths = _reserve_report_paths(directory, data.get("target", "unknown-target"), timestamp, normalized_formats)
    written = []
    try:
        if "json" in paths:
            paths["json"].write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
            written.append(str(paths["json"]))
        if "html" in paths:
            paths["html"].write_text(_render_html(data), encoding="utf-8")
            written.append(str(paths["html"]))
    except Exception:
        for path in paths.values():
            path.unlink(missing_ok=True)
        raise
    return written
