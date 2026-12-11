
from __future__ import annotations

import html
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


CLASSIFICATION_ORDER = (
    "RECOMMENDED",
    "SECURE",
    "WEAK",
    "INSECURE",
    "REVIEW",
)

CVE_APPLICABILITY_ORDER = (
    "LIKELY_AFFECTED",
    "POTENTIAL",
    "UNKNOWN",
    "LIKELY_NOT_AFFECTED",
    "VENDOR_FIXED_UNCONFIRMED",
)

CLASSIFICATION_COLORS = {
    "RECOMMENDED": "\033[32m", "SECURE": "\033[92m",
    "WEAK": "\033[38;5;208m", "DEBIL": "\033[38;5;208m",
    "INSECURE": "\033[38;5;196m",
}
CVSS_COLORS = {
    "CRITICAL": "\033[38;5;88m", "HIGH": "\033[38;5;196m",
    "MEDIUM": "\033[38;5;208m", "LOW": "\033[38;5;220m",
}
RESET = "\033[0m"
HTML_CLASSIFICATION_COLORS = {
    "RECOMMENDED": "#00C853", "SECURE": "#8BCF9B",
    "WEAK": "#FF9800", "DEBIL": "#FF9800", "INSECURE": "#FF1744",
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


def _classification_counts(evaluation: dict) -> dict:
    """Return classification counts, including categories with zero findings."""
    supplied_counts = evaluation.get("counts")

    if supplied_counts:
        counts = dict(supplied_counts)
    else:
        counts = {}
        for finding in evaluation.get("findings", []):
            key = str(finding.get("classification", "REVIEW")).upper()
            counts[key] = counts.get(key, 0) + 1

    return {
        classification: counts.get(classification, 0)
        for classification in CLASSIFICATION_ORDER
    }


def _applicability_counts(nvd: dict) -> dict:
    """Return NVD applicability counts with all known states represented."""
    supplied_counts = nvd.get("applicability_counts")

    if supplied_counts is None:
        return {}

    return {
        state: supplied_counts.get(state, 0)
        for state in CVE_APPLICABILITY_ORDER
    }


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
        f"VERSION      : {data.get('version', 'Unknown')}",
        f"GENERATED    : {data.get('generated_at', 'Unknown')}",
        "", "CLASSIFICATION SUMMARY",
    ]

    summary_counts = _classification_counts(evaluation)
    for classification in CLASSIFICATION_ORDER:
        lines.append(f"{classification:<14}: {summary_counts[classification]}")

    lines += ["", "CRYPTOGRAPHIC ALGORITHMS"]
    for item in evaluation.get("findings", []):
        classification = str(item.get("classification", "UNKNOWN")).upper()
        label = _colorize(f"[{classification:<11}]", CLASSIFICATION_COLORS.get(classification), color)
        lines.append(
            f"{label} {item.get('type', 'N/A'):<11} "
            f"{item.get('algorithm', 'N/A')}"
            + (f" [{item['direction']}]" if item.get("direction") else "")
        )
        if item.get("reason"):
            lines.append(f"    Rationale: {item['reason']}")
        if item.get("references"):
            lines.append(f"    References: {', '.join(item['references'])}")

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
    terrapin = evaluation.get("terrapin", {})
    lines += [
        "", "TERRAPIN ASSESSMENT",
        f"Status                 : {terrapin.get('status', 'NOT EVALUATED')}",
        f"Strict KEX server mark : {terrapin.get('server_strict_kex_advertised')}",
        f"Possible combinations : {len(terrapin.get('possible_exposure_combinations', []))}",
        f"Rationale              : {terrapin.get('rationale', '')}",
        f"Limitation             : {terrapin.get('limitation', '')}",
    ]
    for combination in terrapin.get("possible_exposure_combinations", []):
        lines.append(
            f"    {combination.get('direction')}: {combination.get('cipher')} + "
            f"{combination.get('mac')} — {combination.get('reason')}"
        )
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
        if host_key.get("modulus_size_assessment"):
            size_assessment = host_key["modulus_size_assessment"]
            lines.append(
                f"RSA modulus assessment: {size_assessment.get('classification')} "
                f"({size_assessment.get('bits')} bits) — {size_assessment.get('reason')}"
            )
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
    if nvd.get("total_results_reported") is not None:
        lines.append(
            f"NVD candidates scanned: {nvd.get('results_processed', 0)} / "
            f"{nvd.get('total_results_reported')}"
        )
    counts = _applicability_counts(nvd)
    if counts:
        for state in CVE_APPLICABILITY_ORDER:
            lines.append(f"{state:<25}: {counts[state]}")
    elif nvd_items:
        lines.append(f"NVD records            : {len(nvd_items)}")

    # Do not display generic keyword-only or non-applicable NVD records
    # as target vulnerabilities.
    for item in nvd_items:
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
        for item in vendor_items:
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


def _html_escape(value) -> str:
    if value is None:
        return "—"
    if isinstance(value, (dict, list, tuple)):
        value = json.dumps(value, ensure_ascii=False)
    return html.escape(str(value))


def _classification_badge(classification: str) -> str:
    color = HTML_CLASSIFICATION_COLORS.get(str(classification).upper(), "#64748b")
    return (
        f"<span class='badge' style='color:{color};border-color:{color}'>"
        f"{_html_escape(classification)}</span>"
    )


def _render_html(data: dict) -> str:
    """Render a structured, self-contained HTML audit report."""
    evaluation = data.get("evaluation") or {}
    findings = evaluation.get("findings") or []
    counts = _classification_counts(evaluation)
    pqc = evaluation.get("pqc") or {}
    terrapin = evaluation.get("terrapin") or {}
    banner = data.get("banner_assessment") or {}
    cve_data = data.get("cve") or {}
    nvd = cve_data.get("nvd") or {}
    nvd_items = nvd.get("items") or []
    applicability_counts = _applicability_counts(nvd)
    vendor = cve_data.get("vendor_advisories") or {}
    vendor_items = vendor.get("items") or []

    summary_cards = [
        ("Posture", evaluation.get("posture", "NOT EVALUATED")),
        ("Algorithms", len(findings)),
        ("NVD matches", nvd.get("matched_product_records", len(nvd_items))),
        ("Terrapin", terrapin.get("status", "NOT EVALUATED")),
    ]
    summary_html = "".join(
        f"<article class='summary'><span>{_html_escape(label)}</span>"
        f"<strong>{_html_escape(value)}</strong></article>"
        for label, value in summary_cards
    )
    count_html = "".join(
        f"<tr><th>{_html_escape(key)}</th><td>{_html_escape(value)}</td></tr>"
        for key, value in counts.items()
    )

    finding_rows = []
    for item in findings:
        refs = ", ".join(item.get("references") or [])
        finding_rows.append(
            "<tr>"
            f"<td>{_html_escape(item.get('type'))}</td>"
            f"<td>{_html_escape(item.get('algorithm'))}</td>"
            f"<td>{_html_escape(item.get('direction') or '—')}</td>"
            f"<td>{_classification_badge(item.get('classification', 'REVIEW'))}</td>"
            f"<td>{_html_escape(item.get('reason'))}"
            + (f"<small>References: {_html_escape(refs)}</small>" if refs else "")
            + "</td></tr>"
        )
    if not finding_rows:
        finding_rows.append("<tr><td colspan='5'>No algorithm findings</td></tr>")

    cve_rows = []
    for item in nvd_items:
        status = str(item.get("applicability") or item.get("status") or "UNKNOWN").upper()
        if status == "LIKELY_NOT_AFFECTED":
            continue
        severity = _cvss_severity(item)
        severity_color = HTML_CVSS_COLORS.get(severity, "#64748b")
        cve_rows.append(
            "<tr>"
            f"<td>{_html_escape(item.get('id'))}</td>"
            f"<td><span style='color:{severity_color};font-weight:700'>"
            f"{_html_escape(_cvss_label(item))}</span></td>"
            f"<td>{_html_escape(status)}</td>"
            f"<td>{_html_escape(item.get('description'))}"
            f"<small>{_html_escape(item.get('applicability_rationale'))}</small>"
            f"<small>{_html_escape(item.get('source_url'))}</small></td></tr>"
        )
    if not cve_rows:
        cve_rows.append("<tr><td colspan='4'>No target-applicable NVD details to display</td></tr>")

    vendor_rows = []
    for item in vendor_items:
        severity = _cvss_severity(item)
        severity_color = HTML_CVSS_COLORS.get(severity, "#64748b")
        vendor_rows.append(
            "<tr>"
            f"<td>{_html_escape(item.get('id'))}</td>"
            f"<td><span style='color:{severity_color};font-weight:700'>"
            f"{_html_escape(_cvss_label(item))}</span></td>"
            f"<td>{_html_escape(item.get('summary') or item.get('details'))}</td></tr>"
        )
    if not vendor_rows:
        vendor_rows.append("<tr><td colspan='3'>No exact-package advisories supplied</td></tr>")

    terrapin_rows = []
    for item in terrapin.get("possible_exposure_combinations", []):
        terrapin_rows.append(
            f"<li><strong>{_html_escape(item.get('direction'))}</strong>: "
            f"{_html_escape(item.get('cipher'))} + {_html_escape(item.get('mac'))}. "
            f"{_html_escape(item.get('reason'))}</li>"
        )
    terrapin_detail = "".join(terrapin_rows) or "<li>No Terrapin-relevant cipher combination identified.</li>"

    handshake = data.get("handshake_verification") or {}
    host_key = handshake.get("host_key") or {}
    handshake_fields = [
        ("Completed", handshake.get("completed")),
        ("Host-key algorithm", host_key.get("algorithm")),
        ("Host-key bits", host_key.get("bits")),
        ("SHA-256 fingerprint", host_key.get("fingerprint_sha256")),
        ("Identity validation", host_key.get("validation")),
        ("RSA modulus assessment", host_key.get("modulus_size_assessment")),
    ]
    for key, value in (handshake.get("negotiated") or {}).items():
        handshake_fields.append((f"Negotiated {key}", value))
    handshake_html = (
        "<dl class='details'>"
        + "".join(
            f"<dt>{_html_escape(key)}</dt><dd>{_html_escape(value)}</dd>"
            for key, value in handshake_fields
        )
        + "</dl>"
        if handshake else "<p>Optional handshake was not completed or was not requested.</p>"
    )
    if data.get("handshake_error"):
        handshake_html += f"<p class='note'>Handshake error: {_html_escape(data.get('handshake_error'))}</p>"

    prediction = data.get("negotiation_prediction") or {}
    prediction_rows = "".join(
        f"<tr><th>{_html_escape(field)}</th><td>{_html_escape(value or 'NO COMMON ALGORITHM')}</td></tr>"
        for field, value in (prediction.get("selections") or {}).items()
    ) or "<tr><td colspan='2'>No prediction data</td></tr>"

    limitations = data.get("scope_limitations") or []
    limitations_html = "".join(f"<li>{_html_escape(item)}</li>" for item in limitations)
    banner_rows = "".join(
        f"<tr><th>{_html_escape(label)}</th><td>{_html_escape(value)}</td></tr>"
        for label, value in (
            ("Software token", banner.get("software")),
            ("Product", banner.get("product")),
            ("Upstream version", banner.get("upstream_version")),
            ("Vendor hint", banner.get("vendor_hint")),
            ("OS family hint", banner.get("os_family_hint")),
            ("Installed package version", banner.get("package_version") or "NOT VERIFIED"),
            ("Banner confidence", banner.get("confidence")),
        )
    )

    applicability_html = ""
    if applicability_counts:
        applicability_rows = "".join(
            f"<tr><th>{_html_escape(state)}</th>"
            f"<td>{_html_escape(applicability_counts[state])}</td></tr>"
            for state in CVE_APPLICABILITY_ORDER
        )
        applicability_html = (
            "<h3>Applicability counts</h3>"
            "<table><thead><tr><th>Applicability state</th><th>Count</th></tr></thead>"
            f"<tbody>{applicability_rows}</tbody></table>"
        )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SSH Security Auditor — {_html_escape(data.get('target'))}</title>
<style>
:root{{--bg:#f1f5f9;--panel:#fff;--ink:#0f172a;--muted:#64748b;--line:#e2e8f0}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1280px;margin:32px auto;padding:0 20px}}header{{background:#0f172a;color:#fff;padding:28px;border-radius:14px}}
h1{{margin:0 0 8px;font-size:28px}}header p{{margin:4px 0;color:#cbd5e1;overflow-wrap:anywhere}}
h2{{font-size:20px;margin:0 0 16px}}h3{{font-size:16px;margin:18px 0 8px}}section{{background:var(--panel);padding:22px;margin:18px 0;border:1px solid var(--line);border-radius:12px;box-shadow:0 1px 2px #0f172a0a}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px;margin:18px 0}}
.summary{{background:var(--panel);border:1px solid var(--line);padding:16px;border-radius:12px;min-width:0}}
.summary span{{display:block;color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}}
.summary strong{{display:block;margin-top:6px;overflow-wrap:anywhere}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:11px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{background:#f8fafc;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:#475569}}
td small{{display:block;color:var(--muted);margin-top:6px}}.badge{{display:inline-block;border:1px solid;border-radius:999px;padding:2px 8px;font-size:12px;font-weight:700;white-space:nowrap}}
.note{{color:var(--muted)}}.details{{display:grid;grid-template-columns:minmax(160px,220px) 1fr;gap:8px}}.details dt{{font-weight:700}}.details dd{{margin:0;overflow-wrap:anywhere}}
li{{margin:7px 0}}footer{{color:var(--muted);font-size:12px;padding:8px 0 32px}}
@media(max-width:700px){{main{{padding:0 10px}}section{{padding:14px;overflow-x:auto}}table{{min-width:720px}}header{{padding:20px}}}}
</style></head><body><main>
<header><h1>SSH Security Auditor</h1>
<p><strong>Target:</strong> {_html_escape(data.get('target'))}:{_html_escape(data.get('port', 22))}</p>
<p><strong>Banner:</strong> {_html_escape(data.get('banner'))}</p>
<p><strong>Generated:</strong> {_html_escape(data.get('generated_at'))} · <strong>Version:</strong> {_html_escape(data.get('version'))}</p>
</header><div class="grid">{summary_html}</div>
<section><h2>Algorithm classification summary</h2><table><thead><tr><th>Classification</th><th>Count</th></tr></thead><tbody>{count_html}</tbody></table></section>
<section><h2>Cryptographic algorithms by direction</h2>
<table><thead><tr><th>Type</th><th>Algorithm</th><th>Direction</th><th>Classification</th><th>Rationale / references</th></tr></thead><tbody>{''.join(finding_rows)}</tbody></table></section>
<section><h2>Negotiation prediction (not proof)</h2>
<p>{_html_escape(prediction.get('note'))}</p>
<table><tbody>{prediction_rows}</tbody></table></section>
<section><h2>Terrapin assessment</h2><p><strong>Status:</strong> {_html_escape(terrapin.get('status'))}</p>
<p>{_html_escape(terrapin.get('rationale'))}</p><ul>{terrapin_detail}</ul>
<p class="note">{_html_escape(terrapin.get('limitation'))}</p></section>
<section><h2>Post-quantum assessment</h2><table><tbody>
<tr><th>Hybrid KEX advertised</th><td>{_html_escape(pqc.get('hybrid_kex_advertised'))}</td></tr>
<tr><th>Hybrid KEX algorithms</th><td>{_html_escape(pqc.get('hybrid_kex_algorithms'))}</td></tr>
<tr><th>Negotiation verified</th><td>{_html_escape(pqc.get('negotiation_verified'))}</td></tr>
<tr><th>Negotiated hybrid KEX</th><td>{_html_escape(pqc.get('hybrid_kex_negotiated'))}</td></tr>
<tr><th>Classical host signatures</th><td>{_html_escape(pqc.get('classical_host_key_algorithms'))}</td></tr>
<tr><th>Post-quantum identity established</th><td>{_html_escape(pqc.get('fully_post_quantum_identity'))}</td></tr>
</tbody></table><p class="note">{_html_escape(pqc.get('note'))}</p></section>
<section><h2>SSH banner and product assessment</h2><table><tbody>{banner_rows}</tbody></table></section>
<section><h2>Completed unauthenticated handshake</h2>{handshake_html}</section>
<section><h2>NVD CVE applicability</h2><p><strong>Matched product records:</strong> {_html_escape(nvd.get('matched_product_records', len(nvd_items)))}</p>
{applicability_html}
<p class="note"><strong>Provider error:</strong> {_html_escape(nvd.get('error'))}</p>
<table><thead><tr><th>CVE</th><th>CVSS</th><th>Applicability</th><th>Description / rationale / source</th></tr></thead><tbody>{''.join(cve_rows)}</tbody></table>
<p class="note">{_html_escape(cve_data.get('important_limitation'))}</p></section>
<section><h2>Exact-package OSV advisories</h2><p><strong>Package:</strong> {_html_escape(vendor.get('package'))} · <strong>Version:</strong> {_html_escape(vendor.get('package_version'))}</p>
<table><thead><tr><th>Advisory</th><th>CVSS</th><th>Summary / details</th></tr></thead><tbody>{''.join(vendor_rows)}</tbody></table>
<p class="note"><strong>OSV provider error:</strong> {_html_escape(vendor.get('error'))}</p></section>
<section><h2>Scope limitations</h2><ul>{limitations_html}</ul>
<p><strong>Military-grade claim:</strong> NOT CERTIFIED. This tool does not issue military certification.</p></section>
<footer>Security assessment output is evidence-based and does not constitute proof of exploitability, certification, or compliance.</footer>
</main></body></html>"""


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
