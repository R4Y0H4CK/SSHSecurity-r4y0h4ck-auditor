from __future__ import annotations
import json
from pathlib import Path


def render_console(data: dict) -> str:
    lines = ["=" * 68, "                 SSH SECURITY AUDITOR 0.2.0", "=" * 68]
    lines += [f"TARGET       : {data['target']}:{data['port']}", f"BANNER       : {data.get('banner') or 'Unavailable'}", f"POSTURE      : {data.get('evaluation', {}).get('posture', 'NOT EVALUATED')}", "", "CRYPTOGRAPHIC ALGORITHMS"]
    for item in data.get("evaluation", {}).get("findings", []):
        lines.append(f"[{item['classification']:<11}] {item['type']:<8} {item['algorithm']}")
    pqc = data.get("evaluation", {}).get("pqc", {})
    lines += ["", "NEGOTIATION PREDICTION (NOT PROOF)"]
    prediction = data.get("negotiation_prediction") or {}
    for field, value in prediction.get("selections", {}).items():
        lines.append(f"{field:<48}: {value or 'NO COMMON ALGORITHM'}")
    lines += ["", "POST-QUANTUM ASSESSMENT", f"Hybrid KEX advertised : {pqc.get('hybrid_kex_advertised')}", f"Negotiation verified  : {pqc.get('negotiation_verified')}", f"Hybrid KEX negotiated : {pqc.get('hybrid_kex_negotiated')}", f"PQ identity proven    : {pqc.get('fully_post_quantum_identity')}", f"Note                  : {pqc.get('note', '')}"]
    handshake = data.get("handshake_verification")
    if handshake:
        host_key = handshake.get("host_key", {})
        lines += ["", "COMPLETED UNAUTHENTICATED HANDSHAKE", f"Handshake completed  : {handshake.get('completed')}", f"Host-key algorithm    : {host_key.get('algorithm')}", f"Host-key bits         : {host_key.get('bits')}", f"Host-key fingerprint  : {host_key.get('fingerprint_sha256')}", f"Identity validated    : {handshake.get('server_identity_validated')}"]
        for field, value in handshake.get("negotiated", {}).items():
            lines.append(f"{field:<32}: {value}")
    if data.get("handshake_error"):
        lines += ["", f"Handshake verification error: {data['handshake_error']}"]
    lines += ["", "CVE ENRICHMENT"]
    cves = data.get("cve", {}).get("nvd", {})
    lines.append(f"NVD candidate records : {len(cves.get('items', []))}")
    for item in cves.get("items", [])[:10]:
        lines.append(f"  - {item.get('id')}: {item.get('description', '')[:220]}")
    if cves.get("error"):
        lines.append(f"NVD query error       : {cves['error']}")
    vendor = data.get("cve", {}).get("vendor_advisories")
    if vendor:
        lines.append(f"{vendor['source']} records : {len(vendor.get('items', []))}")
        for item in vendor.get("items", [])[:10]:
            lines.append(f"  - {item.get('id')}: {item.get('summary', '')[:220]}")
    lines += ["", "MILITARY-GRADE CLAIM", "NOT CERTIFIED: no military certification is issued by this tool.", "", "Note: remote KEXINIT advertisement is not proof of negotiated algorithms.", "=" * 68]
    return "\n".join(lines)


def write_reports(data: dict, output: str, formats: list[str]) -> list[str]:
    base = Path(output)
    base.parent.mkdir(parents=True, exist_ok=True)
    written = []
    if "json" in formats:
        path = base.with_suffix(".json")
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        written.append(str(path))
    if "html" in formats:
        path = base.with_suffix(".html")
        body = render_console(data)
        escaped = body.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        path.write_text("<!doctype html><html lang='en'><meta charset='utf-8'><title>SSH Security Auditor</title><style>body{font:15px system-ui;max-width:1000px;margin:3rem auto;padding:0 1rem}pre{white-space:pre-wrap;background:#111827;color:#e5e7eb;padding:1.5rem;border-radius:10px}</style><h1>SSH Security Auditor</h1><pre>" + escaped + "</pre></html>", encoding="utf-8")
        written.append(str(path))
    return written
