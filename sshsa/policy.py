
"""Conservative SSH cryptographic and post-quantum policy engine."""

from __future__ import annotations

from typing import Any

from .algorithm_db import (
    HYBRID_PQC_KEX,
    KEX_INFORMATIONAL,
    get_algorithm_record,
)


CLASSIFICATIONS = (
    "RECOMENDADO",
    "SEGURO",
    "DÉBIL",
    "INSEGURO",
    "REVISAR",
)

DIRECTIONAL_FIELDS = {
    "cipher": (
        ("encryption_algorithms_client_to_server", "client_to_server"),
        ("encryption_algorithms_server_to_client", "server_to_client"),
    ),
    "mac": (
        ("mac_algorithms_client_to_server", "client_to_server"),
        ("mac_algorithms_server_to_client", "server_to_client"),
    ),
}


def classify(kind: str, algorithm: str) -> str:
    """Return the local policy classification for an SSH algorithm.

    Unknown algorithms are deliberately classified as REVISAR.
    No security property is inferred from a hash-name substring.
    """
    if not isinstance(kind, str) or not isinstance(algorithm, str):
        return "REVISAR"

    record = get_algorithm_record(kind.lower(), algorithm.strip())
    if record is None:
        return "REVISAR"

    return str(record.get("classification", "REVISAR"))


def classify_details(kind: str, algorithm: str) -> dict[str, Any]:
    """Return the complete knowledge-base record or an explicit unknown."""
    if not isinstance(kind, str) or not isinstance(algorithm, str):
        return {
            "name": str(algorithm),
            "type": str(kind),
            "classification": "REVISAR",
            "policy_tier": "UNKNOWN",
            "pqc_resistance": "UNKNOWN",
            "lifecycle": "UNKNOWN",
            "reason": "Invalid algorithm input.",
            "references": (),
            "known": False,
        }

    record = get_algorithm_record(kind.lower(), algorithm.strip())
    if record is None:
        return {
            "name": algorithm,
            "type": kind.lower(),
            "classification": "REVISAR",
            "policy_tier": "UNKNOWN",
            "pqc_resistance": "UNKNOWN",
            "lifecycle": "UNKNOWN",
            "reason": (
                "Algorithm is not present in the local knowledge base. "
                "Its security must not be inferred from its name."
            ),
            "references": (),
            "known": False,
        }

    record["known"] = True
    return record


def _string_list(value: Any) -> list[str]:
    """Accept only a list of non-empty strings from probe data."""
    if not isinstance(value, list):
        return []
    return [
        item.strip()
        for item in value
        if isinstance(item, str) and item.strip()
    ]


def _make_finding(
    kind: str,
    algorithm: str,
    direction: str | None = None,
) -> dict[str, Any]:
    details = classify_details(kind, algorithm)
    finding = {
        "type": kind,
        "algorithm": algorithm,
        "classification": details["classification"],
        "policy_tier": details["policy_tier"],
        "pqc_resistance": details["pqc_resistance"],
        "lifecycle": details["lifecycle"],
        "reason": details["reason"],
        "references": list(details["references"]),
        "known": details["known"],
    }
    if direction:
        finding["direction"] = direction
    return finding


def _evaluate_category(
    algorithms: dict[str, Any],
    kind: str,
    field: str,
    direction: str | None = None,
) -> list[dict[str, Any]]:
    findings = []
    for algorithm in _string_list(algorithms.get(field)):
        finding = _make_finding(kind, algorithm, direction)
        if finding["classification"] != "INFORMATIVO":
            findings.append(finding)
    return findings


def _evaluate_kex(algorithms: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    advertised = _string_list(algorithms.get("kex_algorithms"))

    findings: list[dict[str, Any]] = []
    hybrid: list[str] = []
    classical: list[str] = []
    unknown: list[str] = []
    informational: list[str] = []

    for algorithm in advertised:
        normalized = algorithm.lower()

        if normalized in KEX_INFORMATIONAL:
            informational.append(algorithm)
            continue

        if normalized in HYBRID_PQC_KEX:
            hybrid.append(algorithm)
        else:
            details = classify_details("kex", algorithm)
            if details["known"]:
                classical.append(algorithm)
            else:
                unknown.append(algorithm)

        finding = _make_finding("kex", algorithm)
        if finding["classification"] != "INFORMATIVO":
            findings.append(finding)

    # Strict mode is fail-closed:
    # - at least one approved hybrid KEX must be advertised;
    # - no classical cryptographic KEX may be advertised;
    # - no unknown cryptographic KEX may be advertised.
    pqc_only = bool(hybrid) and not classical and not unknown

    if pqc_only:
        status = "PQC_ONLY_ADVERTISED"
    elif hybrid and (classical or unknown):
        status = "HYBRID_AVAILABLE_WITH_FALLBACK"
    elif hybrid:
        status = "PQC_ONLY_ADVERTISED"
    elif unknown:
        status = "UNKNOWN_KEX_PRESENT"
    elif classical:
        status = "CLASSICAL_ONLY"
    else:
        status = "NO_KEX_DATA"

    return findings, {
        "advertised_kex_algorithms": advertised,
        "hybrid_kex_advertised": bool(hybrid),
        "hybrid_kex_algorithms": hybrid,
        "classical_kex_algorithms": classical,
        "unknown_kex_algorithms": unknown,
        "informational_extensions": informational,
        "pqc_only_advertised": pqc_only,
        "pqc_strict_eligible": pqc_only,
        "status": status,
        "negotiation_verified": False,
        "hybrid_kex_negotiated": None,
        "negotiated_kex": None,
        "description": [
            HYBRID_PQC_KEX[name.lower()]["description"]
            for name in hybrid
        ],
        "note": (
            "KEXINIT lists show advertised capabilities only. "
            "They do not prove which algorithm a client and server "
            "will negotiate. PQC_STRICT eligibility requires at least "
            "one approved hybrid KEX and no classical or unknown "
            "cryptographic KEX in the server's advertised list."
        ),
    }


def evaluate(algorithms: dict) -> dict[str, Any]:
    """Evaluate server-advertised SSH algorithms without completing KEX."""
    if not isinstance(algorithms, dict):
        algorithms = {}

    kex_findings, pqc = _evaluate_kex(algorithms)
    findings = list(kex_findings)

    findings.extend(
        _evaluate_category(
            algorithms,
            "hostkey",
            "server_host_key_algorithms",
        )
    )

    for kind, fields in DIRECTIONAL_FIELDS.items():
        for field, direction in fields:
            findings.extend(
                _evaluate_category(
                    algorithms,
                    kind,
                    field,
                    direction,
                )
            )

    counts = {
        classification: sum(
            1 for finding in findings
            if finding["classification"] == classification
        )
        for classification in CLASSIFICATIONS
    }

    weak_or_bad = [
        finding
        for finding in findings
        if finding["classification"] in {"DÉBIL", "INSEGURO"}
    ]

    if pqc["pqc_only_advertised"] and not weak_or_bad:
        posture = "PQC_STRICT (HYBRID KEX ONLY ADVERTISED)"
    elif pqc["hybrid_kex_advertised"] and weak_or_bad:
        posture = "PQC HYBRID AVAILABLE; WEAK ALGORITHMS ALSO ADVERTISED"
    elif pqc["hybrid_kex_advertised"]:
        posture = "PQC HYBRID AVAILABLE WITH CLASSICAL/UNKNOWN FALLBACK"
    elif pqc["unknown_kex_algorithms"]:
        posture = "UNKNOWN KEX; PQC POSTURE NOT DETERMINED"
    elif pqc["classical_kex_algorithms"]:
        posture = "CLASSICAL ONLY (NO PQC KEX DETECTED)"
    else:
        posture = "INSUFFICIENT KEX DATA"

    host_key_algorithms = _string_list(
        algorithms.get("server_host_key_algorithms")
    )
    classical_hostkeys = [
        name for name in host_key_algorithms
        if name in {
            "ssh-ed25519",
            "ssh-rsa",
            "rsa-sha2-256",
            "rsa-sha2-512",
            "ecdsa-sha2-nistp256",
        }
    ]

    pqc.update({
        "host_signatures_are_classical": bool(classical_hostkeys),
        "classical_host_key_algorithms": classical_hostkeys,
        "fully_post_quantum_identity": False,
    })

    return {
        "findings": findings,
        "counts": counts,
        "pqc": pqc,
        "posture": posture,
        "military_grade": {
            "awarded": False,
            "label": "NO CERTIFICADO",
            "reason": (
                "This tool does not issue military certifications. "
                "Remote algorithm enumeration does not verify local "
                "configuration, identity management, authentication, "
                "key lifecycle, operational controls or compliance."
            ),
        },
    }

