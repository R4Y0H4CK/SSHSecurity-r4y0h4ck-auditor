
"""Conservative SSH cryptographic and post-quantum policy engine.

The engine evaluates server-advertised SSH algorithms. Advertisement is not
proof of negotiation, successful key exchange, or post-quantum identity.

Unknown algorithms are always marked REVISAR. No security property is
inferred from an algorithm name.
"""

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

# These are classical signature algorithms. They do not provide
# post-quantum identity authentication.
CLASSICAL_HOST_KEY_ALGORITHMS = {
    "ssh-ed25519",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
}


def classify(kind: str, algorithm: str) -> str:
    """Return the local policy classification for an SSH algorithm.

    Unknown algorithms are deliberately classified as REVISAR.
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

    # Do not mutate the knowledge-base record.
    result = dict(record)
    result["known"] = True
    return result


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
    """Build a normalized finding from the local knowledge base."""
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
    """Evaluate a list of algorithms belonging to one SSH category."""
    findings = []

    for algorithm in _string_list(algorithms.get(field)):
        finding = _make_finding(kind, algorithm, direction)

        if finding["classification"] != "INFORMATIVO":
            findings.append(finding)

    return findings


def _evaluate_kex(
    algorithms: dict[str, Any],
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Evaluate KEX advertisements and determine strict hybrid eligibility.

    Strict eligibility requires:
      - at least one approved hybrid KEX;
      - no classical cryptographic KEX;
      - no unknown cryptographic KEX.

    Informational SSH extensions are excluded from the cryptographic KEX
    decision.
    """
    advertised = _string_list(algorithms.get("kex_algorithms"))

    findings: list[dict[str, Any]] = []
    hybrid: list[str] = []
    classical: list[str] = []
    unknown: list[str] = []
    informational: list[str] = []

    hybrid_names = {name.lower() for name in HYBRID_PQC_KEX}
    informational_names = {name.lower() for name in KEX_INFORMATIONAL}

    for algorithm in advertised:
        normalized = algorithm.lower()

        if normalized in informational_names:
            informational.append(algorithm)
            continue

        if normalized in hybrid_names:
            hybrid.append(algorithm)
            continue

        details = classify_details("kex", algorithm)

        if details["known"]:
            classical.append(algorithm)
        else:
            unknown.append(algorithm)

        finding = _make_finding("kex", algorithm)

        if finding["classification"] != "INFORMATIVO":
            findings.append(finding)

    # Fail-closed PQC strict decision.
    hybrid_only = bool(hybrid) and not classical and not unknown

    if hybrid_only:
        status = "HYBRID_ONLY_ADVERTISED"
    elif hybrid:
        status = "HYBRID_AVAILABLE_WITH_FALLBACK"
    elif unknown:
        status = "UNKNOWN_KEX_PRESENT"
    elif classical:
        status = "CLASSICAL_ONLY"
    else:
        status = "NO_KEX_DATA"

    hybrid_descriptions = []

    for name in hybrid:
        record = HYBRID_PQC_KEX.get(name.lower(), {})
        description = record.get("description")

        if description:
            hybrid_descriptions.append(description)

    pqc = {
        "advertised_kex_algorithms": advertised,
        "hybrid_kex_advertised": bool(hybrid),
        "hybrid_kex_algorithms": hybrid,
        "classical_kex_algorithms": classical,
        "unknown_kex_algorithms": unknown,
        "informational_extensions": informational,

        # Explicit field expected by the strict-policy tests.
        "hybrid_only_advertised": hybrid_only,

        # Preserve the existing public fields for compatibility.
        "pqc_only_advertised": hybrid_only,
        "pqc_strict_eligible": hybrid_only,

        "status": status,
        "negotiation_verified": False,
        "hybrid_kex_negotiated": None,
        "negotiated_kex": None,
        "description": hybrid_descriptions,
        "note": (
            "KEXINIT lists show advertised capabilities only. "
            "They do not prove which algorithm a client and server "
            "will negotiate. Strict hybrid eligibility requires at "
            "least one approved hybrid KEX and no classical or "
            "unknown cryptographic KEX in the advertised list."
        ),
    }

    return findings, pqc


def _evaluate_host_key_identity(
    algorithms: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate advertised host-key signature algorithms conservatively.

    A hybrid KEX does not make the server identity post-quantum.
    Unknown host-key algorithms prevent a positive identity assessment.
    """
    host_key_algorithms = _string_list(
        algorithms.get("server_host_key_algorithms")
    )

    classical = [
        name
        for name in host_key_algorithms
        if name.lower() in CLASSICAL_HOST_KEY_ALGORITHMS
    ]

    unknown = [
        name
        for name in host_key_algorithms
        if not classify_details("hostkey", name)["known"]
    ]

    if unknown:
        identity_status = "UNKNOWN_HOSTKEY_ALGORITHM"
    elif classical:
        identity_status = "CLASSICAL_SIGNATURES_ADVERTISED"
    elif not host_key_algorithms:
        identity_status = "NO_HOSTKEY_DATA"
    else:
        # A known algorithm is not automatically PQ-safe.
        # Do not claim PQ identity without explicit verified evidence.
        identity_status = "PQC_IDENTITY_NOT_ESTABLISHED"

    return {
        "host_signatures_are_classical": bool(classical),
        "classical_host_key_algorithms": classical,
        "unknown_host_key_algorithms": unknown,
        "host_key_identity_status": identity_status,
        "fully_post_quantum_identity": False,
    }


def _calculate_posture(
    pqc: dict[str, Any],
    findings: list[dict[str, Any]],
) -> str:
    """Calculate the overall posture without hiding weak algorithms.

    The overall posture is independent from PQC KEX eligibility.
    A server can advertise only approved hybrid KEX algorithms and still
    have weak or insecure ciphers, MACs, or host-key algorithms.
    """
    weak_or_insecure = any(
        finding["classification"] in {"DÉBIL", "INSEGURO"}
        for finding in findings
    )

    if weak_or_insecure:
        return "WEAK_OR_INSECURE_ALGORITHMS_ADVERTISED"

    if pqc["hybrid_only_advertised"]:
        return "HYBRID_PQC_KEX_ONLY_ADVERTISED"

    if pqc["hybrid_kex_advertised"]:
        return "PQC HYBRID AVAILABLE WITH CLASSICAL/UNKNOWN FALLBACK"

    if pqc["unknown_kex_algorithms"]:
        return "UNKNOWN KEX; PQC POSTURE NOT DETERMINED"

    if pqc["classical_kex_algorithms"]:
        return "CLASSICAL ONLY (NO PQC KEX DETECTED)"

    return "INSUFFICIENT KEX DATA"


def evaluate(algorithms: dict) -> dict[str, Any]:
    """Evaluate server-advertised SSH algorithms without completing KEX."""
    if not isinstance(algorithms, dict):
        algorithms = {}

    kex_findings, pqc = _evaluate_kex(algorithms)

    findings = list(kex_findings)

    # Host-key algorithms.
    findings.extend(
        _evaluate_category(
            algorithms,
            "hostkey",
            "server_host_key_algorithms",
        )
    )

    # Directional ciphers and MACs.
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

    # Counts include every finding, preserving direction-specific records.
    counts = {
        classification: sum(
            1
            for finding in findings
            if finding["classification"] == classification
        )
        for classification in CLASSIFICATIONS
    }

    # Identity assessment is separate from KEX assessment.
    pqc.update(_evaluate_host_key_identity(algorithms))

    # Global posture must not be inferred from KEX alone.
    posture = _calculate_posture(pqc, findings)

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

