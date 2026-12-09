
"""Central SSH algorithm knowledge base.

Policy labels are local assessment guidance, not universal certifications.
Unknown algorithms must be reviewed instead of being guessed from their names.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


# SSH KEX algorithms that combine a post-quantum KEM with a classical
# key-exchange component. They are hybrid, not pure post-quantum exchanges.
HYBRID_PQC_KEX = {
    "mlkem768x25519-sha256": {
        "description": "ML-KEM-768 + X25519 hybrid key exchange",
        "components": ("ML-KEM-768", "X25519"),
        "pqc_component": "ML-KEM-768",
        "classical_component": "X25519",
        "standardization": "IETF SSH KEX specification",
        "pqc_resistance": "HYBRID",
        "classification": "RECOMENDADO",
        "policy_tier": "PQC_STRICT",
        "lifecycle": "ACTIVE",
        "reason": (
            "Hybrid post-quantum key exchange combining ML-KEM-768 "
            "with X25519."
        ),
        "references": ("FIPS 203", "IETF SSH KEX specification"),
    },
    "sntrup761x25519-sha512": {
        "description": "SNTRUP761 + X25519 hybrid key exchange",
        "components": ("SNTRUP761", "X25519"),
        "pqc_component": "SNTRUP761",
        "classical_component": "X25519",
        "standardization": "OpenSSH implementation",
        "pqc_resistance": "HYBRID",
        "classification": "RECOMENDADO",
        "policy_tier": "PQC_STRICT",
        "lifecycle": "ACTIVE",
        "reason": (
            "Hybrid post-quantum key exchange combining SNTRUP761 "
            "with X25519."
        ),
        "references": ("OpenSSH documentation", "NTRU Prime specification"),
    },
    "sntrup761x25519-sha512@openssh.com": {
        "description": "SNTRUP761 + X25519 hybrid key exchange",
        "components": ("SNTRUP761", "X25519"),
        "pqc_component": "SNTRUP761",
        "classical_component": "X25519",
        "standardization": "OpenSSH implementation",
        "pqc_resistance": "HYBRID",
        "classification": "RECOMENDADO",
        "policy_tier": "PQC_STRICT",
        "lifecycle": "ACTIVE",
        "reason": (
            "Hybrid post-quantum key exchange combining SNTRUP761 "
            "with X25519."
        ),
        "references": ("OpenSSH documentation", "NTRU Prime specification"),
    },
}


# Classical KEX algorithms. "SEGURO" means acceptable under the classical
# baseline; it does not mean post-quantum secure or PQC_STRICT compliant.
CLASSICAL_KEX = {
    "curve25519-sha256": {
        "description": "X25519 elliptic-curve Diffie-Hellman",
        "components": ("X25519",),
        "pqc_resistance": "NOT_PQ_SAFE",
        "classification": "SEGURO",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Modern classical key exchange, but not resistant to "
            "cryptographically relevant quantum computers."
        ),
        "references": ("RFC 8731",),
    },
    "curve25519-sha256@libssh.org": {
        "description": "X25519 elliptic-curve Diffie-Hellman",
        "components": ("X25519",),
        "pqc_resistance": "NOT_PQ_SAFE",
        "classification": "SEGURO",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Classical X25519 key exchange; not post-quantum resistant."
        ),
        "references": ("RFC 8731",),
    },
    "diffie-hellman-group14-sha256": {
        "description": "Finite-field Diffie-Hellman MODP group 14",
        "components": ("FINITE_FIELD_DH", "SHA-256"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 2048,
        "estimated_classical_security_bits": 112,
        "classification": "DÉBIL",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "2048-bit finite-field DH provides approximately 112 bits "
            "of classical security and falls below this project's "
            "128-bit minimum target."
        ),
        "references": ("RFC 3526", "RFC 8268", "RFC 9142"),
    },
    "diffie-hellman-group14-sha1": {
        "description": "Finite-field Diffie-Hellman MODP group 14",
        "components": ("FINITE_FIELD_DH", "SHA-1"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 2048,
        "estimated_classical_security_bits": 112,
        "classification": "DÉBIL",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "LEGACY",
        "reason": (
            "Legacy SHA-1 based KEX and 2048-bit finite-field group; "
            "below the project's strict cryptographic baseline."
        ),
        "references": ("RFC 4253", "RFC 9142"),
    },
    "diffie-hellman-group1-sha1": {
        "description": "Finite-field Diffie-Hellman MODP group 1",
        "components": ("FINITE_FIELD_DH", "SHA-1"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 1024,
        "classification": "INSEGURO",
        "policy_tier": "PROHIBITED",
        "lifecycle": "DEPRECATED",
        "reason": "1024-bit finite-field DH and SHA-1 are unacceptable.",
        "references": ("RFC 4253", "RFC 9142"),
    },
    "diffie-hellman-group-exchange-sha1": {
        "description": "Finite-field Diffie-Hellman group exchange",
        "components": ("FINITE_FIELD_DH", "SHA-1"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": None,
        "classification": "INSEGURO",
        "policy_tier": "PROHIBITED",
        "lifecycle": "DEPRECATED",
        "reason": (
            "SHA-1 based group exchange; actual DH group parameters "
            "cannot be established from the algorithm name alone."
        ),
        "references": ("RFC 4419", "RFC 9142"),
    },
    "diffie-hellman-group-exchange-sha256": {
        "description": "Finite-field Diffie-Hellman group exchange",
        "components": ("FINITE_FIELD_DH", "SHA-256"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": None,
        "classification": "REVISAR",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "The actual modulus size is negotiated dynamically and "
            "cannot be inferred from the KEX name."
        ),
        "references": ("RFC 4419", "RFC 8268"),
    },
}


# SSH KEX name-list entries that are protocol extensions or markers,
# not cryptographic key-exchange algorithms.
KEX_INFORMATIONAL = {
    "ext-info-c": "Client extension negotiation marker",
    "ext-info-s": "Server extension negotiation marker",
    "kex-strict-c-v00@openssh.com": "OpenSSH strict KEX client marker",
    "kex-strict-s-v00@openssh.com": "OpenSSH strict KEX server marker",
}


# Non-KEX algorithm records retained here to keep policy data centralized.
# These classifications are a conservative project baseline and should
# be expanded with dedicated references and tests in a later phase.
OTHER_ALGORITHMS = {
    "hostkey": {
        "ssh-ed25519": ("RECOMENDADO", "Modern classical signature algorithm"),
        "ssh-dss": ("INSEGURO", "DSA/SHA-1 legacy host-key algorithm"),
        "ssh-rsa": ("INSEGURO", "RSA/SHA-1 signature algorithm"),
        "rsa-sha2-256": ("SEGURO", "RSA with SHA-256 signatures"),
        "rsa-sha2-512": ("SEGURO", "RSA with SHA-512 signatures"),
        "ecdsa-sha2-nistp256": ("SEGURO", "Classical ECDSA host-key algorithm"),
    },
    "cipher": {
        "3des-cbc": ("INSEGURO", "Legacy 3DES-CBC cipher"),
        "aes128-cbc": ("INSEGURO", "CBC mode disabled by project baseline"),
        "aes192-cbc": ("INSEGURO", "CBC mode disabled by project baseline"),
        "aes256-cbc": ("INSEGURO", "CBC mode disabled by project baseline"),
        "arcfour": ("INSEGURO", "RC4 is cryptographically broken"),
        "arcfour128": ("INSEGURO", "RC4 is cryptographically broken"),
        "arcfour256": ("INSEGURO", "RC4 is cryptographically broken"),
        "blowfish-cbc": ("INSEGURO", "Legacy Blowfish-CBC cipher"),
        "chacha20-poly1305@openssh.com": (
            "RECOMENDADO", "Authenticated encryption with ChaCha20-Poly1305"
        ),
        "aes256-gcm@openssh.com": (
            "RECOMENDADO", "Authenticated encryption with AES-256-GCM"
        ),
        "aes128-gcm@openssh.com": (
            "SEGURO", "Authenticated encryption with AES-128-GCM"
        ),
        "aes128-ctr": ("SEGURO", "AES-128 in CTR mode"),
        "aes192-ctr": ("SEGURO", "AES-192 in CTR mode"),
        "aes256-ctr": ("SEGURO", "AES-256 in CTR mode"),
    },
    "mac": {
        "hmac-md5": ("INSEGURO", "Legacy HMAC-MD5"),
        "hmac-md5-96": ("INSEGURO", "Truncated legacy HMAC-MD5"),
        "hmac-sha1-96": ("INSEGURO", "Truncated HMAC-SHA-1"),
        "hmac-sha1": ("DÉBIL", "Legacy HMAC-SHA-1"),
        "hmac-sha1-etm@openssh.com": (
            "DÉBIL", "Encrypt-then-MAC with legacy HMAC-SHA-1"
        ),
        "hmac-sha2-256-etm@openssh.com": (
            "RECOMENDADO", "Encrypt-then-MAC with HMAC-SHA-256"
        ),
        "hmac-sha2-512-etm@openssh.com": (
            "RECOMENDADO", "Encrypt-then-MAC with HMAC-SHA-512"
        ),
        "umac-128-etm@openssh.com": (
            "RECOMENDADO", "Encrypt-then-MAC with UMAC-128"
        ),
        "hmac-sha2-512": ("SEGURO", "HMAC-SHA-512"),
        "hmac-sha2-256": ("SEGURO", "HMAC-SHA-256"),
    },
}


def get_algorithm_record(kind: str, algorithm: str) -> dict[str, Any] | None:
    """Return a defensive copy of a known algorithm record."""
    name = algorithm.lower()

    if kind == "kex":
        if name in HYBRID_PQC_KEX:
            record = HYBRID_PQC_KEX[name]
        elif name in CLASSICAL_KEX:
            record = CLASSICAL_KEX[name]
        elif name in KEX_INFORMATIONAL:
            return {
                "description": KEX_INFORMATIONAL[name],
                "classification": "INFORMATIVO",
                "policy_tier": "PROTOCOL_EXTENSION",
                "lifecycle": "ACTIVE",
                "pqc_resistance": "NOT_APPLICABLE",
                "reason": "Protocol extension marker; not a cryptographic KEX.",
                "references": ("RFC 8308", "OpenSSH strict KEX specification"),
            }
        else:
            return None

        return deepcopy({"name": name, "type": kind, **record})

    record = OTHER_ALGORITHMS.get(kind, {}).get(name)
    if record is None:
        return None

    classification, reason = record
    return {
        "name": name,
        "type": kind,
        "classification": classification,
        "reason": reason,
        "policy_tier": "BASELINE",
        "lifecycle": "ACTIVE",
        "pqc_resistance": "NOT_APPLICABLE",
        "references": (),
    }


def known_algorithms(kind: str) -> set[str]:
    """Return known names for a category."""
    if kind == "kex":
        return set(HYBRID_PQC_KEX) | set(CLASSICAL_KEX) | set(KEX_INFORMATIONAL)
    return set(OTHER_ALGORITHMS.get(kind, {}))

