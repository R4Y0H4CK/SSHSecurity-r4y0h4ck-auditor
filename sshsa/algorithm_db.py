"""Central SSH algorithm knowledge base.

Policy labels are local assessment guidance, not universal certifications.
Unknown algorithms must be reviewed instead of being guessed from their names.

The database distinguishes:
- Cryptographic algorithms from protocol-extension markers.
- Classical security from post-quantum resistance.
- Standardized algorithms from legacy, experimental, or draft identifiers.
- AEAD ciphers from traditional cipher + MAC combinations.

This project uses independently authored descriptions and policy rules.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


# ---------------------------------------------------------------------------
# Hybrid post-quantum key exchange
# ---------------------------------------------------------------------------

HYBRID_PQC_KEX = {
    "mlkem768x25519-sha256": {
        "description": "ML-KEM-768 + X25519 hybrid key exchange",
        "components": ("ML-KEM-768", "X25519"),
        "pqc_component": "ML-KEM-768",
        "classical_component": "X25519",
        "standardization": "IETF SSH KEX specification",
        "pqc_resistance": "HYBRID",
        "classification": "RECOMMENDED",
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
        "classification": "RECOMMENDED",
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
        "classification": "RECOMMENDED",
        "policy_tier": "PQC_STRICT",
        "lifecycle": "ACTIVE",
        "reason": (
            "Hybrid post-quantum key exchange combining SNTRUP761 "
            "with X25519."
        ),
        "references": ("OpenSSH documentation", "NTRU Prime specification"),
    },
}


# ---------------------------------------------------------------------------
# Classical and legacy key exchange
# ---------------------------------------------------------------------------

CLASSICAL_KEX = {
    "curve25519-sha256": {
        "description": "X25519 elliptic-curve Diffie-Hellman",
        "components": ("X25519",),
        "pqc_resistance": "NOT_PQ_SAFE",
        "classification": "SECURE",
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
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Classical X25519 key exchange; not post-quantum resistant."
        ),
        "references": ("RFC 8731",),
    },
    "curve448-sha512": {
        "description": "X448 elliptic-curve Diffie-Hellman",
        "components": ("X448",),
        "pqc_resistance": "NOT_PQ_SAFE",
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Modern high-security classical elliptic-curve key exchange; "
            "not post-quantum resistant."
        ),
        "references": ("RFC 8731",),
    },
    "ecdh-sha2-nistp256": {
        "description": "ECDH over NIST P-256",
        "components": ("ECDH", "NIST P-256", "SHA-256"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "estimated_classical_security_bits": 128,
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Standardized 256-bit elliptic-curve Diffie-Hellman; "
            "classical security only."
        ),
        "references": ("RFC 5656", "RFC 9142"),
    },
    "ecdh-sha2-nistp384": {
        "description": "ECDH over NIST P-384",
        "components": ("ECDH", "NIST P-384", "SHA-384"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "estimated_classical_security_bits": 192,
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Standardized 384-bit elliptic-curve Diffie-Hellman; "
            "classical security only."
        ),
        "references": ("RFC 5656", "RFC 9142"),
    },
    "ecdh-sha2-nistp521": {
        "description": "ECDH over NIST P-521",
        "components": ("ECDH", "NIST P-521", "SHA-512"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "estimated_classical_security_bits": 256,
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "Standardized 521-bit elliptic-curve Diffie-Hellman; "
            "classical security only."
        ),
        "references": ("RFC 5656", "RFC 9142"),
    },
    "diffie-hellman-group14-sha256": {
        "description": "Finite-field Diffie-Hellman MODP group 14",
        "components": ("FINITE_FIELD_DH", "SHA-256"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 2048,
        "estimated_classical_security_bits": 112,
        "classification": "WEAK",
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
        "classification": "WEAK",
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
        "classification": "INSECURE",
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
        "classification": "INSECURE",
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
        "classification": "REVIEW",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "The actual modulus size is negotiated dynamically and "
            "cannot be inferred from the KEX name."
        ),
        "references": ("RFC 4419", "RFC 8268"),
    },
    "diffie-hellman-group15-sha512": {
        "description": "Finite-field Diffie-Hellman MODP group 15",
        "components": ("FINITE_FIELD_DH", "SHA-512"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 3072,
        "estimated_classical_security_bits": 128,
        "classification": "SECURE",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "3072-bit finite-field DH meets the project's classical "
            "128-bit security target; it is not post-quantum safe."
        ),
        "references": ("RFC 3526", "RFC 9142"),
    },
    "diffie-hellman-group16-sha512": {
        "description": "Finite-field Diffie-Hellman MODP group 16",
        "components": ("FINITE_FIELD_DH", "SHA-512"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 4096,
        "estimated_classical_security_bits": 152,
        "classification": "RECOMMENDED",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": "4096-bit finite-field DH meets the project 4096-bit recommended threshold; classical security only.",
        "references": ("RFC 3526", "RFC 9142"),
    },
    "diffie-hellman-group17-sha512": {
        "description": "Finite-field Diffie-Hellman MODP group 17",
        "components": ("FINITE_FIELD_DH", "SHA-512"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 6144,
        "estimated_classical_security_bits": 176,
        "classification": "RECOMMENDED",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": "6144-bit finite-field DH exceeds the project 4096-bit recommended threshold; classical security only.",
        "references": ("RFC 3526", "RFC 9142"),
    },
    "diffie-hellman-group18-sha512": {
        "description": "Finite-field Diffie-Hellman MODP group 18",
        "components": ("FINITE_FIELD_DH", "SHA-512"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": 8192,
        "estimated_classical_security_bits": 192,
        "classification": "RECOMMENDED",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": "8192-bit finite-field DH exceeds the project 4096-bit recommended threshold; classical security only.",
        "references": ("RFC 3526", "RFC 9142"),
    },
    "diffie-hellman-group-exchange-sha256": {
        "description": "Finite-field Diffie-Hellman group exchange",
        "components": ("FINITE_FIELD_DH", "SHA-256"),
        "pqc_resistance": "NOT_PQ_SAFE",
        "modulus_bits": None,
        "classification": "REVIEW",
        "policy_tier": "CLASSICAL_COMPATIBILITY",
        "lifecycle": "ACTIVE",
        "reason": (
            "The actual modulus size is negotiated dynamically and "
            "cannot be inferred from the KEX name."
        ),
        "references": ("RFC 4419", "RFC 8268"),
    },
}


# ---------------------------------------------------------------------------
# Protocol markers: these are not cryptographic KEX algorithms.
# ---------------------------------------------------------------------------

KEX_INFORMATIONAL = {
    "ext-info-c": "Client extension negotiation marker",
    "ext-info-s": "Server extension negotiation marker",
    "kex-strict-c-v00@openssh.com": "OpenSSH strict KEX client marker",
    "kex-strict-s-v00@openssh.com": "OpenSSH strict KEX server marker",
}


# ---------------------------------------------------------------------------
# Non-KEX algorithm records.
#
# Each record retains the established tuple format:
# (classification, reason)
# ---------------------------------------------------------------------------

OTHER_ALGORITHMS = {
    "hostkey": {
        "ssh-ed25519": (
            "RECOMMENDED",
            "Modern classical Ed25519 signature algorithm",
        ),
        "ssh-ed448": (
            "RECOMMENDED",
            "Modern classical Ed448 signature algorithm",
        ),
        "ssh-dss": ("INSECURE", "DSA/SHA-1 legacy host-key algorithm"),
        "ssh-rsa": ("INSECURE", "RSA/SHA-1 signature algorithm"),
        "rsa-sha2-256": ("SECURE", "RSA with SHA-256 signatures"),
        "rsa-sha2-512": ("SECURE", "RSA with SHA-512 signatures"),
        "ecdsa-sha2-nistp256": (
            "SECURE",
            "Classical ECDSA host-key algorithm using NIST P-256",
        ),
        "ecdsa-sha2-nistp384": (
            "SECURE",
            "Classical ECDSA host-key algorithm using NIST P-384",
        ),
        "ecdsa-sha2-nistp521": (
            "SECURE",
            "Classical ECDSA host-key algorithm using NIST P-521",
        ),
        "sk-ssh-ed25519@openssh.com": (
            "SECURE",
            "Security-key backed Ed25519 host-key algorithm",
        ),
        "sk-ecdsa-sha2-nistp256@openssh.com": (
            "SECURE",
            "Security-key backed ECDSA P-256 host-key algorithm",
        ),
        "ssh-ed25519-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using Ed25519; certificate validation required",
        ),
        "ssh-ed448-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using Ed448; certificate validation required",
        ),
        "ssh-rsa-cert-v01@openssh.com": (
            "INSECURE",
            "OpenSSH certificate using legacy RSA/SHA-1 signature",
        ),
        "rsa-sha2-256-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using RSA/SHA-256",
        ),
        "rsa-sha2-512-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using RSA/SHA-512",
        ),
        "ecdsa-sha2-nistp256-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using ECDSA P-256",
        ),
        "ecdsa-sha2-nistp384-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using ECDSA P-384",
        ),
        "ecdsa-sha2-nistp521-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH certificate using ECDSA P-521",
        ),
        "sk-ssh-ed25519-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH security-key certificate using Ed25519",
        ),
        "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com": (
            "SECURE",
            "OpenSSH security-key certificate using ECDSA P-256",
        ),
        "ssh-mldsa44": (
            "REVIEW",
            "ML-DSA-44 host signature identifier; implementation and "
            "SSH specification status must be verified.",
        ),
        "ssh-mldsa65": (
            "REVIEW",
            "ML-DSA-65 host signature identifier; implementation and "
            "SSH specification status must be verified.",
        ),
        "ssh-mldsa87": (
            "REVIEW",
            "ML-DSA-87 host signature identifier; implementation and "
            "SSH specification status must be verified.",
        ),
        "ssh-mldsa44-ed25519": (
            "REVIEW",
            "Composite ML-DSA-44 and Ed25519 signature identifier; "
            "draft and implementation status must be verified.",
        ),
        "ssh-mldsa44-ed25519@openssh.com": (
            "REVIEW",
            "Composite ML-DSA-44 and Ed25519 signature identifier; "
            "draft and implementation status must be verified.",
        ),
    },
    "cipher": {
        "3des-cbc": ("INSECURE", "Legacy 3DES-CBC cipher"),
        "aes128-cbc": ("INSECURE", "CBC mode disabled by project baseline"),
        "aes192-cbc": ("INSECURE", "CBC mode disabled by project baseline"),
        "aes256-cbc": ("INSECURE", "CBC mode disabled by project baseline"),
        "arcfour": ("INSECURE", "RC4 is cryptographically broken"),
        "arcfour128": ("INSECURE", "RC4 is cryptographically broken"),
        "arcfour256": ("INSECURE", "RC4 is cryptographically broken"),
        "blowfish-cbc": ("INSECURE", "Legacy Blowfish-CBC cipher"),
        "cast128-cbc": ("INSECURE", "Legacy CAST-128-CBC cipher"),
        "idea-cbc": ("INSECURE", "Legacy IDEA-CBC cipher"),
        "des-cbc": ("INSECURE", "DES has an inadequate key size"),
        "none": ("INSECURE", "No encryption is provided"),
        "chacha20-poly1305@openssh.com": (
            "RECOMMENDED",
            "Authenticated encryption with ChaCha20-Poly1305",
        ),
        "aes256-gcm@openssh.com": (
            "RECOMMENDED",
            "Authenticated encryption with AES-256-GCM",
        ),
        "aes128-gcm@openssh.com": (
            "SECURE",
            "Authenticated encryption with AES-128-GCM",
        ),
        "aes128-ctr": ("SECURE", "AES-128 in CTR mode"),
        "aes192-ctr": ("SECURE", "AES-192 in CTR mode"),
        "aes256-ctr": ("SECURE", "AES-256 in CTR mode"),
        "twofish-cbc": (
            "REVIEW",
            "Legacy Twofish-CBC SSH identifier; implementation support "
            "and deployment context must be verified.",
        ),
        "twofish128-cbc": (
            "REVIEW",
            "Legacy Twofish-128-CBC SSH identifier; implementation "
            "support and deployment context must be verified.",
        ),
        "twofish192-cbc": (
            "REVIEW",
            "Legacy Twofish-192-CBC SSH identifier; implementation "
            "support and deployment context must be verified.",
        ),
        "twofish256-cbc": (
            "REVIEW",
            "Legacy Twofish-256-CBC SSH identifier; implementation "
            "support and deployment context must be verified.",
        ),
        "twofish-cbc@openssh.org": (
            "REVIEW",
            "Legacy OpenSSH Twofish-CBC identifier; verify implementation.",
        ),
        "serpent128-cbc": (
            "REVIEW",
            "Legacy Serpent-CBC SSH identifier; verify implementation.",
        ),
        "serpent192-cbc": (
            "REVIEW",
            "Legacy Serpent-CBC SSH identifier; verify implementation.",
        ),
        "serpent256-cbc": (
            "REVIEW",
            "Legacy Serpent-CBC SSH identifier; verify implementation.",
        ),
        "aes128-ctr-ssh1": (
            "INSECURE",
            "SSH protocol version 1 cipher identifier; SSH-1 is obsolete.",
        ),
    },
    "mac": {
        "hmac-md5": ("INSECURE", "Legacy HMAC-MD5"),
        "hmac-md5-96": ("INSECURE", "Truncated legacy HMAC-MD5"),
        "hmac-md5-etm@openssh.com": (
            "INSECURE",
            "Encrypt-then-MAC with obsolete HMAC-MD5",
        ),
        "hmac-md5-96-etm@openssh.com": (
            "INSECURE",
            "Encrypt-then-MAC with truncated HMAC-MD5",
        ),
        "hmac-sha1-96": ("INSECURE", "Truncated HMAC-SHA-1"),
        "hmac-sha1-96-etm@openssh.com": (
            "INSECURE",
            "Encrypt-then-MAC with truncated HMAC-SHA-1",
        ),
        "hmac-sha1": ("WEAK", "Legacy HMAC-SHA-1"),
        "hmac-sha1-etm@openssh.com": (
            "WEAK",
            "Encrypt-then-MAC with legacy HMAC-SHA-1",
        ),
        "hmac-ripemd160": (
            "WEAK",
            "Legacy HMAC-RIPEMD-160; not part of the preferred modern baseline",
        ),
        "hmac-ripemd160-etm@openssh.com": (
            "WEAK",
            "Encrypt-then-MAC with legacy HMAC-RIPEMD-160",
        ),
        "umac-64@openssh.com": (
            "WEAK",
            "UMAC-64 uses a 64-bit authentication tag",
        ),
        "umac-64-etm@openssh.com": (
            "WEAK",
            "Encrypt-then-MAC with a 64-bit UMAC authentication tag",
        ),
        "hmac-sha2-256-etm@openssh.com": (
            "RECOMMENDED",
            "Encrypt-then-MAC with HMAC-SHA-256",
        ),
        "hmac-sha2-512-etm@openssh.com": (
            "RECOMMENDED",
            "Encrypt-then-MAC with HMAC-SHA-512",
        ),
        "umac-128-etm@openssh.com": (
            "RECOMMENDED",
            "Encrypt-then-MAC with UMAC-128",
        ),
        "hmac-sha2-512": ("SECURE", "HMAC-SHA-512"),
        "hmac-sha2-256": ("SECURE", "HMAC-SHA-256"),
        "umac-128@openssh.com": (
            "SECURE",
            "UMAC-128 with a 128-bit authentication tag",
        ),
    },
    "compression": {
        "none": (
            "SECURE",
            "No compression. Avoids compression-related information leakage; "
            "classified as SECURE rather than RECOMMENDED because it is a "
            "transport setting, not an independent cryptographic strength claim.",
        ),
        "zlib@openssh.com": (
            "WEAK",
            "Delayed compression starts after successful authentication and is "
            "safer than immediate zlib, but still enables compression and is "
            "not the preferred hardened setting.",
        ),
        "zlib": (
            "INSECURE",
            "Immediate compression can expose information through compression "
            "side channels and is not recommended for hardened SSH deployments.",
        ),
    },
}


# ---------------------------------------------------------------------------
# Metadata for non-KEX records.
#
# Keep OTHER_ALGORITHMS tuple records backward-compatible. This table adds
# references and lifecycle information without changing the tuple contract.
# ---------------------------------------------------------------------------

_ALGORITHM_REFERENCES = {
    "hostkey": {
        "ssh-ed25519": ("RFC 8709",),
        "ssh-ed448": ("RFC 8709",),
        "ssh-dss": ("RFC 4253", "RFC 9142"),
        "ssh-rsa": ("RFC 4253", "RFC 8332"),
        "rsa-sha2-256": ("RFC 8332",),
        "rsa-sha2-512": ("RFC 8332",),
        "ecdsa-sha2-nistp256": ("RFC 5656",),
        "ecdsa-sha2-nistp384": ("RFC 5656",),
        "ecdsa-sha2-nistp521": ("RFC 5656",),
    },
    "cipher": {
        "3des-cbc": ("RFC 4253", "RFC 9142"),
        "aes128-cbc": ("RFC 4253",),
        "aes192-cbc": ("RFC 4253",),
        "aes256-cbc": ("RFC 4253",),
        "arcfour": ("RFC 4253", "RFC 4345"),
        "arcfour128": ("RFC 4345",),
        "arcfour256": ("RFC 4345",),
        "blowfish-cbc": ("RFC 4253",),
        "aes128-ctr": ("RFC 4344",),
        "aes192-ctr": ("RFC 4344",),
        "aes256-ctr": ("RFC 4344",),
        "aes128-gcm@openssh.com": ("OpenSSH specification",),
        "aes256-gcm@openssh.com": ("OpenSSH specification",),
        "chacha20-poly1305@openssh.com": ("OpenSSH specification",),
    },
    "mac": {
        "hmac-md5": ("RFC 4253",),
        "hmac-md5-96": ("RFC 4253",),
        "hmac-sha1": ("RFC 4253",),
        "hmac-sha1-96": ("RFC 4253",),
        "hmac-sha2-256": ("RFC 6668",),
        "hmac-sha2-512": ("RFC 6668",),
        "hmac-sha2-256-etm@openssh.com": ("OpenSSH specification",),
        "hmac-sha2-512-etm@openssh.com": ("OpenSSH specification",),
        "umac-128-etm@openssh.com": ("OpenSSH specification",),
        "umac-128@openssh.com": ("OpenSSH specification",),
    },
    "compression": {
        "none": ("RFC 4253",),
        "zlib": ("RFC 4253",),
        "zlib@openssh.com": ("OpenSSH specification",),
    },
}


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def get_algorithm_record(kind: str, algorithm: str) -> dict[str, Any] | None:
    """Return a defensive copy of a known algorithm record.

    The lookup is case-insensitive. Unknown algorithms return None so callers
    can classify them as REVIEW without guessing from their names.
    """
    normalized_kind = kind.lower()
    name = algorithm.lower()

    if normalized_kind == "kex":
        if name in HYBRID_PQC_KEX:
            record = HYBRID_PQC_KEX[name]
        elif name in CLASSICAL_KEX:
            record = CLASSICAL_KEX[name]
        elif name in KEX_INFORMATIONAL:
            return {
                "name": name,
                "type": normalized_kind,
                "description": KEX_INFORMATIONAL[name],
                "classification": "INFORMATIVO",
                "policy_tier": "PROTOCOL_EXTENSION",
                "lifecycle": "ACTIVE",
                "pqc_resistance": "NOT_APPLICABLE",
                "reason": (
                    "Protocol extension marker; not a cryptographic KEX."
                ),
                "references": (
                    "RFC 8308",
                    "OpenSSH strict KEX specification",
                ),
            }
        else:
            return None

        return deepcopy({"name": name, "type": normalized_kind, **record})

    category = OTHER_ALGORITHMS.get(normalized_kind)
    if category is None:
        return None

    record = category.get(name)
    if record is None:
        return None

    classification, reason = record
    references = _ALGORITHM_REFERENCES.get(
        normalized_kind, {}
    ).get(name, ())

    lifecycle = "ACTIVE"
    if classification == "INSECURE":
        lifecycle = "DEPRECATED"
    elif classification == "WEAK":
        lifecycle = "LEGACY"
    elif classification == "REVIEW":
        lifecycle = "UNVERIFIED"

    return {
        "name": name,
        "type": normalized_kind,
        "classification": classification,
        "reason": reason,
        "policy_tier": (
            "PROHIBITED" if classification == "INSECURE" else "BASELINE"
        ),
        "lifecycle": lifecycle,
        "pqc_resistance": "NOT_APPLICABLE",
        "references": tuple(references),
    }


def known_algorithms(kind: str) -> set[str]:
    """Return known algorithm names for a category."""
    normalized_kind = kind.lower()

    if normalized_kind == "kex":
        return (
            set(HYBRID_PQC_KEX)
            | set(CLASSICAL_KEX)
            | set(KEX_INFORMATIONAL)
        )

    return set(OTHER_ALGORITHMS.get(normalized_kind, {}))
