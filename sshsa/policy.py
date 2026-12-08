"""Transparent, deliberately conservative SSH algorithm policy."""
from __future__ import annotations

PQC_KEX = {
    "mlkem768x25519-sha256": "ML-KEM-768 + X25519 (hybrid)",
    "sntrup761x25519-sha512": "SNTRUP761 + X25519 (hybrid)",
    "sntrup761x25519-sha512@openssh.com": "SNTRUP761 + X25519 (hybrid)",
}

# Classification is policy guidance, not a claim that a primitive is broken.
INSECURE = {
    "kex": {"diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"},
    "hostkey": {"ssh-dss", "ssh-rsa"},
    "cipher": {"3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc"},
    "mac": {"hmac-md5", "hmac-md5-96", "hmac-sha1-96"},
}
WEAK = {
    "kex": {"diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1"},
    "hostkey": set(),
    "cipher": set(),
    "mac": {"hmac-sha1", "hmac-sha1-etm@openssh.com"},
}
RECOMMENDED = {
    "kex": set(PQC_KEX) | {"curve25519-sha256", "curve25519-sha256@libssh.org", "sntrup761x25519-sha512@openssh.com"},
    "hostkey": {"ssh-ed25519"},
    "cipher": {"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
    "mac": {"hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com"},
}


def classify(kind: str, algorithm: str) -> str:
    alg = algorithm.lower()
    if alg in INSECURE.get(kind, set()):
        return "INSEGURO"
    if alg in WEAK.get(kind, set()):
        return "DÉBIL"
    if alg in RECOMMENDED.get(kind, set()):
        return "RECOMENDADO"
    # Modern but not explicitly preferred by this conservative baseline.
    if kind == "cipher" and ("gcm@openssh.com" in alg or "poly1305" in alg):
        return "RECOMENDADO"
    if kind == "cipher" and alg in {"aes128-ctr", "aes192-ctr", "aes256-ctr"}:
        return "SEGURO"
    if kind == "mac" and ("sha2-" in alg or alg.startswith("umac-")):
        return "SEGURO"
    if kind == "hostkey" and (alg.startswith("rsa-sha2-") or alg == "ecdsa-sha2-nistp256"):
        return "SEGURO"
    if kind == "kex" and ("sha256" in alg or "sha512" in alg):
        return "SEGURO"
    if alg in {"none", "ext-info-c", "ext-info-s", "kex-strict-c-v00@openssh.com", "kex-strict-s-v00@openssh.com"}:
        return "INFORMATIVO"
    return "REVISAR"


def evaluate(algorithms: dict) -> dict:
    categories = {
        "kex": [("kex_algorithms", None)],
        "hostkey": [("server_host_key_algorithms", None)],
        "cipher": [
            ("encryption_algorithms_client_to_server", "client_to_server"),
            ("encryption_algorithms_server_to_client", "server_to_client"),
        ],
        "mac": [
            ("mac_algorithms_client_to_server", "client_to_server"),
            ("mac_algorithms_server_to_client", "server_to_client"),
        ],
    }
    findings = []
    for kind, fields in categories.items():
        for field, direction in fields:
            for alg in algorithms.get(field, []):
                status = classify(kind, alg)
                if status != "INFORMATIVO":
                    finding = {"type": kind, "algorithm": alg, "classification": status}
                    if direction:
                        finding["direction"] = direction
                    findings.append(finding)
    pqc = [a for a in algorithms.get("kex_algorithms", []) if a in PQC_KEX]
    weak_or_bad = [x for x in findings if x["classification"] in {"DÉBIL", "INSEGURO"}]
    classical_hostkeys = [a for a in algorithms.get("server_host_key_algorithms", []) if a in {
        "ssh-ed25519", "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512", "ecdsa-sha2-nistp256"
    }]
    if pqc and not weak_or_bad:
        level = "PQC HÍBRIDO ANUNCIADO (NO NEGOCIACIÓN VERIFICADA)"
    elif not weak_or_bad:
        level = "HARDENED (SIN PQC DETECTADO)"
    else:
        level = "CONFIGURACIÓN DÉBIL / REQUIERE ENDURECIMIENTO"
    return {
        "findings": findings,
        "counts": {k: sum(1 for f in findings if f["classification"] == k) for k in ["RECOMENDADO", "SEGURO", "DÉBIL", "INSEGURO", "REVISAR"]},
        "pqc": {
            "hybrid_kex_advertised": bool(pqc),
            "hybrid_kex_algorithms": pqc,
            "description": [PQC_KEX[a] for a in pqc],
            "host_signatures_are_classical": bool(classical_hostkeys),
            "fully_post_quantum_identity": False,
            "negotiation_verified": False,
            "hybrid_kex_negotiated": None,
            "negotiated_kex": None,
            "note": "La oferta KEX no demuestra que una sesión negocie ese algoritmo. Las firmas de host anunciadas son clásicas; no se ha demostrado identidad SSH poscuántica.",
        },
        "posture": level,
        "military_grade": {
            "awarded": False,
            "label": "NO CERTIFICADO",
            "reason": "Esta herramienta no emite certificaciones militares. La evaluación remota no verifica autenticación, configuración local, gestión de claves ni controles operativos.",
        },
    }
