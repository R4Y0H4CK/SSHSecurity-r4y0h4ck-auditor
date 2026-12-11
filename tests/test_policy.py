from sshsa.policy import classify, evaluate


# ============================================================
# PRUEBAS ORIGINALES: CONSERVADAS SIN MODIFICACIONES
# ============================================================

def test_classification_examples():
    assert classify("kex", "mlkem768x25519-sha256") == "RECOMENDADO"
    assert classify("cipher", "3des-cbc") == "INSEGURO"
    assert classify("mac", "hmac-sha1") == "DÉBIL"
    assert classify("hostkey", "ssh-ed25519") == "RECOMENDADO"


def test_pqc_is_advertisement_not_certification():
    result = evaluate({
        "kex_algorithms": ["mlkem768x25519-sha256"],
        "server_host_key_algorithms": ["ssh-ed25519"],
        "encryption_algorithms_client_to_server": ["aes256-gcm@openssh.com"],
        "mac_algorithms_client_to_server": ["hmac-sha2-512-etm@openssh.com"],
    })
    assert result["pqc"]["hybrid_kex_advertised"] is True
    assert result["pqc"]["negotiation_verified"] is False
    assert result["military_grade"]["awarded"] is False


def test_legacy_but_not_automatically_broken_algorithms_are_not_marked_weak():
    # These are not preferred in the baseline, but should not be mislabeled weak.
    assert classify("hostkey", "ecdsa-sha2-nistp256") in {"SEGURO", "REVISAR"}
    assert classify("cipher", "aes256-ctr") in {"SEGURO", "REVISAR"}


# ============================================================
# NUEVAS PRUEBAS: BASE DE CONOCIMIENTO Y KEX
# ============================================================

def test_all_approved_hybrid_kex_algorithms_are_recommended():
    approved_hybrids = [
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    ]

    for algorithm in approved_hybrids:
        assert classify("kex", algorithm) == "RECOMENDADO"


def test_pqc_strict_accepts_only_approved_hybrid_kex():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
            "sntrup761x25519-sha512",
        ],
    })

    assert result["pqc"]["hybrid_kex_advertised"] is True
    assert result["pqc"]["hybrid_only_advertised"] is True
    assert result["pqc"]["pqc_only_advertised"] is True
    assert result["pqc"]["pqc_strict_eligible"] is True
    assert result["pqc"]["classical_kex_algorithms"] == []
    assert result["pqc"]["unknown_kex_algorithms"] == []
    assert result["pqc"]["status"] == "HYBRID_ONLY_ADVERTISED"


def test_curve25519_is_classical_and_disqualifies_pqc_strict():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
            "curve25519-sha256",
        ],
    })

    assert classify("kex", "curve25519-sha256") == "SEGURO"
    assert result["pqc"]["hybrid_kex_advertised"] is True
    assert result["pqc"]["hybrid_only_advertised"] is False
    assert "curve25519-sha256" in result["pqc"]["classical_kex_algorithms"]
    assert result["pqc"]["status"] == "HYBRID_AVAILABLE_WITH_FALLBACK"


def test_group14_sha256_is_weak_under_project_baseline():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
            "diffie-hellman-group14-sha256",
        ],
    })

    assert classify("kex", "diffie-hellman-group14-sha256") == "DÉBIL"
    assert result["pqc"]["hybrid_only_advertised"] is False
    assert result["pqc"]["pqc_strict_eligible"] is False
    assert result["counts"]["DÉBIL"] >= 1


def test_unknown_kex_disqualifies_pqc_strict():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
            "future-unregistered-kex-example",
        ],
    })

    assert classify("kex", "future-unregistered-kex-example") == "REVISAR"
    assert result["pqc"]["hybrid_only_advertised"] is False
    assert "future-unregistered-kex-example" in (
        result["pqc"]["unknown_kex_algorithms"]
    )
    assert result["pqc"]["status"] == "HYBRID_AVAILABLE_WITH_FALLBACK"


# ============================================================
# NUEVAS PRUEBAS: EXTENSIONES SSH
# ============================================================

def test_informational_extensions_do_not_disqualify_pqc_strict():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com",
        ],
    })

    assert result["pqc"]["hybrid_only_advertised"] is True
    assert result["pqc"]["pqc_strict_eligible"] is True
    assert "ext-info-s" in result["pqc"]["informational_extensions"]
    assert "kex-strict-s-v00@openssh.com" in (
        result["pqc"]["informational_extensions"]
    )

    reported_kex = [
        finding["algorithm"]
        for finding in result["findings"]
        if finding["type"] == "kex"
    ]

    assert "ext-info-s" not in reported_kex
    assert "kex-strict-s-v00@openssh.com" not in reported_kex


# ============================================================
# NUEVAS PRUEBAS: DIRECCIONALIDAD C2S / S2C
# ============================================================

def test_cipher_findings_preserve_client_server_direction():
    result = evaluate({
        "encryption_algorithms_client_to_server": [
            "aes256-gcm@openssh.com",
        ],
        "encryption_algorithms_server_to_client": [
            "3des-cbc",
        ],
    })

    cipher_findings = [
        finding
        for finding in result["findings"]
        if finding["type"] == "cipher"
    ]

    assert len(cipher_findings) == 2

    c2s = next(
        finding
        for finding in cipher_findings
        if finding["algorithm"] == "aes256-gcm@openssh.com"
    )

    s2c = next(
        finding
        for finding in cipher_findings
        if finding["algorithm"] == "3des-cbc"
    )

    assert c2s["direction"] == "client_to_server"
    assert c2s["classification"] == "RECOMENDADO"

    assert s2c["direction"] == "server_to_client"
    assert s2c["classification"] == "INSEGURO"


def test_mac_findings_preserve_client_server_direction():
    result = evaluate({
        "mac_algorithms_client_to_server": [
            "hmac-sha2-512-etm@openssh.com",
        ],
        "mac_algorithms_server_to_client": [
            "hmac-sha1",
        ],
    })

    mac_findings = [
        finding
        for finding in result["findings"]
        if finding["type"] == "mac"
    ]

    assert len(mac_findings) == 2

    assert any(
        finding["algorithm"] == "hmac-sha2-512-etm@openssh.com"
        and finding["direction"] == "client_to_server"
        and finding["classification"] == "RECOMENDADO"
        for finding in mac_findings
    )

    assert any(
        finding["algorithm"] == "hmac-sha1"
        and finding["direction"] == "server_to_client"
        and finding["classification"] == "DÉBIL"
        for finding in mac_findings
    )


# ============================================================
# NUEVAS PRUEBAS: NEGOCIACIÓN E IDENTIDAD
# ============================================================

def test_advertised_hybrid_kex_is_not_marked_as_negotiated():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
        ],
    })

    assert result["pqc"]["hybrid_kex_advertised"] is True
    assert result["pqc"]["negotiation_verified"] is False
    assert result["pqc"]["hybrid_kex_negotiated"] is None
    assert result["pqc"]["negotiated_kex"] is None


def test_classical_host_key_does_not_mean_post_quantum_identity():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
        ],
        "server_host_key_algorithms": [
            "ssh-ed25519",
        ],
    })

    assert result["pqc"]["host_signatures_are_classical"] is True
    assert "ssh-ed25519" in result["pqc"]["classical_host_key_algorithms"]
    assert result["pqc"]["fully_post_quantum_identity"] is False
    assert (
        result["pqc"]["host_key_identity_status"]
        == "CLASSICAL_SIGNATURES_ADVERTISED"
    )


def test_unknown_host_key_is_reported_for_review():
    result = evaluate({
        "server_host_key_algorithms": [
            "future-hostkey-example",
        ],
    })

    assert classify("hostkey", "future-hostkey-example") == "REVISAR"
    assert "future-hostkey-example" in (
        result["pqc"]["unknown_host_key_algorithms"]
    )
    assert result["pqc"]["fully_post_quantum_identity"] is False
    assert (
        result["pqc"]["host_key_identity_status"]
        == "UNKNOWN_HOSTKEY_ALGORITHM"
    )


# ============================================================
# NUEVAS PRUEBAS: SEPARACIÓN DE POSTURAS Y CERTIFICACIÓN
# ============================================================

def test_pqc_strict_kex_does_not_hide_weak_global_algorithms():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
        ],
        "mac_algorithms_client_to_server": [
            "hmac-sha1",
        ],
    })

    # KEX cumple la política estricta.
    assert result["pqc"]["hybrid_only_advertised"] is True
    assert result["pqc"]["pqc_strict_eligible"] is True

    # La postura global refleja el MAC débil.
    assert result["posture"] == "WEAK_OR_INSECURE_ALGORITHMS_ADVERTISED"
    assert result["posture"] != "HYBRID_PQC_KEX_ONLY_ADVERTISED"


def test_pqc_strict_is_not_a_military_certification():
    result = evaluate({
        "kex_algorithms": [
            "mlkem768x25519-sha256",
        ],
    })

    assert result["pqc"]["pqc_strict_eligible"] is True
    assert result["military_grade"]["awarded"] is False
    assert result["military_grade"]["label"] == "NO CERTIFICADO"


# ============================================================
# NUEVAS PRUEBAS: ENTRADAS NO VÁLIDAS
# ============================================================

def test_unknown_algorithm_is_review_not_inferred_from_its_name():
    assert classify("kex", "sha512-future-example") == "REVISAR"
    assert classify("cipher", "aes999-future-example") == "REVISAR"
    assert classify("mac", "hmac-future-example") == "REVISAR"


def test_evaluate_handles_non_dictionary_input():
    result = evaluate(None)

    assert result["findings"] == []
    assert result["pqc"]["hybrid_kex_advertised"] is False
    assert result["pqc"]["hybrid_only_advertised"] is False
    assert result["pqc"]["negotiation_verified"] is False
    assert result["military_grade"]["awarded"] is False


def test_compression_is_evaluated_in_both_transport_directions():
    result = evaluate({
        "kex_algorithms": ["curve25519-sha256"],
        "compression_algorithms_client_to_server": ["none", "zlib"],
        "compression_algorithms_server_to_client": ["zlib@openssh.com"],
    })
    findings = [item for item in result["findings"] if item["type"] == "compression"]
    assert {(item["algorithm"], item["direction"], item["classification"]) for item in findings} == {
        ("none", "client_to_server", "SEGURO"),
        ("zlib", "client_to_server", "INSEGURO"),
        ("zlib@openssh.com", "server_to_client", "DÉBIL"),
    }
    assert result["posture"] == "WEAK_OR_INSECURE_ALGORITHMS_ADVERTISED"


def test_terrapin_flags_chacha_without_server_strict_kex_marker():
    result = evaluate({
        "kex_algorithms": ["curve25519-sha256"],
        "encryption_algorithms_client_to_server": ["chacha20-poly1305@openssh.com"],
        "encryption_algorithms_server_to_client": ["aes256-gcm@openssh.com"],
    })
    assessment = result["terrapin"]
    assert assessment["status"] == "POSSIBLE_EXPOSURE"
    assert len(assessment["possible_exposure_combinations"]) == 1
    assert assessment["negotiation_verified"] is False


def test_terrapin_strict_kex_server_marker_is_reported_as_mitigation():
    result = evaluate({
        "kex_algorithms": [
            "curve25519-sha256",
            "kex-strict-s-v00@openssh.com",
        ],
        "encryption_algorithms_client_to_server": ["chacha20-poly1305@openssh.com"],
        "encryption_algorithms_server_to_client": ["aes256-gcm@openssh.com"],
    })
    assert result["terrapin"]["status"] == "MITIGATION_ADVERTISED"
    assert result["terrapin"]["server_strict_kex_advertised"] is True


def test_ctr_etm_is_not_classified_as_cbc_etm_terrapin_case():
    result = evaluate({
        "kex_algorithms": ["curve25519-sha256"],
        "encryption_algorithms_client_to_server": ["aes256-ctr"],
        "mac_algorithms_client_to_server": ["hmac-sha2-512-etm@openssh.com"],
    })
    assert result["terrapin"]["status"] == "NO_PRONE_COMBINATION_DETECTED"
    assert result["terrapin"]["reviewed_non_equivalent_combinations"]


def test_rsa_dh_modulus_threshold_policy():
    from sshsa.policy import classify_rsa_dh_modulus_bits
    assert classify_rsa_dh_modulus_bits(1024)[0] == "INSEGURO"
    assert classify_rsa_dh_modulus_bits(2048)[0] == "DÉBIL"
    assert classify_rsa_dh_modulus_bits(3072)[0] == "SEGURO"
    assert classify_rsa_dh_modulus_bits(4096)[0] == "RECOMENDADO"
