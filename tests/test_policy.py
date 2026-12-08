from sshsa.policy import classify, evaluate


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
