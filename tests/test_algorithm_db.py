import pytest

from sshsa.algorithm_db import (
    CLASSICAL_KEX,
    HYBRID_PQC_KEX,
    KEX_INFORMATIONAL,
    OTHER_ALGORITHMS,
    get_algorithm_record,
    known_algorithms,
)


# ---------------------------------------------------------------------------
# Original tests: preserved
# ---------------------------------------------------------------------------

def test_hybrid_pqc_kex_records_are_complete():
    expected = {
        "mlkem768x25519-sha256",
        "sntrup761x25519-sha512",
        "sntrup761x25519-sha512@openssh.com",
    }

    assert set(HYBRID_PQC_KEX) == expected

    for name in expected:
        record = get_algorithm_record("kex", name)
        assert record is not None
        assert record["classification"] == "RECOMENDADO"
        assert record["pqc_resistance"] == "HYBRID"
        assert record["policy_tier"] == "PQC_STRICT"
        assert record["components"]
        assert record["reason"]
        assert record["references"]


def test_curve25519_is_classical_not_pqc():
    for name in (
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
    ):
        record = get_algorithm_record("kex", name)
        assert record is not None
        assert record["classification"] == "SEGURO"
        assert record["pqc_resistance"] == "NOT_PQ_SAFE"
        assert record["policy_tier"] == "CLASSICAL_COMPATIBILITY"


def test_group14_sha256_is_below_project_security_target():
    record = get_algorithm_record(
        "kex",
        "diffie-hellman-group14-sha256",
    )

    assert record is not None
    assert record["modulus_bits"] == 2048
    assert record["estimated_classical_security_bits"] == 112
    assert record["classification"] == "DÉBIL"


def test_group_exchange_does_not_claim_known_modulus_size():
    record = get_algorithm_record(
        "kex",
        "diffie-hellman-group-exchange-sha256",
    )

    assert record is not None
    assert record["modulus_bits"] is None
    assert record["classification"] == "REVISAR"


def test_kex_extensions_are_informational_not_crypto_algorithms():
    for name in (
        "ext-info-s",
        "kex-strict-s-v00@openssh.com",
    ):
        record = get_algorithm_record("kex", name)
        assert record is not None
        assert record["classification"] == "INFORMATIVO"
        assert record["policy_tier"] == "PROTOCOL_EXTENSION"
        assert record["pqc_resistance"] == "NOT_APPLICABLE"


def test_unknown_algorithm_has_no_database_record():
    assert get_algorithm_record("kex", "made-up-kex-sha512") is None


def test_known_algorithms_includes_hybrid_and_classical_kex():
    names = known_algorithms("kex")

    assert "mlkem768x25519-sha256" in names
    assert "curve25519-sha256" in names
    assert "ext-info-s" in names
    assert "made-up-kex" not in names


def test_database_records_are_returned_as_independent_copies():
    first = get_algorithm_record("kex", "mlkem768x25519-sha256")
    first["classification"] = "INSEGURO"

    second = get_algorithm_record("kex", "mlkem768x25519-sha256")
    assert second["classification"] == "RECOMENDADO"


# ---------------------------------------------------------------------------
# New tests: KEX coverage
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    [
        "curve448-sha512",
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group15-sha512",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group17-sha512",
        "diffie-hellman-group18-sha512",
    ],
)
def test_additional_classical_kex_algorithms_are_known(name):
    assert name in CLASSICAL_KEX

    record = get_algorithm_record("kex", name)

    assert record is not None
    assert record["type"] == "kex"
    assert record["pqc_resistance"] == "NOT_PQ_SAFE"
    assert record["classification"] in {
        "RECOMENDADO",
        "SEGURO",
        "DÉBIL",
        "INSEGURO",
        "REVISAR",
    }
    assert record["reason"]
    assert record["references"]


def test_group15_to_group18_have_expected_modulus_sizes():
    expected = {
        "diffie-hellman-group15-sha512": 3072,
        "diffie-hellman-group16-sha512": 4096,
        "diffie-hellman-group17-sha512": 6144,
        "diffie-hellman-group18-sha512": 8192,
    }

    for name, modulus_bits in expected.items():
        record = get_algorithm_record("kex", name)
        assert record is not None
        assert record["modulus_bits"] == modulus_bits


def test_kex_lookup_is_case_insensitive():
    lower = get_algorithm_record("kex", "curve25519-sha256")
    upper = get_algorithm_record("KEX", "CURVE25519-SHA256")

    assert lower == upper


# ---------------------------------------------------------------------------
# New tests: host-key algorithms
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    [
        "ssh-ed25519",
        "ssh-ed448",
        "ssh-dss",
        "ssh-rsa",
        "rsa-sha2-256",
        "rsa-sha2-512",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521",
        "sk-ssh-ed25519@openssh.com",
        "sk-ecdsa-sha2-nistp256@openssh.com",
        "ssh-ed25519-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512-cert-v01@openssh.com",
        "ssh-mldsa44",
        "ssh-mldsa65",
        "ssh-mldsa87",
    ],
)
def test_hostkey_algorithms_are_registered(name):
    assert name in known_algorithms("hostkey")

    record = get_algorithm_record("hostkey", name)

    assert record is not None
    assert record["type"] == "hostkey"
    assert record["classification"] in {
        "RECOMENDADO",
        "SEGURO",
        "DÉBIL",
        "INSEGURO",
        "REVISAR",
    }
    assert record["reason"]


def test_legacy_hostkey_algorithms_are_not_marked_recommended():
    for name in ("ssh-dss", "ssh-rsa"):
        record = get_algorithm_record("hostkey", name)

        assert record is not None
        assert record["classification"] == "INSEGURO"


def test_draft_pqc_hostkey_identifiers_are_not_automatically_recommended():
    for name in (
        "ssh-mldsa44",
        "ssh-mldsa65",
        "ssh-mldsa87",
        "ssh-mldsa44-ed25519",
        "ssh-mldsa44-ed25519@openssh.com",
    ):
        record = get_algorithm_record("hostkey", name)

        assert record is not None
        assert record["classification"] == "REVISAR"


# ---------------------------------------------------------------------------
# New tests: cipher algorithms
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "name",
    [
        "3des-cbc",
        "aes128-cbc",
        "aes192-cbc",
        "aes256-cbc",
        "arcfour",
        "arcfour128",
        "arcfour256",
        "blowfish-cbc",
        "cast128-cbc",
        "idea-cbc",
        "des-cbc",
        "none",
        "chacha20-poly1305@openssh.com",
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes128-ctr",
        "aes192-ctr",
        "aes256-ctr",
        "twofish-cbc",
        "twofish128-cbc",
        "twofish192-cbc",
        "twofish256-cbc",
        "serpent128-cbc",
        "serpent192-cbc",
        "serpent256-cbc",
    ],
)
def test_cipher_algorithms_are_registered(name):
    assert name in known_algorithms("cipher")

    record = get_algorithm_record("cipher", name)

    assert record is not None
    assert record["type"] == "cipher"
    assert record["classification"] in {
        "RECOMENDADO",
        "SEGURO",
        "DÉBIL",
        "INSEGURO",
        "REVISAR",
    }
    assert record["reason"]


def test_legacy_stream_and_null_ciphers_are_insecure():
    for name in (
        "arcfour",
        "arcfour128",
        "arcfour256",
        "none",
    ):
        record = get_algorithm_record("cipher", name)

        assert record is not None
        assert record["classification"] == "INSEGURO"


def test_aead_ciphers_are_registered_as_ciphers():
    for name in (
        "chacha20-poly1305@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-gcm@openssh.com",
    ):
        record = get_algorithm_record("cipher", name)

        assert record is not None
        assert record["type"] == "cipher"


# ---------------------------------------------------------------------------
# New tests: MAC algorithms and agreed policy
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("name", "classification"),
    [
        ("hmac-sha2-512-etm@openssh.com", "RECOMENDADO"),
        ("hmac-sha2-256-etm@openssh.com", "RECOMENDADO"),
        ("umac-128-etm@openssh.com", "RECOMENDADO"),
        ("hmac-sha2-512", "SEGURO"),
        ("hmac-sha2-256", "SEGURO"),
        ("umac-128@openssh.com", "SEGURO"),
        ("hmac-md5", "INSEGURO"),
        ("hmac-md5-96", "INSEGURO"),
        ("hmac-md5-etm@openssh.com", "INSEGURO"),
        ("hmac-md5-96-etm@openssh.com", "INSEGURO"),
        ("hmac-sha1-96", "INSEGURO"),
        ("hmac-sha1-96-etm@openssh.com", "INSEGURO"),
        ("hmac-sha1", "DÉBIL"),
        ("hmac-sha1-etm@openssh.com", "DÉBIL"),
        ("hmac-ripemd160", "DÉBIL"),
        ("hmac-ripemd160-etm@openssh.com", "DÉBIL"),
        ("umac-64@openssh.com", "DÉBIL"),
        ("umac-64-etm@openssh.com", "DÉBIL"),
    ],
)
def test_mac_algorithms_follow_project_policy(name, classification):
    assert name in known_algorithms("mac")

    record = get_algorithm_record("mac", name)

    assert record is not None
    assert record["type"] == "mac"
    assert record["classification"] == classification
    assert record["reason"]


def test_all_known_mac_algorithms_have_explicit_classification():
    for name in known_algorithms("mac"):
        record = get_algorithm_record("mac", name)

        assert record is not None
        assert record["classification"] in {
            "RECOMENDADO",
            "SEGURO",
            "DÉBIL",
            "INSEGURO",
            "REVISAR",
        }


# ---------------------------------------------------------------------------
# New tests: compression
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    ("name", "classification"),
    [
        ("none", "SEGURO"),
        ("zlib@openssh.com", "DÉBIL"),
        ("zlib", "INSEGURO"),
    ],
)
def test_compression_algorithms_are_registered(name, classification):
    assert name in known_algorithms("compression")

    record = get_algorithm_record("compression", name)

    assert record is not None
    assert record["type"] == "compression"
    assert record["classification"] == classification
    assert record["reason"]


# ---------------------------------------------------------------------------
# New tests: API compatibility and defensive behavior
# ---------------------------------------------------------------------------

def test_existing_database_categories_are_preserved():
    assert {
        "hostkey",
        "cipher",
        "mac",
    }.issubset(OTHER_ALGORITHMS)

    assert "compression" in OTHER_ALGORITHMS


@pytest.mark.parametrize(
    "kind",
    [
        "hostkey",
        "cipher",
        "mac",
        "compression",
    ],
)
def test_known_algorithms_matches_category_records(kind):
    assert known_algorithms(kind) == set(OTHER_ALGORITHMS[kind])


def test_unknown_category_returns_empty_set():
    assert known_algorithms("unknown-category") == set()


def test_unknown_non_kex_algorithm_returns_none():
    assert get_algorithm_record("cipher", "made-up-cipher") is None
    assert get_algorithm_record("mac", "made-up-mac") is None
    assert get_algorithm_record("hostkey", "made-up-hostkey") is None
    assert get_algorithm_record("compression", "made-up-compression") is None


def test_unknown_algorithm_does_not_get_guessed_from_its_name():
    record = get_algorithm_record("cipher", "aes999-super-secure")

    assert record is None


def test_non_kex_record_contains_expected_common_fields():
    record = get_algorithm_record("mac", "hmac-sha2-512-etm@openssh.com")

    assert record is not None
    assert record["name"] == "hmac-sha2-512-etm@openssh.com"
    assert record["type"] == "mac"
    assert record["classification"] == "RECOMENDADO"
    assert record["reason"]
    assert "policy_tier" in record
    assert "lifecycle" in record
    assert "pqc_resistance" in record
    assert "references" in record


def test_kex_record_is_a_defensive_copy():
    first = get_algorithm_record("kex", "curve25519-sha256")
    first["components"] = ("MODIFIED",)

    second = get_algorithm_record("kex", "curve25519-sha256")

    assert second["components"] == ("X25519",)


def test_non_kex_lookup_is_case_insensitive():
    lower = get_algorithm_record("mac", "hmac-sha2-512")
    upper = get_algorithm_record("MAC", "HMAC-SHA2-512")

    assert lower == upper


def test_informational_kex_is_not_listed_as_classical_or_hybrid():
    assert "ext-info-s" not in CLASSICAL_KEX
    assert "ext-info-s" not in HYBRID_PQC_KEX
    assert "ext-info-s" in KEX_INFORMATIONAL


def test_dh_4096_bits_is_recommended_by_project_policy():
    record = get_algorithm_record("kex", "diffie-hellman-group16-sha512")
    assert record is not None
    assert record["modulus_bits"] == 4096
    assert record["classification"] == "RECOMENDADO"
