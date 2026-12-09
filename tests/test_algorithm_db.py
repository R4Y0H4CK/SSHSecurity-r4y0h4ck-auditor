
from sshsa.algorithm_db import (
    CLASSICAL_KEX,
    HYBRID_PQC_KEX,
    KEX_INFORMATIONAL,
    get_algorithm_record,
    known_algorithms,
)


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

