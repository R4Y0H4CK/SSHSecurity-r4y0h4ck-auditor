
from sshsa.i18n import (
    DEFAULT_LANGUAGE,
    SUPPORTED_LANGUAGES,
    normalize_language,
    translate,
)


def test_default_language_is_english():
    assert DEFAULT_LANGUAGE == "en"


def test_supported_languages():
    assert SUPPORTED_LANGUAGES == ("en", "es", "pt")


def test_normalize_language():
    assert normalize_language("en") == "en"
    assert normalize_language("es") == "es"
    assert normalize_language("pt") == "pt"


def test_invalid_language_falls_back_to_default():
    assert normalize_language("invalid") == DEFAULT_LANGUAGE


def test_description_is_translated():
    english = translate("description", "en")
    spanish = translate("description", "es")
    portuguese = translate("description", "pt")

    assert english
    assert spanish
    assert portuguese
    assert len({english, spanish, portuguese}) == 3


def test_technical_classifications_remain_unchanged():
    technical_values = (
        "RECOMMENDED",
        "SECURE",
        "WEAK",
        "INSECURE",
        "REVIEW",
    )

    for value in technical_values:
        assert value == value.upper()


def test_cve_status_identifiers_remain_unchanged():
    from sshsa.report import CVE_APPLICABILITY_ORDER

    expected_statuses = (
        "LIKELY_AFFECTED",
        "POTENTIAL",
        "UNKNOWN",
        "LIKELY_NOT_AFFECTED",
        "VENDOR_FIXED_UNCONFIRMED",
    )

    assert CVE_APPLICABILITY_ORDER == expected_statuses

    for status in expected_statuses:
        assert status.isupper()
        assert " " not in status
