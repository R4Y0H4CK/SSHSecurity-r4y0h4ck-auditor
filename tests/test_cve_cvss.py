
from sshsa.cve import _extract_nvd_cvss, _extract_osv_cvss


def test_nvd_cvss_v40_critical():
    result = _extract_nvd_cvss({
        "cvssMetricV40": [{
            "cvssData": {
                "version": "4.0",
                "baseScore": 9.5,
                "baseSeverity": "CRITICAL",
                "vectorString": "CVSS:4.0/example",
            }
        }]
    })

    assert result["cvss_version"] == "4.0"
    assert result["cvss_score"] == 9.5
    assert result["cvss_severity"] == "CRITICAL"


def test_nvd_prefers_v40_over_v31():
    result = _extract_nvd_cvss({
        "cvssMetricV31": [{
            "cvssData": {
                "version": "3.1",
                "baseScore": 8.1,
                "baseSeverity": "HIGH",
            }
        }],
        "cvssMetricV40": [{
            "cvssData": {
                "version": "4.0",
                "baseScore": 9.2,
                "baseSeverity": "CRITICAL",
            }
        }],
    })

    assert result["cvss_version"] == "4.0"
    assert result["cvss_score"] == 9.2


def test_nvd_missing_cvss():
    result = _extract_nvd_cvss({})

    assert result["cvss_score"] is None
    assert result["cvss_severity"] is None


def test_nvd_rejects_invalid_score():
    result = _extract_nvd_cvss({
        "cvssMetricV31": [{
            "cvssData": {
                "version": "3.1",
                "baseScore": 15.0,
                "baseSeverity": "CRITICAL",
            }
        }]
    })

    assert result["cvss_score"] is None


def test_osv_extracts_vector_without_inventing_score():
    result = _extract_osv_cvss({
        "severity": [{
            "type": "CVSS_V3",
            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        }]
    })

    assert result["cvss_vector"].startswith("CVSS:3.1/")
    assert result["cvss_version"] == "3.1"
    assert result["cvss_score"] is None


def test_osv_extracts_explicit_numeric_score():
    result = _extract_osv_cvss({
        "database_specific": {
            "cvss_score": 8.8,
        }
    })

    assert result["cvss_score"] == 8.8
    assert result["cvss_severity"] == "HIGH"

