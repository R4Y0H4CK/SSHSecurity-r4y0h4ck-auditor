
import json

from sshsa.report import render_console, write_reports, _cvss_severity


def sample_data():
    return {
        "generated_at": "2026-12-08T20:30:45+00:00", "target": "192.168.1.10", "port": 22,
        "banner": "OpenSSH", "evaluation": {"posture": "RECOMMENDED", "findings": [
            {"classification": "RECOMMENDED", "type": "KEX", "algorithm": "mlkem768x25519-sha256"},
            {"classification": "SECURE", "type": "CIPHER", "algorithm": "chacha20-poly1305@openssh.com"},
            {"classification": "WEAK", "type": "MAC", "algorithm": "hmac-sha1"},
            {"classification": "INSECURE", "type": "KEX", "algorithm": "diffie-hellman-group1-sha1"}], "pqc": {}},
        "negotiation_prediction": {}, "cve": {"nvd": {"items": [
            {"id": "CVE-2026-10001", "description": "Critical test vulnerability", "cvss_version": "3.1", "cvss_score": 9.8, "cvss_severity": "CRITICAL"},
            {"id": "CVE-2026-10002", "description": "High test vulnerability", "cvss_version": "4.0", "cvss_score": 8.0, "cvss_severity": "HIGH"},
            {"id": "CVE-2026-10003", "description": "Medium test vulnerability", "cvss_version": "3.1", "cvss_score": 5.5, "cvss_severity": "MEDIUM"},
            {"id": "CVE-2026-10004", "description": "Low test vulnerability", "cvss_version": "3.1", "cvss_score": 2.5, "cvss_severity": "LOW"},
            {"id": "CVE-2026-10005", "description": "Unscored test vulnerability", "cvss_version": None, "cvss_score": None, "cvss_severity": None}], "error": None}, "vendor_advisories": None}}


def test_cvss_severity_thresholds():
    assert _cvss_severity({"cvss_score": 9.0}) == "CRITICAL"
    assert _cvss_severity({"cvss_score": 7.0}) == "HIGH"
    assert _cvss_severity({"cvss_score": 4.0}) == "MEDIUM"
    assert _cvss_severity({"cvss_score": 0.1}) == "LOW"
    assert _cvss_severity({"cvss_score": 0.0}) == "NONE"
    assert _cvss_severity({"cvss_score": None}) is None


def test_console_colors_are_optional():
    data = sample_data()
    plain = render_console(data, color=False)
    colored = render_console(data, color=True)
    assert "\033[" not in plain
    assert "\033[" in colored
    assert "CVE-2026-10001" in plain
    assert "CVSS v3.1: 9.8 (CRITICAL)" in plain


def test_reports_use_target_timestamp_and_same_base(tmp_path, monkeypatch):
    from datetime import datetime, timezone
    import sshsa.report as report_module
    fixed_time = datetime(2026, 12, 8, 15, 30, 45, tzinfo=timezone.utc)
    monkeypatch.setattr(report_module, "_execution_timestamp", lambda data: fixed_time)
    paths = write_reports(sample_data(), str(tmp_path), ["json", "html"])
    assert len(paths) == 2
    names = {path.split("/")[-1] for path in paths}
    expected_base = "SSH_report_192.168.1.10_2026-12-08_15-30-45"
    assert f"{expected_base}.json" in names
    assert f"{expected_base}.html" in names


def test_json_preserves_cvss_data(tmp_path):
    paths = write_reports(sample_data(), str(tmp_path), ["json"])
    report = json.loads(open(paths[0], encoding="utf-8").read())
    first = report["cve"]["nvd"]["items"][0]
    assert first["cvss_score"] == 9.8
    assert first["cvss_severity"] == "CRITICAL"


def test_existing_reports_are_not_overwritten(tmp_path):
    first = write_reports(sample_data(), str(tmp_path), ["json", "html"])
    second = write_reports(sample_data(), str(tmp_path), ["json", "html"])
    assert set(first).isdisjoint(set(second))
    assert all(path.endswith("_01.json") or path.endswith("_01.html") for path in second)


def test_ipv6_target_filename_is_sanitized(tmp_path):
    data = sample_data()
    data["target"] = "2001:db8::10"
    paths = write_reports(data, str(tmp_path), ["json"])
    assert "2001_db8_10" in paths[0]


def test_html_contains_cvss_colors(tmp_path):
    paths = write_reports(sample_data(), str(tmp_path), ["html"])
    content = open(paths[0], encoding="utf-8").read()
    assert "#8B0000" in content
    assert "#FF1744" in content
    assert "#FF9800" in content
    assert "#FFC107" in content


def test_report_renders_banner_version_and_applicability(tmp_path):
    data = sample_data()
    data["banner_assessment"] = {"software": "OpenSSH_9.2p1", "product": "OpenSSH", "upstream_version": "9.2p1", "vendor_hint": "Debian", "os_family_hint": "Debian-family"}
    data["cve"]["nvd"]["items"] = [{"id": "CVE-2026-12345", "description": "Example", "cvss_version": "3.1", "cvss_score": 8.8, "cvss_severity": "HIGH", "applicability": "POTENTIAL", "applicability_rationale": "Vendor backport status unknown.", "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2026-12345"}]
    output = render_console(data)
    assert "Upstream version      : 9.2p1" in output
    assert "[POTENTIAL]" in output
    assert "Vendor backport status unknown." in output


def test_likely_not_affected_is_excluded_from_console_details():
    data = sample_data()
    data["cve"]["nvd"]["items"] = [
        {
            "id": "CVE-2026-20001",
            "description": "Not applicable vulnerability",
            "applicability": "LIKELY_NOT_AFFECTED",
        },
        {
            "id": "CVE-2026-20002",
            "description": "Potential vulnerability",
            "applicability": "POTENTIAL",
        },
    ]
    data["cve"]["nvd"]["applicability_counts"] = {
        "LIKELY_NOT_AFFECTED": 1,
        "POTENTIAL": 1,
    }

    output = render_console(data)

    assert "LIKELY_NOT_AFFECTED" in output
    assert "CVE-2026-20001" not in output
    assert "CVE-2026-20002" in output
    assert "[POTENTIAL]" in output


def test_likely_not_affected_is_excluded_from_html_details(tmp_path):
    from sshsa.report import _render_html

    data = sample_data()
    data["cve"]["nvd"]["items"] = [
        {
            "id": "CVE-2026-20001",
            "description": "Not applicable vulnerability",
            "applicability": "LIKELY_NOT_AFFECTED",
        },
    ]
    data["cve"]["nvd"]["applicability_counts"] = {
        "LIKELY_NOT_AFFECTED": 1,
    }

    output = _render_html(data)

    assert "LIKELY_NOT_AFFECTED" in output
    assert "CVE-2026-20001" not in output


def test_html_is_structured_and_includes_algorithm_rationale(tmp_path):
    from sshsa.report import _render_html
    data = sample_data()
    data["evaluation"]["findings"][0]["reason"] = "Hybrid KEX rationale"
    output = _render_html(data)
    assert "<table>" in output
    assert "<pre>" not in output
    assert "Hybrid KEX rationale" in output
    assert "Terrapin assessment" in output


def test_console_and_html_do_not_truncate_osv_advisories():
    from sshsa.report import _render_html
    data = sample_data()
    data["cve"]["vendor_advisories"] = {
        "source": "OSV/Debian",
        "package": "openssh-server",
        "package_version": "1:9.2p1-1",
        "items": [
            {"id": f"DEBIAN-CVE-2026-{i:05d}", "summary": f"Advisory {i}"}
            for i in range(1, 61)
        ],
    }
    console = render_console(data)
    html = _render_html(data)
    assert "DEBIAN-CVE-2026-00060" in console
    assert "DEBIAN-CVE-2026-00060" in html


def test_console_shows_all_classification_counts_including_zero():
    data = sample_data()
    data["evaluation"]["counts"] = {
        "RECOMMENDED": 4,
        "SECURE": 8,
        "WEAK": 7,
        "INSECURE": 28,
    }

    output = render_console(data)

    assert "RECOMMENDED   : 4" in output
    assert "SECURE        : 8" in output
    assert "WEAK          : 7" in output
    assert "INSECURE      : 28" in output
    assert "REVIEW        : 0" in output


def test_console_shows_all_cve_applicability_states_including_zero():
    data = sample_data()
    data["cve"]["nvd"]["applicability_counts"] = {
        "POTENTIAL": 20,
        "UNKNOWN": 50,
        "LIKELY_NOT_AFFECTED": 71,
    }

    output = render_console(data)

    assert "LIKELY_AFFECTED" in output
    assert f"{'LIKELY_AFFECTED':<25}: 0" in output
    assert f"{'POTENTIAL':<25}: 20" in output
    assert f"{'UNKNOWN':<25}: 50" in output
    assert f"{'LIKELY_NOT_AFFECTED':<25}: 71" in output
    assert f"{'VENDOR_FIXED_UNCONFIRMED':<25}: 0" in output


def test_html_shows_all_classification_counts_including_zero():
    from sshsa.report import _render_html

    data = sample_data()
    data["evaluation"]["counts"] = {
        "RECOMMENDED": 4,
        "SECURE": 8,
        "WEAK": 7,
        "INSECURE": 28,
    }

    output = _render_html(data)

    for classification, count in (
        ("RECOMMENDED", 4),
        ("SECURE", 8),
        ("WEAK", 7),
        ("INSECURE", 28),
        ("REVIEW", 0),
    ):
        assert f"<th>{classification}</th><td>{count}</td>" in output


def test_html_shows_all_cve_applicability_states_including_zero():
    from sshsa.report import _render_html

    data = sample_data()
    data["cve"]["nvd"]["applicability_counts"] = {
        "POTENTIAL": 20,
        "UNKNOWN": 50,
        "LIKELY_NOT_AFFECTED": 71,
    }

    output = _render_html(data)

    for state, count in (
        ("LIKELY_AFFECTED", 0),
        ("POTENTIAL", 20),
        ("UNKNOWN", 50),
        ("LIKELY_NOT_AFFECTED", 71),
        ("VENDOR_FIXED_UNCONFIRMED", 0),
    ):
        assert f"<th>{state}</th><td>{count}</td>" in output
