from sshsa.banner import parse_ssh_banner
from sshsa.cve import assess_cve_applicability, compare_versions, _version_in_cpe_range


def _cve(*matches):
    return {"configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def _match(criteria="cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", **kwargs):
    return {"vulnerable": True, "criteria": criteria, **kwargs}


def test_upstream_openssh_inside_affected_range_is_likely_affected():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve(_match(versionStartIncluding="8.0p1", versionEndExcluding="9.3p1"))
    result = assess_cve_applicability(cve, banner)
    assert result["applicability"] == "LIKELY_AFFECTED"


def test_distribution_hint_downgrades_positive_match_to_potential():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u1")
    cve = _cve(_match(versionStartIncluding="8.0p1", versionEndExcluding="9.3p1"))
    result = assess_cve_applicability(cve, banner)
    assert result["applicability"] == "POTENTIAL"
    assert result["package_version_verified"] is False
    assert "backported" in result["applicability_rationale"].lower()


def test_upstream_version_outside_range_is_likely_not_affected():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_10.3p1")
    cve = _cve(_match(versionStartIncluding="8.0p1", versionEndExcluding="9.3p1"))
    assert assess_cve_applicability(cve, banner)["applicability"] == "LIKELY_NOT_AFFECTED"


def test_product_mismatch_is_unknown_not_applicable():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve(_match(criteria="cpe:2.3:a:matt_johnston:dropbear:*:*:*:*:*:*:*:*"))
    result = assess_cve_applicability(cve, banner)
    assert result["applicability"] == "UNKNOWN"
    assert result["matched_cpe"] == []


def test_unbounded_or_unparseable_version_range_is_unknown():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve(_match(versionEndExcluding="not-a-version"))
    assert assess_cve_applicability(cve, banner)["applicability"] == "UNKNOWN"


def test_exact_cpe_version_match():
    assert _version_in_cpe_range(
        "9.2p1", _match(criteria="cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*")
    ) is True
    assert _version_in_cpe_range(
        "9.3p1", _match(criteria="cpe:2.3:a:openbsd:openssh:9.2p1:*:*:*:*:*:*:*")
    ) is False


def test_version_comparison_handles_openssh_patch_suffix():
    assert compare_versions("9.2p1", "9.2p2") == -1
    assert compare_versions("10.3p1", "9.9p9") == 1
    assert compare_versions("9.2.0", "9.2") == 0


def test_only_matching_product_cpe_is_used():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve(
        _match(criteria="cpe:2.3:a:matt_johnston:dropbear:*:*:*:*:*:*:*:*", versionStartIncluding="1.0"),
        _match(versionStartIncluding="9.0p1", versionEndExcluding="9.4p1"),
    )
    result = assess_cve_applicability(cve, banner)
    assert len(result["matched_cpe"]) == 1
    assert result["applicability"] == "LIKELY_AFFECTED"


def test_no_cpe_data_never_claims_vulnerability():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    assert assess_cve_applicability({}, banner)["applicability"] == "UNKNOWN"


def test_nvd_query_excludes_generic_keyword_hits(monkeypatch):
    import sshsa.cve as cve_module
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    affected = {"cve": {"id": "CVE-2025-11111", "descriptions": [{"lang": "en", "value": "OpenSSH test issue"}], "metrics": {}, "configurations": [{"nodes": [{"cpeMatch": [_match(versionStartIncluding="9.0p1", versionEndExcluding="9.4p1")]}]}]}}
    unrelated = {"cve": {"id": "CVE-2025-22222", "descriptions": [{"lang": "en", "value": "Keyword-only unrelated issue"}], "metrics": {}, "configurations": []}}
    monkeypatch.setattr(cve_module, "_http_json", lambda *a, **k: {"vulnerabilities": [affected, unrelated]})
    result = cve_module.query_nvd("OpenSSH", 20, banner)
    assert [item["id"] for item in result["items"]] == ["CVE-2025-11111"]
    assert result["items"][0]["applicability"] == "LIKELY_AFFECTED"
    assert result["unmatched_keyword_candidates"] == 1


def test_collect_cve_data_uses_banner_product_and_skips_unknown_product(monkeypatch):
    import sshsa.cve as cve_module
    calls = []
    monkeypatch.setattr(cve_module, "query_nvd", lambda keyword, limit=20, banner_info=None: calls.append(keyword) or {"items": [], "error": None})
    result = cve_module.collect_cve_data("SSH", banner="SSH-2.0-OpenSSH_10.3p1")
    assert calls == ["OpenSSH"]
    assert result["banner_assessment"]["upstream_version"] == "10.3p1"

    calls.clear()
    result = cve_module.collect_cve_data("SSH", banner="SSH-2.0-CustomServer_1.0")
    assert calls == []
    assert result["nvd"]["items"] == []
    assert "skipped" in result["nvd"]["note"].lower()


def test_and_configuration_requires_more_than_banner_context():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = {"configurations": [{"operator": "AND", "nodes": [{"cpeMatch": [_match(versionStartIncluding="9.0p1", versionEndExcluding="9.4p1")]}, {"cpeMatch": [{"vulnerable": False, "criteria": "cpe:2.3:o:debian:debian_linux:12:*:*:*:*:*:*:*"}]}]}]}
    assert assess_cve_applicability(cve, banner)["applicability"] == "POTENTIAL"


def test_non_vulnerable_cpe_is_not_counted_as_affected_product():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve({"vulnerable": False, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*"})
    result = assess_cve_applicability(cve, banner)
    assert result["applicability"] == "UNKNOWN"
    assert result["matched_cpe"] == []


def test_cpe_not_applicable_version_marker_is_unknown():
    banner = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1")
    cve = _cve(_match(criteria="cpe:2.3:a:openbsd:openssh:-:*:*:*:*:*:*:*"))
    assert assess_cve_applicability(cve, banner)["applicability"] == "UNKNOWN"
