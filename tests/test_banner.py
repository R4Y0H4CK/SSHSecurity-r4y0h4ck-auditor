from sshsa.banner import parse_ssh_banner


def test_parse_openssh_upstream_version_and_debian_hint_without_package_guess():
    result = parse_ssh_banner("SSH-2.0-OpenSSH_10.3p1 Debian-4")
    assert result["product"] == "OpenSSH"
    assert result["upstream_version"] == "10.3p1"
    assert result["vendor_hint"] == "Debian"
    assert result["os_family_hint"] == "Debian-family"
    assert result["package_version"] is None


def test_does_not_infer_kali_from_generic_debian_comment():
    result = parse_ssh_banner("SSH-2.0-OpenSSH_10.3p1 Debian-4")
    assert result["vendor_hint"] == "Debian"
    assert result["vendor_hint"] != "Kali"


def test_parse_ubuntu_banner():
    result = parse_ssh_banner("SSH-2.0-OpenSSH_9.2p1 Ubuntu-2ubuntu2.10")
    assert result["product"] == "OpenSSH"
    assert result["upstream_version"] == "9.2p1"
    assert result["vendor_hint"] == "Ubuntu"


def test_parse_dropbear_and_libssh():
    assert parse_ssh_banner("SSH-2.0-dropbear_2024.86") ["product"] == "Dropbear"
    assert parse_ssh_banner("SSH-2.0-libssh_0.10.6") ["product"] == "libssh"


def test_unknown_software_is_not_forced_to_openssh():
    result = parse_ssh_banner("SSH-2.0-CustomSSH_5.2")
    assert result["product"] is None
    assert result["supported_for_nvd_matching"] is False


def test_invalid_or_missing_banner_is_safe():
    assert parse_ssh_banner(None)["confidence"] == "NONE"
    assert parse_ssh_banner("not-an-ssh-banner")["product"] is None
