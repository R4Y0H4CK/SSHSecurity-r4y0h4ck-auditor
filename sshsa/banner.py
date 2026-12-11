"""Conservative SSH identification-banner parser.

A remote SSH identification string is evidence of the SSH implementation's
self-reported product/version, not proof of the installed OS package version.
Vendor comments are retained as hints and are never promoted to exact package
metadata.
"""
from __future__ import annotations

import re
from typing import Any


_PRODUCT_PATTERNS = (
    ("OpenSSH", re.compile(r"OpenSSH_for_Windows_(?P<version>[0-9][A-Za-z0-9._+-]*)", re.I)),
    ("OpenSSH", re.compile(r"OpenSSH[_-](?P<version>[0-9][A-Za-z0-9._+-]*)", re.I)),
    ("Dropbear", re.compile(r"dropbear[_-](?P<version>[0-9][A-Za-z0-9._+-]*)", re.I)),
    ("libssh", re.compile(r"libssh[_-](?P<version>[0-9][A-Za-z0-9._+-]*)", re.I)),
)

_VENDOR_HINTS = (
    ("Debian", ("debian",)),
    ("Ubuntu", ("ubuntu",)),
    ("Kali", ("kali",)),
    ("Red Hat", ("red hat", "rhel", "redhat")),
    ("CentOS", ("centos",)),
    ("Rocky Linux", ("rocky",)),
    ("AlmaLinux", ("alma",)),
    ("Amazon Linux", ("amzn", "amazon linux")),
    ("Alpine Linux", ("alpine",)),
    ("Microsoft Windows", ("windows", "microsoft")),
    ("FreeBSD", ("freebsd",)),
    ("OpenBSD", ("openbsd",)),
    ("Cisco", ("cisco",)),
    ("Fortinet", ("fortios", "fortinet")),
    ("Juniper", ("junos", "juniper")),
)


def _vendor_from_comment(comment: str, software: str = "") -> str | None:
    lowered = f"{software} {comment}".lower()
    matches = [name for name, hints in _VENDOR_HINTS if any(hint in lowered for hint in hints)]
    # A comment can contain multiple product/vendor strings. Do not choose
    # arbitrarily when more than one independent vendor hint is present.
    return matches[0] if len(matches) == 1 else None


def parse_ssh_banner(banner: Any) -> dict[str, Any]:
    """Parse SSH identification data without guessing package metadata."""
    raw = banner.strip() if isinstance(banner, str) else ""
    result: dict[str, Any] = {
        "raw_banner": raw or None,
        "protocol": None,
        "software": None,
        "product": None,
        "upstream_version": None,
        "vendor_comment": None,
        "vendor_hint": None,
        "os_family_hint": None,
        "package_version": None,
        "confidence": "NONE",
        "supported_for_nvd_matching": False,
        "limitations": [],
    }

    if not raw:
        result["limitations"].append("SSH banner unavailable; product and version cannot be identified.")
        return result

    # RFC 4253 identification: SSH-protoversion-softwareversion SP comments.
    match = re.match(r"^SSH-(?P<protocol>[0-9]+\.[0-9]+)-(?P<software>[^\s]+)(?:\s+(?P<comment>.*))?$", raw)
    if not match:
        result["limitations"].append("Banner does not match the SSH identification-string grammar.")
        return result

    result["protocol"] = match.group("protocol")
    software = match.group("software")
    comment = (match.group("comment") or "").strip()
    result["software"] = software
    result["vendor_comment"] = comment or None

    for product, pattern in _PRODUCT_PATTERNS:
        product_match = pattern.search(software)
        if product_match:
            result["product"] = product
            result["upstream_version"] = product_match.group("version")
            result["confidence"] = "HIGH"
            result["supported_for_nvd_matching"] = True
            break

    vendor = _vendor_from_comment(comment, software)
    result["vendor_hint"] = vendor
    result["os_family_hint"] = (
        "Debian-family" if vendor in {"Debian", "Ubuntu", "Kali"}
        else "Red-Hat-family" if vendor in {"Red Hat", "CentOS", "Rocky Linux", "AlmaLinux"}
        else "Windows" if vendor == "Microsoft Windows"
        else vendor
    ) if vendor else None

    if result["product"] is None:
        result["confidence"] = "LOW"
        result["limitations"].append(
            "SSH software token is not one of the explicitly supported product patterns; no product-specific CVE matching was attempted."
        )
    elif comment:
        result["limitations"].append(
            "Vendor comment is only a hint. It does not establish the distribution, installed package release, or applied backported fixes."
        )
    else:
        result["limitations"].append(
            "The banner identifies an upstream product/version only; it does not identify the installed OS package or vendor patches."
        )

    result["limitations"].append(
        "package_version remains unknown unless exact package metadata is supplied through an authorized administrative channel."
    )
    return result
