from __future__ import annotations

import argparse
import math
import re
import sys
from datetime import datetime, timezone
from typing import Sequence

from . import __version__
from .banner import parse_ssh_banner
from .sshprobe import probe_ssh, SSHProbeError
from .handshake import verify_handshake, HandshakeError
from .policy import evaluate, classify_rsa_dh_modulus_bits
from .cve import collect_cve_data
from .report import render_console, write_reports, supports_color
from .i18n import (
    DEFAULT_LANGUAGE,
    SUPPORTED_LANGUAGES,
    normalize_language,
    translate,
)


def _tr(key: str, language: str = DEFAULT_LANGUAGE, **values: object) -> str:
    """Translate a CLI presentation string."""
    return translate(key, language, **values)


def _valid_target(
    value: str,
    language: str = DEFAULT_LANGUAGE,
) -> str:
    """Validate an SSH target without changing the accepted target syntax."""
    if not value or len(value) > 253 or any(c.isspace() for c in value):
        raise argparse.ArgumentTypeError(_tr("invalid_target", language))
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", value):
        raise argparse.ArgumentTypeError(_tr("unsupported_target", language))
    return value


def _detect_language(argv: Sequence[str] | None = None) -> str:
    """
    Read --lang before building the full parser.

    This allows argparse help and option descriptions to be displayed in the
    selected language, including invocations such as --lang es --help.
    """
    language_parser = argparse.ArgumentParser(add_help=False)
    language_parser.add_argument(
        "--lang",
        choices=SUPPORTED_LANGUAGES,
        default=DEFAULT_LANGUAGE,
    )
    parsed, _unknown = language_parser.parse_known_args(argv)
    return normalize_language(parsed.lang)


def build_parser(language: str = DEFAULT_LANGUAGE) -> argparse.ArgumentParser:
    """Build the CLI parser with help text in the selected language."""
    language = normalize_language(language)
    parser = argparse.ArgumentParser(
        description=_tr("description", language),
    )
    parser.add_argument(
        "--lang",
        choices=SUPPORTED_LANGUAGES,
        default=language,
        help=_tr("lang_help", language),
    )
    parser.add_argument(
        "--target",
        required=True,
        type=lambda value: _valid_target(value, language),
        help=_tr("target_help", language),
    )
    parser.add_argument(
        "--port",
        type=int,
        default=22,
        help=_tr("port_help", language),
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help=_tr("timeout_help", language),
    )
    parser.add_argument(
        "--output",
        default="report",
        help=_tr("output_help", language),
    )
    parser.add_argument(
        "--format",
        choices=["json", "html", "all"],
        default="all",
        help=_tr("format_help", language),
    )
    parser.add_argument(
        "--no-cve",
        action="store_true",
        help=_tr("no_cve_help", language),
    )
    parser.add_argument(
        "--verify-handshake",
        action="store_true",
        help=_tr("handshake_help", language),
    )
    parser.add_argument(
        "--package",
        help=_tr("package_help", language),
    )
    parser.add_argument(
        "--ecosystem",
        choices=["Debian", "Ubuntu"],
        help=_tr("ecosystem_help", language),
    )
    parser.add_argument(
        "--package-version",
        help=_tr("package_version_help", language),
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """
    Run an SSH posture assessment.

    The audit flow and report data structure are intentionally preserved.
    Language selection affects presentation only; technical values and JSON
    field names remain canonical.
    """
    selected_language = _detect_language(argv)
    args = build_parser(selected_language).parse_args(argv)
    args.lang = normalize_language(args.lang)

    if not 1 <= args.port <= 65535:
        print(_tr("invalid_port", args.lang), file=sys.stderr)
        return 2
    if not math.isfinite(args.timeout) or not 0.5 <= args.timeout <= 60:
        print(_tr("invalid_timeout", args.lang), file=sys.stderr)
        return 2
    if any([args.package, args.ecosystem, args.package_version]) and not all(
        [args.package, args.ecosystem, args.package_version]
    ):
        print(_tr("package_group_required", args.lang), file=sys.stderr)
        return 2

    print(
        f"SSH Security Auditor {__version__} — "
        f"{_tr('authorized_only', args.lang)}"
    )
    try:
        probe = probe_ssh(args.target, args.port, args.timeout)
    except (OSError, SSHProbeError) as exc:
        print(
            f"{_tr('probe_failed', args.lang)}: {exc}",
            file=sys.stderr,
        )
        return 1

    banner_info = parse_ssh_banner(probe.get("banner"))
    evaluation = evaluate(probe.get("algorithms", {}))
    handshake = None
    handshake_error = None

    if args.verify_handshake:
        try:
            handshake = verify_handshake(
                args.target,
                args.port,
                max(args.timeout, 8.0),
            )
            negotiated = handshake.get("negotiated", {})
            negotiated_kex = negotiated.get("kex")
            if negotiated_kex:
                evaluation["pqc"]["negotiation_verified"] = bool(
                    handshake.get("completed")
                )
                evaluation["pqc"]["negotiated_kex"] = negotiated_kex
                evaluation["pqc"]["hybrid_kex_negotiated"] = negotiated_kex in {
                    "mlkem768x25519-sha256",
                    "sntrup761x25519-sha512",
                    "sntrup761x25519-sha512@openssh.com",
                }
            else:
                evaluation["pqc"]["negotiation_verified"] = False
                evaluation["pqc"]["negotiation_note"] = (
                    "Handshake completed, but installed Paramiko did not "
                    "expose the negotiated KEX name."
                )
            evaluation["host_key"] = handshake.get("host_key")
            observed_host_key = handshake.get("host_key") or {}
            observed_algorithm = str(
                observed_host_key.get("algorithm") or ""
            ).lower()
            if (
                observed_algorithm.startswith("ssh-rsa")
                or observed_algorithm.startswith("rsa-")
            ):
                size_class, size_reason = classify_rsa_dh_modulus_bits(
                    observed_host_key.get("bits")
                )
                observed_host_key["modulus_size_assessment"] = {
                    "classification": size_class,
                    "bits": observed_host_key.get("bits"),
                    "reason": size_reason,
                    "scope": (
                        "Observed RSA host public key; identity trust "
                        "remains unvalidated."
                    ),
                }
        except HandshakeError as exc:
            handshake_error = str(exc)

    if args.no_cve:
        cve = {
            "nvd": {
                "items": [],
                "error": "Skipped by user",
                "matched_product_records": 0,
                "applicability_counts": {},
            },
            "vendor_advisories": None,
            "banner_assessment": banner_info,
            "important_limitation": (
                "CVE enrichment was disabled by the operator."
            ),
        }
    else:
        cve = collect_cve_data(
            banner_info.get("product") or "SSH",
            args.package,
            args.ecosystem,
            args.package_version,
            banner=banner_info,
        )

    data = {
        "tool": "SSH Security Auditor",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": args.target,
        "port": args.port,
        "banner": probe.get("banner"),
        "banner_assessment": banner_info,
        "pre_banner": probe.get("pre_banner", []),
        "protocol_v1_or_legacy": probe.get("protocol_v1_or_legacy", False),
        "probe_note": probe.get("probe_note"),
        "elapsed_seconds": probe.get("elapsed_seconds"),
        "algorithms": probe.get("algorithms", {}),
        "negotiation_prediction": probe.get("negotiation_prediction"),
        "handshake_verification": handshake,
        "handshake_error": handshake_error,
        "evaluation": evaluation,
        "cve": cve,
        "scope_limitations": [
            (
                "No Nmap, NSE, SSH authentication, command execution, "
                "brute force, or denial-of-service tests are used."
            ),
            (
                "The probe reads the SSH identification string and initial "
                "plaintext KEXINIT only."
            ),
            (
                "Negotiated algorithms are not verified because the base "
                "probe does not complete key exchange."
            ),
            (
                "CVE applicability is estimated from the banner's upstream "
                "version and recursive NVD CPE conditions; vendor backports "
                "and exact package revisions cannot be verified remotely."
            ),
            (
                "Terrapin assessment is based on advertised KEXINIT "
                "cipher/MAC/strict-KEX capabilities; it does not prove "
                "negotiated exposure or exploitability."
            ),
            (
                "Compression algorithms are assessed independently in both "
                "transport directions; an offered safe option does not "
                "neutralize other weak/insecure offers."
            ),
            (
                "RSA/DH modulus-size thresholds are applied only where a raw "
                "modulus size is known; EC/EdDSA key lengths are not compared "
                "directly to RSA/DH bit thresholds."
            ),
            (
                "NVD CPE matches are not proof of vulnerability, "
                "exploitability, or absence of vendor patches."
            ),
            "No military certification or formal compliance attestation is issued.",
        ] + (
            [
                (
                    "Host-key fingerprints and negotiated algorithms are "
                    "collected only to the extent exposed by the completed "
                    "handshake and installed SSH library."
                )
            ]
            if handshake and handshake.get("completed")
            else [
                (
                    "Host-key fingerprints and negotiated algorithms are "
                    "not verified because a completed handshake was not "
                    "obtained."
                )
            ]
        ),
    }

    print(
        render_console(
            data,
            color=supports_color(),
            language=args.lang,
        )
    )
    formats = ["json", "html"] if args.format == "all" else [args.format]
    for path in write_reports(
        data,
        args.output,
        formats,
        language=args.lang,
    ):
        print(f"{_tr('report_written', args.lang)}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
