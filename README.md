# SSHSecurity-r4y0h4ck-auditor

Independent Python 3 SSH security auditor. It analyzes SSH cryptographic algorithms, hybrid post-quantum key exchange (PQC), host-key identity signals, SSH protocol behavior, and version-scoped CVE references. It provides CLI, JSON, and HTML reports.

> **Status:** experimental 0.2.0. This project is not a certified security scanner and does not issue military-grade or compliance certifications.

## Capabilities

- Reads the SSH identification banner and initial plaintext `SSH_MSG_KEXINIT` without Nmap, NSE, Lua, or external SSH scanning binaries.
- Enumerates KEX, server host-key algorithm names, encryption, MAC, compression, and language lists.
- Applies the local policy classifications `RECOMENDADO`, `SEGURO`, `DÉBIL`, `INSEGURO`, and `REVISAR`.
- Identifies supported hybrid PQC KEX names, including ML-KEM-768/X25519 and SNTRUP761/X25519.
- Predicts RFC 4253 algorithm selection using the auditor's client preference order. A prediction is not proof of a completed key exchange.
- Optionally completes an unauthenticated transport handshake with Paramiko to observe negotiated algorithms, server host key size, and SHA-256 fingerprint.
- Parses supported SSH software banners (OpenSSH, Dropbear, and libssh) and compares upstream versions against NVD CPE affected-version ranges.
- Optionally queries OSV when the operator supplies the exact package name, ecosystem, and installed package version.
- Writes JSON and HTML reports.

## CVE applicability model

NVD keyword search is used only to retrieve candidate records. A candidate is included in the target-specific results only when its NVD CPE data identifies the detected product and provides a product CPE match. Its upstream version is then evaluated against the available exact CPE version or version bounds.

Possible states:

- `LIKELY_AFFECTED`: the upstream banner version falls inside a matching NVD affected range and no vendor hint was identified.
- `POTENTIAL`: the upstream version falls inside an affected range, but the banner also contains a vendor/distribution hint. Vendor backports and package revisions cannot be verified remotely.
- `LIKELY_NOT_AFFECTED`: the upstream version falls outside the matching NVD affected range. Vendor packaging may still differ.
- `UNKNOWN`: NVD does not provide a matching product CPE or its version bounds cannot be evaluated.
- `VENDOR_FIXED_UNCONFIRMED`: reserved for future vendor-advisory evidence; it is not inferred from a generic banner.

The parser never treats a banner comment such as `Debian-4` as an exact Debian package version. It does not infer Kali merely because a banner contains a generic Debian marker. The banner can suggest a vendor family, but it cannot prove the exact distribution release, package revision, build options, or whether a security backport is installed.

CVSS severity describes the severity of a CVE; it does not prove that the audited host is affected or exploitable. Algorithm weaknesses are evaluated separately and do not automatically imply a CVE.

## Important limitations

- Initial KEXINIT enumeration is unauthenticated and does not complete key exchange.
- Negotiation prediction is based on the auditor's configured client offer; use `--verify-handshake` to attempt a completed unauthenticated handshake.
- A host-key fingerprint is observed, not trusted. It is not validated against `known_hosts` or an independently trusted fingerprint.
- Host-key size and actual negotiated algorithms are available only when the optional handshake completes and the installed Paramiko version exposes the metadata.
- PQC KEX advertisement is not proof of PQC negotiation. Hybrid KEX does not make classical host-key signatures post-quantum.
- NVD CPE ranges are upstream product evidence, not distribution security advisories. Debian, Ubuntu, Kali, and other vendors may backport fixes without changing the upstream version shown in the banner.
- Direct ingestion of Debian Security Tracker, Ubuntu USN/OVAL, Red Hat CSAF/errata, and other vendor advisory feeds is not yet implemented.
- OSV results are queried only for exact package coordinates supplied by the operator; a remote SSH banner is not used as an OSV package version.
- The term “military grade” is not a certification issued by this tool. `military_grade.awarded` remains false.

## Requirements

- Python 3.10+
- Network access to the authorized SSH target
- Optional Internet access for NVD/OSV enrichment
- Optional Paramiko for completed unauthenticated handshake and host-key collection
- No Nmap required

## Install

```bash
git clone https://github.com/R4Y0H4CK/SSHSecurity-r4y0h4ck-auditor.git
cd SSHSecurity-r4y0h4ck-auditor
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

Optional dependencies:

```bash
python -m pip install -e '.[handshake]'
python -m pip install -e '.[dev]'
```

## Usage

Only scan systems for which you have explicit authorization.

```bash
# Banner + KEXINIT enumeration + local assessment + NVD version applicability
ssh-security-auditor --target 192.0.2.10

# Include a completed unauthenticated SSH transport handshake
ssh-security-auditor --target server.example.org --verify-handshake --format all

# Non-standard SSH port
ssh-security-auditor --target 192.0.2.10 --port 2222 --format all

# Offline/local algorithm assessment without NVD requests
ssh-security-auditor --target 192.0.2.10 --no-cve
```

For exact-package OSV enrichment, supply verified package metadata obtained through an authorized administrative channel (not guessed from the SSH banner):

```bash
ssh-security-auditor --target 192.0.2.10 \
  --package openssh-server --ecosystem Debian --package-version '1:9.2p1-2+deb12uX'
```

The package/version above is an example only.

## Output

`--format all` writes timestamped `<prefix>.json` and `<prefix>.html` files. Console output is always printed. Use `--output path/to/directory` to choose the report directory.

## Security model

- No `shell=True`, subprocess, Nmap, NSE, or Lua execution.
- No credentials, password attempts, remote commands, port sweeps, brute force, or DoS functions.
- Bounded identification-line length, SSH packet size, socket timeout, and vulnerability-provider response size.
- NVD/OSV data are treated as untrusted external input and are never executed.
- Optional Paramiko handshake completes only the unauthenticated SSH transport negotiation; it does not authenticate a user.

## Development and tests

```bash
python -m pip install -e '.[dev]'
python -m compileall -q sshsa tests
python -m pytest -q
```

## Data sources

- NVD CVE API: https://nvd.nist.gov/developers/vulnerabilities
- NVD CPE applicability: https://nvd.nist.gov/products/cpe
- OSV API: https://osv.dev/docs/
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- SSH protocol: RFC 4253, https://www.rfc-editor.org/rfc/rfc4253
- Paramiko: https://www.paramiko.org/

## License

MIT. See `LICENSE`.
