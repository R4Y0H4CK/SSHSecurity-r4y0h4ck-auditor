# SSHSecurity-r4y0h4ck-auditor

**Remote SSH Cryptographic Security & Post-Quantum Readiness Auditor**



<p align="center">
  <img src="docs/images/project-banner.png"
       alt="SSHSecurity-r4y0h4ck-auditor - SSH Cryptographic Security"
       width="100%">
</p>

SSHSecurity-r4y0h4ck-auditor is an independent Python command-line tool for remotely assessing SSH server security posture. It examines SSH protocol capabilities, cryptographic algorithms, key-exchange configuration, host-key algorithms, compression, and post-quantum cryptographic readiness.

It also provides CVE intelligence based on detected software information and publicly available vulnerability data, with explicit applicability states and assessment limitations.

The tool performs its initial assessment without Nmap, NSE scripts, SSH credentials, or remote command execution.

## Version

**Current release: 0.3.0**

## Key Features

### Remote SSH discovery

- Retrieves and parses the SSH identification banner.
- Handles SSH pre-banner messages.
- Performs initial SSH protocol identification and KEXINIT enumeration.
- Supports non-standard SSH ports.
- Does not require Nmap, NSE, or external SSH scanning binaries.

### Cryptographic assessment

- Enumerates key-exchange (KEX) algorithms.
- Identifies server host-key algorithm names.
- Evaluates encryption algorithms and MACs.
- Assesses compression algorithms independently in both traffic directions.
- Classifies findings using five internal security levels:
  - `RECOMMENDED`
  - `SECURE`
  - `WEAK`
  - `INSECURE`
  - `REVIEW`
- Provides explanations and security recommendations for identified algorithms.

### Post-quantum readiness

- Identifies supported hybrid post-quantum key-exchange algorithms.
- Recognizes ML-KEM/X25519 and SNTRUP761/X25519 families.
- Distinguishes advertised PQC capabilities from algorithms actually negotiated.
- Reports classical cryptographic exposure separately from PQC readiness.

### SSH protocol security

- Evaluates Terrapin-relevant advertised cipher and MAC combinations.
- Identifies Strict KEX extension markers.
- Reports potential protocol-level weaknesses without claiming exploitability from enumeration alone.
- Predicts algorithm selection according to the auditor's configured client preferences.

### Optional handshake verification

With the optional Paramiko dependency, the auditor can attempt a completed unauthenticated SSH transport handshake to collect additional information, including:

- Negotiated algorithms, when exposed by the SSH library.
- Server host-key information.
- Host-key size, when available.
- SHA-256 host-key fingerprint.

This operation does not authenticate a user or execute remote commands.

### CVE intelligence

- Retrieves vulnerability records from the NVD.
- Evaluates applicable product and version information using available CPE configurations.
- Supports recursive NVD configuration evaluation, including logical AND/OR conditions.
- Distinguishes likely affected, potentially affected, likely not affected, and unknown results.
- Supports optional OSV enrichment when exact package coordinates and version information are supplied.

CVE severity and CVE applicability are evaluated separately. A CVSS score does not prove that a remote host is affected or exploitable.

### Reporting

- Human-readable console output.
- Structured JSON reports.
- Standalone HTML reports.
- Timestamped report filenames.
- Separate algorithm findings, applicability information, and assessment limitations.

### Internationalization

The command-line interface and generated reports support:

- English (`en`) - default language.
- Spanish (`es`) - optional language selection.
- Portuguese (pt) - optional language selection.

Technical identifiers, algorithm names, CVE identifiers, and internal classification values remain consistent across languages.

## Requirements

- Python 3.10 or newer.
- Network connectivity to the authorized SSH target.
- Internet access for online NVD/OSV enrichment.
- Optional Paramiko dependency for completed SSH handshake verification.

Nmap is not required.

## Installation

Clone the repository:

```bash
git clone https://github.com/R4Y0H4CK/SSHSecurity-r4y0h4ck-auditor.git
cd SSHSecurity-r4y0h4ck-auditor
```

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Upgrade pip and install the project:

```bash
python -m pip install --upgrade pip
python -m pip install -e .
```

### Optional dependencies

For completed SSH handshake verification:

```bash
python -m pip install -e '.[handshake]'
```

For development and testing:

```bash
python -m pip install -e '.[dev]'
```

## Usage

Only assess systems for which you have explicit authorization.

### Basic remote assessment

```bash
ssh-security-auditor --target 192.0.2.10
```

### Specify a custom SSH port

```bash
ssh-security-auditor --target 192.0.2.10 --port 2222
```

### Generate JSON and HTML reports

```bash
ssh-security-auditor --target 192.0.2.10 --format all
```

### Verify the SSH handshake

```bash
ssh-security-auditor --target server.example.org --verify-handshake
```

### Skip online CVE enrichment

```bash
ssh-security-auditor --target 192.0.2.10 --no-cve
```

### Select the report language

English:

```bash
ssh-security-auditor --target 192.0.2.10 --lang en
```

Spanish:

```bash
ssh-security-auditor --target 192.0.2.10 --lang es
```
Portuguese:

```bash
ssh-security-auditor --target 192.0.2.10 --lang pt
```

### Customize the connection timeout

```bash
ssh-security-auditor --target 192.0.2.10 --timeout 10
```

### Specify an output directory

```bash
ssh-security-auditor --target 192.0.2.10 --output reports/
```

### Optional OSV package enrichment

When exact package information is available through an authorized administrative channel, it can be supplied explicitly:

```bash
ssh-security-auditor --target 192.0.2.10 \
  --package openssh-server \
  --ecosystem Debian \
  --package-version '1:10.3p1-4'
```

The package version must represent verified package metadata. It must not be inferred from the SSH banner.

Consult the command help for all available options:

```bash
ssh-security-auditor --help
```
## Screenshots

### Console assessment

![Console assessment](docs/images/terminal-scan.png)

### HTML security report

![HTML report1](docs/images/html-report-ssh-ssecurity-auditor.png)

![HTML report2](docs/images/html-report-ssh-ssecurity-auditor-2.png)

## CVE Applicability and Detection Limitations

Remote SSH assessments normally do not have access to the target operating system's installed packages, security update history, or vendor-specific patch state.

For this reason, the auditor uses the SSH banner and available vulnerability database information as remote evidence.

The following applicability states are used:

| State                 | Meaning                                                                                                     |
| --------------------- | ----------------------------------------------------------------------------------------------------------- |
| `LIKELY_AFFECTED`     | The detected upstream version falls within a matching affected range, without an identified vendor hint.    |
| `POTENTIAL`           | Version evidence suggests applicability, but vendor packaging or backported fixes cannot be verified.       |
| `LIKELY_NOT_AFFECTED` | The detected upstream version falls outside the matching affected range.                                    |
| `UNKNOWN`             | Product identification, CPE information, or version conditions are insufficient to determine applicability. |

Important considerations:

- SSH banners can be modified, masked, or inaccurate.
- Vendor distributions may backport security fixes without changing the upstream version.
- A vendor identifier in a banner does not establish the exact operating-system release or installed package version.
- NVD CPE information describes product applicability; it does not replace vendor security advisories.
- CVSS severity indicates vulnerability severity, not proof of remote exploitability.
- Weak cryptographic algorithms are reported independently and do not automatically imply a CVE.

The assessment should therefore be interpreted as a remote security posture evaluation, not as a definitive verification of the target's installed software or patch state.

## Security Model and Scope

The initial assessment is designed to be non-authenticated and minimally intrusive.

The tool does not perform:

- SSH password or credential attempts.
- Brute-force attacks.
- Remote command execution.
- Privilege escalation.
- Port scanning or network discovery.
- Denial-of-service testing.
- Nmap or NSE execution.

The initial probe reads the SSH identification string and the server's initial plaintext KEXINIT message.

Optional handshake verification completes the unauthenticated SSH transport negotiation but does not authenticate a user.

The tool applies bounded input and network handling, including identification-line limits, SSH packet-size limits, socket timeouts, and response-size limits for vulnerability providers.

## Project Structure

```text
SSHSecurity-r4y0h4ck-auditor/
├── docs/
│   └── images/
│       ├── project-banner.png
│       ├── terminal-scan.png
│       ├── html-report-ssh-ssecurity-auditor.png
│       └── html-report-ssh-ssecurity-auditor-2.png
├── sshsa/
│   ├── __init__.py
│   ├── cli.py
│   ├── sshprobe.py
│   ├── handshake.py
│   ├── banner.py
│   ├── policy.py
│   ├── algorithm_db.py
│   ├── cve.py
│   ├── report.py
│   └── i18n.py
├── tests/
│   ├── test_algorithm_db.py
│   ├── test_banner.py
│   ├── test_cve_applicability.py
│   ├── test_cve_cvss.py
│   ├── test_handshake.py
│   ├── test_i18n.py
│   ├── test_policy.py
│   ├── test_report_output.py
│   └── test_sshprobe.py
├── README.md
├── LICENSE
└── pyproject.toml
```

## Development and Testing

Install development dependencies:

```bash
python -m pip install -e '.[dev,handshake]'
```

Compile the source and tests:

```bash
python -m compileall -q sshsa tests
```

Run the test suite:

```bash
python -m pytest -q
```

Check whitespace and patch formatting:

```bash
git diff --check
```

## Data Sources and Technical References

- [NIST National Vulnerability Database (NVD)](https://nvd.nist.gov/)
- [NVD CPE Dictionary](https://nvd.nist.gov/products/cpe)
- [Open Source Vulnerabilities (OSV)](https://osv.dev/)
- [RFC 4253 — SSH Transport Layer Protocol](https://www.rfc-editor.org/rfc/rfc4253)
- [RFC 8308 — Extension Negotiation in SSH](https://www.rfc-editor.org/rfc/rfc8308)
- [NIST FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism](https://csrc.nist.gov/pubs/fips/203/final)
- [Paramiko Documentation](https://www.paramiko.org/)

## License

This project is distributed under the MIT License. See [LICENSE](LICENSE) for details.

## Responsible Use

This tool is intended for authorized security assessments, defensive security operations, research, and SSH configuration analysis.

Users are responsible for obtaining appropriate authorization before assessing any remote system.
