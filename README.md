<<<<<<< HEAD
# SSH Security Auditor

Standalone Python 3 CLI for unauthenticated SSH identification, initial KEXINIT enumeration, conservative cryptographic/PQC posture assessment, and vulnerability-data enrichment. **It does not use Nmap, NSE, Lua, or external SSH scanning binaries.**

> Status: experimental 0.2.0. This is not a certified security scanner and must not be represented as a military-grade certification.

## What is new in 0.2.0

- Predicts RFC 4253 algorithm selections from the server's advertised KEXINIT and this tool's client offer. The prediction is explicitly **not** proof of a completed key exchange.
- Optional unauthenticated SSH transport handshake through Paramiko (`--verify-handshake`) to collect the server host key, SHA-256 fingerprint, and negotiated cipher/MAC/compression/KEX metadata exposed by the installed Paramiko version. If Paramiko supports recognized hybrid PQC KEX algorithms, the auditor moves them to the front of its client preference list for this test.
- Evaluates client-to-server and server-to-client encryption and MAC lists separately.
- Tightens validation of the SSH_MSG_KEXINIT trailing fields.

## Scope

- Reads the SSH identification banner and server's initial plaintext `SSH_MSG_KEXINIT` directly over Python sockets.
- Enumerates KEX, server host-key algorithm names, encryption, MAC, compression and language lists.
- Applies a transparent local policy: `RECOMENDADO`, `SEGURO`, `DÉBIL`, `INSEGURO`, and `REVISAR`.
- Identifies advertised hybrid PQC KEX names including ML-KEM-768/X25519 and SNTRUP761/X25519.
- Optional NVD keyword enrichment; optional OSV package-version lookup for Debian/Ubuntu when the operator supplies exact installed package metadata.
- Writes JSON and HTML reports.

## Important limitations

- Initial KEXINIT enumeration is unauthenticated and does not complete key exchange.
- Negotiation prediction follows the client's preference order over the advertised intersection. It is a prediction only; use `--verify-handshake` for a completed handshake.
- `--verify-handshake` is optional and uses Paramiko. Paramiko and its cryptographic backend must support a server's selected algorithms. If a server offers PQC but Paramiko does not support those algorithms, the completed handshake may use a classical algorithm or fail. The report must be interpreted accordingly.
- A host-key fingerprint collected during the optional handshake is **not validated against `known_hosts`**. It is an observed fingerprint, not proof of server identity. Compare it through a trusted channel.
- The optional handshake does not authenticate a user and sends no password or private key.
- Host-key fingerprints and actual negotiated algorithms are available only when the optional handshake completes successfully. If the installed Paramiko version does not expose the negotiated KEX name, the report leaves it unknown rather than guessing.
- SSH protocol 1 detection is limited to legacy protocol identification banners; modern SSH servers generally disable SSHv1.
- A remote SSH banner is not reliable evidence of the installed distribution package version. Debian/Ubuntu frequently backport fixes.
- NVD keyword results are candidate references, not vulnerability verdicts. OSV results are meaningful only when exact package ecosystem/name/version are supplied. Direct vendor feed ingestion (Debian Security Tracker, Ubuntu USN/OVAL, Red Hat CSAF/errata) is not yet implemented.
- The term “military grade” is not a recognized certification issued here. `military_grade.awarded` is always false. The tool reports technical posture observations, not certification.

## Requirements

- Python 3.10+
- Network access to the authorized SSH target
- Optional Internet access for NVD / OSV enrichment
- No Nmap required
- Optional: Paramiko for completed unauthenticated handshake and host-key collection

## Install

```bash
git clone https://github.com/YOUR-ORG/ssh-security-auditor.git
cd ssh-security-auditor
python3 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

To enable actual handshake and host-key collection:

```bash
python -m pip install -e '.[handshake]'
```

For development and tests:

```bash
python -m pip install -e '.[dev]'
```

## Usage

Only scan systems for which you have explicit authorization.

```bash
# Banner + KEXINIT enumeration + local assessment + NVD enrichment
ssh-security-auditor --target 192.0.2.10

# Include an actual unauthenticated transport handshake (Paramiko required)
ssh-security-auditor --target server.example.org --verify-handshake --format all

# Non-standard SSH port
ssh-security-auditor --target 192.0.2.10 --port 2222 --format all

# Offline/local algorithm assessment without NVD requests
ssh-security-auditor --target 192.0.2.10 --no-cve
```

For package-aware OSV advisory enrichment, supply verified local package metadata (not a guessed SSH banner version):

```bash
ssh-security-auditor --target 192.0.2.10 \
  --package openssh-server --ecosystem Debian --package-version '1:9.2p1-2+deb12uX'
```

The package name and version above are examples only; use exact package metadata from the target package manager, obtained through an authorized administrative channel.

## Output

`--format all` writes `<prefix>.json` and `<prefix>.html`. The console output is always printed. Use `--output path/report-name` to choose the output prefix.

## Security model

- No `shell=True`, subprocess, Nmap, NSE or Lua execution.
- No credentials, password attempts, remote commands, port sweeps, brute force or DoS functions.
- Bounded identification-line length, SSH packet size, socket timeout and vulnerability-provider response size.
- NVD/OSV data are treated as untrusted external input and are never executed.
- Optional Paramiko handshake completes only the unauthenticated SSH transport negotiation; it does not authenticate a user.

## Development and tests

```bash
python -m pip install -e '.[dev]'
python -m compileall -q sshsa tests
python -m pytest -q
```

## Policy

The included policy is a starting point, not a universal standard. Review and version policy changes. An algorithm's classification depends on its role and parameters. PQC KEX advertisement is not the same as negotiated PQC, and classical host-key signatures remain vulnerable to future quantum attacks. The tool never awards a military certification.

## Data sources

- NVD CVE API: https://nvd.nist.gov/developers/vulnerabilities
- OSV API: https://osv.dev/docs/
- NIST FIPS 203 (ML-KEM): https://csrc.nist.gov/pubs/fips/203/final
- SSH protocol: RFC 4253, https://www.rfc-editor.org/rfc/rfc4253
- Paramiko: https://www.paramiko.org/

## License

MIT. See `LICENSE`.
=======
# SSHSecurity-r4y0h4ck-auditor
Independent Python 3 SSH security auditor.  Analyzes SSH cryptographic algorithms, hybrid post-quantum key exchange (PQC), host keys, protocol security and known CVEs. CLI and JSON/HTML reporting.
>>>>>>> origin/main
