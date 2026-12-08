# Security review — 0.2.0

Review date: 2026-12-07  
Scope: source-level review of repository code and automated tests in this environment. No live SSH integration test, independent third-party audit, fuzzing campaign, or external penetration test was performed.

## Verification performed

- `python -m compileall -q sshsa tests` — passed.
- `PYTHONPATH=. python -m pytest -q` — 10 tests passed, including a loopback TCP test of the SSH banner/KEXINIT exchange and a mocked test of PQC preference ordering in the optional handshake.
- `python -m sshsa.cli --help` — passed.
- Manual review of SSH packet framing, KEXINIT parser bounds, target validation, output escaping, HTTP response size limits, and absence of shell/subprocess execution.
- `pip wheel . --no-build-isolation --no-deps` — wheel build passed using the locally installed setuptools.
- Optional Paramiko handshake path was not integration-tested because Paramiko is not installed and package installation was unavailable in this environment. The missing-dependency path and PQC preference ordering are covered by unit tests; the latter uses a mock and is not a live Paramiko interoperability test.

## Findings and limitations

1. **Initial KEXINIT is not a completed key exchange.** The base probe enumerates server-advertised lists. The new algorithm intersection is a prediction using the auditor's client preference order; it is not proof that a real transport negotiated those algorithms.
2. **Optional handshake requires Paramiko.** `--verify-handshake` attempts a real unauthenticated SSH transport handshake. Compatibility and PQC support depend on Paramiko and its cryptographic backend. A failed handshake is not proof of a server vulnerability.
3. **Host-key fingerprint is observed, not trusted.** The optional path collects the server host key and SHA-256 fingerprint but does not validate it against a `known_hosts` trust database or an independently trusted fingerprint. Operators must verify it through a trusted channel.
4. **Negotiated KEX introspection may vary by Paramiko version.** If the installed version does not expose the KEX engine name, the report leaves it unknown rather than inferring it. Cipher/MAC/compression metadata are read from Paramiko transport attributes.
5. **PQC status is limited.** Hybrid KEX advertisement and, where available, actual KEX selection are reported. Classical host-key signatures remain non-PQC. This tool does not establish end-to-end post-quantum identity or client authentication.
6. **CVE applicability is not established from the banner.** NVD keyword matches are candidate references. OSV results apply to the exact package ecosystem/name/version supplied by the operator. Remote Debian/Ubuntu backports cannot reliably be determined from the SSH banner.
7. **Vendor-feed coverage remains incomplete.** Direct ingestion/normalization of Debian Security Tracker, Ubuntu USN/OVAL, and Red Hat CSAF/errata feeds is not implemented. Current package advisory enrichment uses OSV for supplied Debian/Ubuntu package coordinates.
8. **Cryptographic policy is a baseline.** The policy needs expert review, versioning, and tests against current vendor guidance before use as a compliance gate. Unknown algorithms are reported as `REVISAR`.
9. **No military certification.** The program never awards a military-grade certification. Its `military_grade.awarded` value is always false.
10. **No live integration test in this environment.** The implementation has not yet been exercised against a matrix of OpenSSH versions, vendor builds, SSH appliances, or PQC-capable servers.

## Risk-reduction properties

- No credentials or authentication attempts.
- No remote command execution, brute force, DoS, Nmap, NSE, Lua or subprocess execution.
- Bounded identification-line length, SSH packet size, socket timeout and vulnerability-provider response size.
- Target passed to `socket.create_connection`; no shell interpolation.
- NVD/OSV response content is parsed as data, never executed.
- HTML report content is escaped before insertion into the document.

## Release recommendation

Suitable as an experimental community preview for controlled, authorized testing. Before a stable 1.0 release, complete live interoperability tests against a server matrix, validate Paramiko metadata extraction across supported versions, implement trusted host-key verification/pinning, add direct vendor advisory ingestion, add fuzzing/property tests for SSH packet parsing, and obtain an independent security review. Do not describe this version as a comprehensive vulnerability scanner, military-grade certification, or formal PQC compliance assessment.
