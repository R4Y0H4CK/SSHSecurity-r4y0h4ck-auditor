# Changelog

## 0.3.0 — 2026-12-10

- Added independent, direction-specific assessment of SSH compression offers: `none` is SEGURO, delayed `zlib@openssh.com` is DÉBIL, and immediate `zlib` is INSEGURO.
- Added a Terrapin assessment based on ChaCha20-Poly1305, CBC + EtM combinations, and the server strict-KEX extension marker. Results explicitly distinguish advertised mitigation from possible exposure and do not claim negotiated vulnerability from KEXINIT.
- Replaced plain-text HTML output with a structured report containing algorithm classifications, direction, rationale, references, Terrapin, PQC, banner, handshake, NVD and OSV sections.
- Added recursive NVD CPE AND/OR evaluation with three-valued logic; non-vulnerable CPE entries are contextual predicates, and unbounded wildcard CPE versions remain UNKNOWN.
- Added NVD result pagination so the configured page size is not treated as a total CVE cap; removed the 50-item OSV report truncation.
- Added OpenSSH for Windows banner recognition without inferring an installed package version.
- Applied project RSA/DH modulus thresholds: 1024-bit INSEGURO, 2048-bit DÉBIL, 3072-bit SEGURO, and 4096-bit RECOMENDADO. EC/EdDSA raw key lengths are not compared using these thresholds.
- Updated the SSH client identification string and vulnerability-provider User-Agent to use the package version.
- Preserved timestamped report naming, collision protection, JSON data, CLI options, and existing public function signatures.

## 0.2.0 — 2026-12-07

- Added RFC 4253 client-preference negotiation prediction from the server and auditor KEXINIT lists; explicitly marked as prediction, not handshake proof.
- Added optional unauthenticated SSH transport handshake through Paramiko (`pip install .[handshake]`).
- Added collection of server host-key algorithm, bit length and SHA-256 fingerprint when the optional handshake completes.
- Added negotiated cipher, MAC, compression and KEX metadata where exposed by Paramiko.
- Added direction-specific evaluation for client-to-server and server-to-client ciphers and MACs.
- Tightened KEXINIT parser validation for trailing fields.
- Added tests for negotiation prediction, malformed KEXINIT and missing optional dependency.
- Explicitly documents that host-key fingerprints are not validated against known_hosts and that PQC negotiation depends on the installed SSH library/backend.

## 0.1.0

- Initial experimental release: SSH identification and initial KEXINIT enumeration, baseline algorithm policy, NVD keyword enrichment and optional OSV package lookup.
