# Changelog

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
