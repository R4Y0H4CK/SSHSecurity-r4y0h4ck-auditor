# Security review — 0.3.0

Review date: 2026-12-10
Baseline: GitHub `main`, commit `8e9953e67bd377e16e168b52a4a72e279b646caf962629d3aa31689c5b469faa` supplied in the project archive.
Scope: source-level review and implementation changes for release 0.3.0.

## Verification performed for 0.3.0

- Python source files were parsed with the Python AST parser to detect syntax errors.
- No unit tests, integration tests, live SSH scans, package builds, or network vulnerability queries were executed for this release, as requested by the operator.
- No Git commit, tag, or push was performed.
- The previous 0.2.0 verification record is not evidence that the 0.3.0 changes pass tests.

## 0.3.0 implementation changes reviewed

1. Compression is classified independently for both SSH transport directions. `none` is `SEGURO`, delayed `zlib@openssh.com` is `DÉBIL`, and immediate `zlib` is `INSEGURO`.
2. Terrapin assessment correlates advertised ciphers and MACs by direction, recognizes ChaCha20-Poly1305 and CBC + EtM as relevant constructions, treats CTR + EtM separately, and records the server strict-KEX marker as a mitigation signal. KEXINIT evidence does not prove negotiated exposure or exploitability.
3. NVD CPE configurations are evaluated recursively with AND/OR semantics and three-valued outcomes. Non-vulnerable CPE entries remain contextual platform predicates. Wildcard CPE versions without explicit bounds and the `-` version marker remain indeterminate.
4. NVD retrieval processes result pages using `startIndex` and `totalResults`; report generation no longer truncates OSV advisory details at 50 items.
5. HTML output is a structured report with algorithm direction, classification, rationale, references, Terrapin, PQC, negotiation prediction, banner, handshake, CVE, OSV, and limitations sections.
6. OpenSSH for Windows banners are recognized as OpenSSH with a Windows vendor hint. The installed Windows package version is not inferred from the banner.
7. RSA/DH raw modulus policy thresholds are 1024-bit `INSEGURO`, 2048-bit `DÉBIL`, 3072-bit `SEGURO`, and 4096-bit `RECOMENDADO`. These raw-bit thresholds are not applied to EC/EdDSA key lengths.
8. The SSH client identification and HTTP User-Agent use the package version `0.3.0`.

## Security boundaries and limitations

- The base probe reads the SSH identification string and initial plaintext KEXINIT. It does not complete key exchange or authenticate.
- Algorithm lists represent server-advertised capabilities, not algorithms necessarily negotiated by every client.
- Terrapin classification is a screening assessment of advertised protocol combinations. Strict-KEX advertisement is not proof of enforcement on a specific session.
- The optional Paramiko handshake does not authenticate the server against `known_hosts`; its host-key fingerprint is observed, not trusted.
- Hybrid PQC KEX does not make classical host-key signatures post-quantum. The tool does not establish end-to-end post-quantum identity.
- NVD CPE results are applicability estimates. A remote banner cannot establish distribution release, exact package revision, build options, installed patches, PAM/OPIE state, or exploitability.
- Vendor advisory ingestion remains incomplete. OSV enrichment is performed only when the operator supplies exact package name, ecosystem, and installed package version.
- CVSS severity describes a CVE's severity; it does not prove that the audited host is affected.
- Unknown algorithms remain `REVISAR`. The tool does not issue military certification or formal compliance attestation.

## Release status

The 0.3.0 source changes are prepared, but this document does not certify test success. Before relying on the release operationally, run the repository test suite and perform controlled interoperability checks against a matrix of OpenSSH versions, vendor packages, appliances, and PQC-capable servers. A separate review should validate NVD CPE edge cases and Terrapin assessment behavior against authoritative protocol references.
