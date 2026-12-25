<!-- Copyright (c) 2026 Quantatest Global Inc. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Quantatest PQC Evidence and CBOM Verification Specification

| Field | Value |
| --- | --- |
| Document | Quantatest PQC Evidence and CBOM Verification Specification |
| Identifier | `SPEC-PQC-EVIDENCE-CBOM` |
| Version | `v1.0-draft` |
| Status | Proposed open reference profile |
| License | Apache-2.0 for the reference implementation; CC-BY-4.0 for this specification text |
| Publisher | Quantatest Global |
| Copyright | Quantatest Global Inc. |
| Contact | hello@quantatest.ai |
| Reference tools | `qverify`, `qreadiness` Lite |

This document is a proposed open reference profile for offline verification of post-quantum evidence. It maps to public work from NIST, IETF, and OWASP CycloneDX. It is not an endorsement or adoption by those organizations.

The reference implementation is the Apache-2.0 `qverify` and `qreadiness` Lite distribution from Quantatest Global.

## 1. Scope

This specification defines:

1. The deterministic, offline-verifiable PQC Evidence Pack JSON model and canonicalization rules.
2. The `ML-DSA-87` (NIST FIPS 204) detached signature envelope and key-fingerprint rules.
3. A CycloneDX 1.6 CBOM profile mapping for TLS, SSH, IPsec/IKEv2, and certificate chains.
4. Verification exit codes and the deterministic `explain` / `diff` audit output format.

A verifier that implements this profile:

- Reads artifacts from local storage only.
- Makes zero network calls.
- Uses a real `ML-DSA-87` implementation. The reference tools call Go `crypto/mldsa`.
- Fails closed when a signature, payload hash, algorithm id, or context is missing or wrong.
- Never substitutes a simulated signature check.

## 2. Terms

| Term | Meaning |
| --- | --- |
| Evidence Pack | A JSON or ZIP collection of cryptographic inventory and signed receipts that an auditor can re-verify offline. |
| CBOM | Cryptographic Bill of Materials. In this profile, a CycloneDX 1.6 document whose components are cryptographic assets. |
| Detached envelope | Signature fields stored beside the signed payload, not inside the signed bytes. |
| Canonical bytes | The exact UTF-8 JSON byte sequence covered by the signature. |
| Key fingerprint | Lowercase hex SHA-256 of the decoded `ML-DSA-87` public-key bytes. |
| Hybrid group | A TLS named group that combines a classical share with ML-KEM, including `X25519MLKEM768` and `SecP384r1MLKEM1024`. |

## 3. Algorithms and encodings

| Item | Rule |
| --- | --- |
| Signature algorithm | `ML-DSA-87` as specified in NIST FIPS 204. New evidence in this profile uses this id only. |
| Key encapsulation | `ML-KEM-1024` as specified in NIST FIPS 203, including the hybrid TLS group `SecP384r1MLKEM1024`. |
| Public key | Standard Base64 of the FIPS 204 public-key encoding. For `ML-DSA-87` the decoded length is 2592 bytes. |
| Signature | Standard Base64 of the FIPS 204 signature. For `ML-DSA-87` the decoded length is 4627 bytes. |
| Seed | 32 bytes. A seed file may hold raw bytes, lowercase hex, or standard Base64. The seed is never written into an evidence artifact. |
| Context | FIPS 204 context string, 1 to 255 bytes. An empty context is rejected. |
| Hash | SHA-256, lowercase hex, used for payload digests and key fingerprints. |
| JSON | UTF-8. HTML escaping is disabled (`&`, `<`, `>` stay unescaped). |

The reference implementation does not implement `ML-DSA-87` itself. It calls the Go standard library.

## 4. Evidence Pack model

### 4.1 Pack container

An Evidence Pack is one of:

- A single JSON artifact whose `schema` or `spec` field identifies the member type.
- A JSON array of cutover receipts.
- A ZIP archive whose members are JSON artifacts and whose manifest lists each member path and SHA-256 digest.

The proposed pack schema identifier is `quantatest.pqc.evidence-pack.v1`. Version `v1.0-draft` of the reference verifier accepts the member schemas in section 4.2. A ZIP pack is accepted when it contains those members and, when present, a signed manifest.

### 4.2 Member schemas accepted by the reference verifier

| Schema or marker | Kind | Signed |
| --- | --- | --- |
| `quantatest.qsign.signature.v1` (`spec`) | Approval signature bundle | Yes |
| `quantatest.qaudit.v1` | Signed inventory report | Yes |
| `quantatest.qconsole.cutover.v1` | Cutover receipt | Yes |
| JSON array of cutover receipts | Receipt chain | Yes, per entry |
| `quantatest.qconsole.audit-pack.v1` | Pack manifest | Yes |
| `quantatest.cigate.attestation.v1` | CI gate attestation | Yes |
| `bomFormat` = `CycloneDX` and `specVersion` = `1.6` | CBOM | Optional |
| `quantatest.qscan.v1` or `quantatest.qreadiness.v1` | Scan report | Optional |

Unknown JSON without a signature is reported as unsigned. The verifier does not invent a signature.

Schema identifier strings are artifact type markers. They are not product names.

### 4.3 Common detached envelope

Every signed member carries this envelope beside the signed body:

| Field | Rule |
| --- | --- |
| `algorithm` | Must be `ML-DSA-87` for newly produced evidence. |
| `context` | Must equal the context assigned to that schema. |
| `public_key` | Standard Base64 public key. |
| `payload_sha256` | Lowercase hex SHA-256 of the canonical signed bytes, when the schema uses a payload hash. |
| `signature` | Standard Base64 `ML-DSA-87` signature over the canonical signed bytes, with `context` as the FIPS 204 context. |

`signature` and `payload_sha256` are excluded from the signed bytes.

### 4.4 Context strings

| Schema | Context |
| --- | --- |
| `quantatest.qsign.signature.v1` | `QuantatestGlobal/qsign/withdrawal-approval/v1` |
| `quantatest.qaudit.v1` | `QuantatestGlobal/qaudit/report/v1` |
| CycloneDX 1.6 CBOM | `QuantatestGlobal/qreadiness/cbom/v1` |
| `quantatest.cigate.attestation.v1` | `QuantatestGlobal/cigate/attestation/v1` |
| `quantatest.qconsole.cutover.v1` | `QuantatestGlobal/qconsole/fleet-cutover/v1` |
| `quantatest.qconsole.audit-pack.v1` | `QuantatestGlobal/qconsole/audit-pack/v1` |

A verifier must use the context recorded on the artifact. A context mismatch is a verification failure.

## 5. Canonicalization

Canonicalization is deterministic. Two implementations that follow these rules produce the same signed bytes.

1. Encode one JSON object or the schema-defined payload. Do not wrap it in an array unless the schema is a receipt list.
2. Use the field order defined by the schema. The reference implementation uses the Go struct field order listed in this section.
3. Disable HTML escaping.
4. Use UTF-8.
5. Strip a single trailing newline if the encoder emitted one.
6. Do not pretty-print the signed bytes. Display JSON may be indented; the signature covers the compact canonical form, except where a schema states otherwise.
7. Exclude detached envelope fields that are not part of the signed body (`signature`, and `payload_sha256` when the schema stores the hash beside the signature).
8. Place the algorithm id inside the signed bytes. A detached `algorithm` field that disagrees with the signed body is rejected before the cryptographic check.

### 5.1 qsign bundle

Signed bytes are the `canonical_payload` string exactly. Field order inside that string:

`amount`, `algorithm`, `asset`, `destination`, `policy_id`, `request_id`, `requested_at`.

The bundle `algorithm` must equal the `algorithm` value inside `canonical_payload`.

### 5.2 Signed inventory report (`quantatest.qaudit.v1`)

Signed field order:

`schema`, `generator`, `version`, `data_classification`, `generated_at`, `id`, `limitations`, `methodology_ref`, `scan`, `cbom`, `plan`, `compatibility`, `algorithm`, `context`, `public_key`.

Empty `scan`, `cbom`, `plan`, or `compatibility` values are encoded as JSON `null`.

### 5.3 CI gate attestation (`quantatest.cigate.attestation.v1`)

The scan result is canonicalized first: compact JSON, HTML escaping disabled, `findings` encoded as `[]` when empty. `result_sha256` is the SHA-256 of those result bytes.

Signed attestation field order:

`schema`, `generator`, `generated_at`, `path`, `fail_on`, `passed`, `finding_count`, `result_sha256`, `algorithm`, `context`, `public_key`.

### 5.4 CycloneDX 1.6 CBOM

The unsigned CBOM is the document with the `signature` object removed. The reference signer marshals that object with Go `encoding/json` and signs those bytes with context `QuantatestGlobal/qreadiness/cbom/v1`. A verifier repeats the same marshal after clearing `signature`.

CBOM signatures are optional. An unsigned CBOM may be inventoried. It must not be treated as authenticated evidence.

### 5.5 Cutover receipt and pack manifest

Cutover receipts and audit-pack manifests follow the same envelope: canonical JSON of the body without `payload_sha256` and `signature`, SHA-256 of those bytes, then `ML-DSA-87` with the schema context.

A receipt chain is a JSON array. Each entry is verified independently. Timestamps must be monotonic non-decreasing. All entries must share one signer fingerprint.

## 6. ML-DSA-87 verification rules

A verifier performs these steps in order and stops at the first failure:

1. Parse the artifact as JSON or ZIP. Reject unreadable input.
2. Identify the schema. Reject a signed schema this profile does not recognize when the caller asked for signature verification.
3. Require `algorithm` = `ML-DSA-87` for schemas that this profile signs.
4. Require a non-empty `context` that matches the schema table.
5. Decode `public_key` and `signature` as standard Base64. Reject truncated or non-Base64 values.
6. Recompute the canonical bytes from the artifact body.
7. If the schema stores `payload_sha256`, recompute SHA-256 of the canonical bytes and compare. A mismatch is a tamper failure.
8. Verify `ML-DSA-87` over the canonical bytes with the recorded context. Do not retry with another algorithm.
9. Compute the key fingerprint from the decoded public key.
10. Only after a successful signature check, treat inventory fields as authenticated.

The reference `qverify --file` and `qverify --report` commands implement steps 1-8 for the schemas they accept.

### 6.1 Key fingerprint

```
fingerprint = lowercase_hex( SHA-256( base64_decode(public_key) ) )
```

The fingerprint is 64 hex characters. `qverify explain` prints this value as `Signer key fingerprint`. A `diff` that observes two different fingerprints on successive signed snapshots reports a chain-of-custody anomaly.

The fingerprint identifies a public key. It is not a substitute for an out-of-band trust decision about that key.

## 7. CycloneDX 1.6 CBOM profile

### 7.1 Document header

| Field | Value |
| --- | --- |
| `bomFormat` | `CycloneDX` |
| `specVersion` | `1.6` |
| `serialNumber` | `urn:uuid:` plus a UUID |
| `version` | Integer, starting at `1` |
| `metadata.tools.components[].name` | `qreadiness` |
| `metadata.tools.components[].author` | `Quantatest Global` |

Component `type` is `cryptographic-asset`. Each component has a stable `bom-ref` derived from kind, location, name, and index.

CycloneDX is a trademark of the OWASP Foundation. Field names in this profile follow CycloneDX 1.6. The CycloneDX project has not reviewed or endorsed this profile.

### 7.2 Asset mapping

| Observed object | `cryptoProperties.assetType` | Protocol type |
| --- | --- | --- |
| TLS listener or handshake | `protocol` | `tls` |
| Database TLS upgrade | `protocol` | `tls` |
| SSH banner and KEXINIT | `protocol` | `ssh` |
| IKEv2 `IKE_SA_INIT` | `protocol` | `ipsec` |
| X.509 certificate | `certificate` | n/a |
| Private-key file observed and skipped | `related-crypto-material` | n/a |
| Named algorithm from source or config | `algorithm` | n/a |

Private key bytes are never copied into a CBOM. A skipped private-key file is recorded as `related-crypto-material` with `state` = `skipped`.

### 7.3 TLS groups

The reference scanner records the negotiated or configured group in `quantatest:group` and, for live TLS, in `quantatest:negotiatedGroup`.

| Group name | Mapping in this profile |
| --- | --- |
| `X25519MLKEM768` | Hybrid TLS key exchange: X25519 with ML-KEM-768 (NIST FIPS 203). Compatibility group. |
| `SecP384r1MLKEM1024` | Hybrid TLS key exchange: secp384r1 with ML-KEM-1024 (NIST FIPS 203). High-value group. |
| `SecP256r1MLKEM768` | Hybrid TLS key exchange: secp256r1 with ML-KEM-768. |
| Classical groups (`X25519`, `secp256r1`, `secp384r1`, finite-field DHE) | Classical-only key exchange. |

A live TLS probe records TLS version, cipher suite, negotiated group, and peer certificate metadata. Certificate verification may be skipped so the probe can record algorithm choice when the name does not match the certificate. The probe sends no application data.

### 7.4 SSH

An SSH asset records the banner, offered KEX algorithms, host-key algorithms, and the classification of the preferred KEX. Hybrid examples include `mlkem768x25519-sha256`. Classical-only KEX remains labeled classical.

### 7.5 IPsec / IKEv2

An IKEv2 asset records the `IKE_SA_INIT` transforms that the peer offered or selected: encryption, PRF, integrity, and key exchange. The CBOM protocol type is `ipsec`. Transform names are inventory facts. This profile does not claim that a given transform set meets any government or industry regime.

### 7.6 Certificate chains

Public X.509 metadata is recorded as:

| Field | Content |
| --- | --- |
| `subjectName` | Certificate subject |
| `issuerName` | Certificate issuer |
| `notValidBefore` / `notValidAfter` | Validity window |
| `signatureAlgorithmRef` | Certificate signature algorithm |
| `subjectPublicKeyRef` | Subject public-key algorithm and size |
| `certificateFormat` | `X.509` |

When a protocol asset also presents a peer certificate, the CBOM emits a second component with `bom-ref` suffix `-cert`. Chain building beyond the presented peer certificate is out of scope for Lite discovery. Operators who need a full chain attach the PEM files to `--scan-path`.

### 7.7 Quantatest properties

Inventory annotations use the `quantatest:` prefix, including `kind`, `location`, `classification`, `protocol`, `version`, `cipher`, `group`, `error`, `status`, and `status-reason`. These properties are profile extensions. A consumer that ignores unknown properties still sees the CycloneDX 1.6 cryptographic-asset fields.

## 8. CI gate SARIF

`qreadiness` Lite `ci-gate --format sarif` writes SARIF 2.1.0. Each finding records path, line, severity (`critical`, `high`, `medium`), rule id, and message. Exit code `2` means a finding at or above `--fail-on`. The optional attestation is a signed Evidence Pack member (`quantatest.cigate.attestation.v1`).

## 9. Verification exit codes

### 9.1 `qverify --file` and `qverify --report`

| Code | Meaning |
| --- | --- |
| 0 | The artifact was read and the `ML-DSA-87` signature verified |
| 1 | The file could not be read, the document was not recognized, or verification failed |
| 2 | Usage error |

### 9.2 `qverify explain`

| Code | Meaning |
| --- | --- |
| 0 | The artifact was read and, when a signature was present, verification succeeded |
| 1 | The file could not be read |
| 2 | Usage error |
| 3 | Signature, payload hash, or chain integrity failed |

### 9.3 `qverify diff`

| Code | Meaning |
| --- | --- |
| 0 | Clean diff, or the later snapshot improved |
| 2 | Cryptographic regression |
| 3 | Tamper or signature failure |
| 4 | Scan coverage was lost and `--strict-coverage` was set |

Tamper takes precedence over regression. Regression takes precedence over lost coverage. Without `--strict-coverage`, lost coverage is reported and does not change the exit code. A target marked retired with a reason (section 10.2) is not lost coverage.

### 9.4 `qreadiness` Lite `ci-gate`

| Code | Meaning |
| --- | --- |
| 0 | The gate passed |
| 1 | The path could not be read or an output file could not be written |
| 2 | Policy violation, or usage error |

## 10. Deterministic `explain` and `diff` output

Both commands run offline. `--format` is `text`, `markdown`, or `json`.

### 10.1 `explain` brief

The brief is written only after verification. Required fields:

- Document kind
- Algorithm
- Signer key fingerprint
- Timestamp
- Host count
- Hybrid groups active
- Signature holds (`true` or `false`)
- Cryptographic checks that hold
- What failed
- What is unsigned or unrecorded
- Mapped control readiness lines

JSON uses the field names in the reference `Brief` object, including `signer_fingerprint`, `signature_holds`, `hybrid_groups`, `guarantees`, `failures`, `unsigned`, and `controls`.

Mapped control lines are readiness aids. They are not a determination that any regime is met. Status values are `mapped`, `partial`, or `gap`.

### 10.2 `diff` result

The comparison reports four lists:

- Tamper and chain-of-custody anomalies: broken `ML-DSA-87` signature, altered payload hash, mismatched signer fingerprint, non-monotonic timestamp, or missing receipt-chain entry
- Cryptographic regressions: a hybrid group replaced by a classical group, a newly introduced weak cipher, or a newly expiring certificate
- Improvements
- Lost scan coverage: a live target the earlier snapshot scanned that the later snapshot does not list (`missing`) or lists with an error (`scan-failed`)

JSON uses `exit_code`, `outcome`, `tamper`, `regressions`, `improvements`, and `coverage`. `outcome` is `incomplete` when coverage was lost and there is no tamper or regression.

An operator marks a target that was switched off on purpose by keeping its component in the later snapshot, with `quantatest:kind` and `quantatest:location` as before and two more properties: `quantatest:status` with the value `retired`, and `quantatest:status-reason` with a short explanation. The target is then listed in `coverage` with the kind `retired` and the reason, and it does not count as lost coverage.

- With an empty reason, the target is reported as `missing`.
- If the later snapshot also holds a successful scan of the same target, the retired mark has no effect.
- Any other `quantatest:status` value is reported as `scan-failed`.

In a signed snapshot, the mark and its reason are covered by the signature. The mark shows that someone declared the target retired. It does not prove that the service is off.

Coverage compares the two snapshots only. It cannot show a target that neither scan was given.

## 11. Alignment notes

These notes use "maps to" and "proposed open reference profile" language. They do not claim endorsement or adoption by those organizations.

### 11.1 NIST NCCoE

This profile maps to the NIST National Cybersecurity Center of Excellence project on Migration to Post-Quantum Cryptography in these ways:

- Discovery of cryptographic assets and protocols maps to the NCCoE emphasis on knowing where public-key cryptography is used.
- A CycloneDX CBOM maps to the need for a machine-readable inventory that operators can share with assessors.
- Offline `ML-DSA-87` verification maps to the need for evidence that a later reviewer can re-check without contacting the producer.
- Hybrid TLS groups `X25519MLKEM768` and `SecP384r1MLKEM1024` map to NIST FIPS 203 algorithms used during migration.

This specification is a proposed open reference profile that an NCCoE reviewer can inspect. It is not an NCCoE publication and it does not speak for NIST.

### 11.2 NIST IR 8547 and FIPS 203 / 204

Algorithm names in this profile map to NIST FIPS 203 (`ML-KEM`, including `ML-KEM-1024`) and NIST FIPS 204 (`ML-DSA-87`). Inventory and transition tracking map to NIST IR 8547. The mapping is a readiness aid.

### 11.3 IETF

Hybrid TLS group names in this profile map to IETF TLS named-group assignments used for post-quantum hybrid key exchange, including `X25519MLKEM768` and `SecP384r1MLKEM1024`. SSH KEX names map to IETF SSH algorithm identifiers. IKEv2 transform recording maps to IETF IKEv2. This specification is a proposed open reference profile for evidence about those protocols. It is not an IETF RFC and it does not speak for the IETF.

### 11.4 OWASP CycloneDX

The CBOM document maps to CycloneDX 1.6 cryptographic-asset fields (`bomFormat`, `specVersion`, `cryptoProperties`, `assetType`, protocol, certificate, and algorithm properties). Quantatest properties are extensions. This profile is a proposed open reference mapping. The CycloneDX project has not reviewed or endorsed it.

## 12. Reference implementation commands

```bash
qverify --file bundle.json
qverify --report evidence.json
qverify explain --file evidence.json --format json
qverify diff --before a.json --after b.json --format json

qreadiness scan --tls example.com:443 --ssh example.com:22 --ikev2 example.com:500 --out cbom.json
qreadiness ci-gate --path . --fail-on high --format sarif --attestation-out cigate-attestation.json
qreadiness verify --cbom cbom.json
```

## 13. Limitations

- This draft describes the open reference tools.
- An inventory can miss cryptography inside compiled libraries and can record a name that appears only in a comment.
- A successful signature check proves integrity of the signed bytes under the presented public key. It does not prove that the producer was authorized, that the scan was complete, or that any external regime is met.
- The applications need a third-party security review before production use.
