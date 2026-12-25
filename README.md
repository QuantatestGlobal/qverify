<!-- Copyright (c) 2026 Quantatest Global Inc. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# qverify and qreadiness Lite

[![Release](https://img.shields.io/github/v/release/QuantatestGlobal/qverify?color=1d4ed8)](https://github.com/QuantatestGlobal/qverify/releases/latest)
[![CI](https://github.com/QuantatestGlobal/qverify/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantatestGlobal/qverify/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Go Reference](https://pkg.go.dev/badge/github.com/QuantatestGlobal/qverify.svg)](https://pkg.go.dev/github.com/QuantatestGlobal/qverify)
[![codecov](https://codecov.io/gh/QuantatestGlobal/qverify/graph/badge.svg)](https://codecov.io/gh/QuantatestGlobal/qverify)

Apache-2.0 open-source tools from Quantatest Global for offline post-quantum evidence checks and shift-left cryptographic inventory.

| Tool | Role |
| --- | --- |
| `qverify` | Offline `ML-DSA-87` evidence pack and CycloneDX 1.6 CBOM verifier. Commands: `verify` (default), `explain`, and `diff`. |
| `qreadiness` | Lite TLS/PQC readiness scanner and CI/CD crypto gate. Writes CycloneDX 1.6 CBOM JSON and SARIF. |

These tools map to NIST FIPS 204 (`ML-DSA-87`), NIST FIPS 203 (`ML-KEM`), IETF hybrid TLS groups (`X25519MLKEM768`, `SecP384r1MLKEM1024`), and OWASP CycloneDX 1.6 CBOM. Mapping notes are not an endorsement by those organizations.

The open verification profile is [docs/SPEC.md](docs/SPEC.md) (`v1.0-draft`).

Website: [https://quantatest.ai](https://quantatest.ai)
Contact: [hello@quantatest.ai](mailto:hello@quantatest.ai)

## Requirements

- Go 1.27 or newer (`crypto/mldsa` in the Go standard library)
- Linux, macOS, or Windows
- No network is required to verify a local artifact

## Install

```bash
go install github.com/QuantatestGlobal/qverify/cmd/qverify@latest
go install github.com/QuantatestGlobal/qverify/cmd/qreadiness@latest
```

## Build from source

```bash
git clone https://github.com/QuantatestGlobal/qverify.git
cd qverify
go test ./...
go build -o qverify ./cmd/qverify
go build -o qreadiness ./cmd/qreadiness
```

## Verify evidence offline

```bash
./qverify --file signature-bundle.json
./qverify --report cigate-attestation.json
./qverify explain --file signed-cbom.json --format markdown
./qverify diff --before yesterday.json --after today.json
./qverify diff --before yesterday.json --after today.json --strict-coverage
```

`qverify` reads local files only. A failed signature check exits non-zero.

## Scan and gate

```bash
./qreadiness scan --tls example.com:443 --ssh example.com:22 --ikev2 example.com:500 --out cbom.json
./qreadiness scan --scan-path ./certs --out cbom.json
./qreadiness ci-gate --path . --fail-on high --format sarif --attestation-out cigate-attestation.json
./qverify --report cigate-attestation.json
```

Point scanners only at hosts and trees you are allowed to inspect. Private key bytes are never copied into a CBOM.

## GitHub Actions CI gate

```yaml
name: pqc-gate
on:
  pull_request:
  push:
jobs:
  cigate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.27"
      - name: Install qreadiness and qverify
        run: |
          go install github.com/QuantatestGlobal/qverify/cmd/qreadiness@latest
          go install github.com/QuantatestGlobal/qverify/cmd/qverify@latest
      - name: Run CI/CD crypto gate
        run: |
          qreadiness ci-gate \
            --path . \
            --fail-on high \
            --format sarif \
            --attestation-out cigate-attestation.json \
            | tee qreadiness.sarif
      - name: Verify gate attestation
        run: qverify --report cigate-attestation.json
```

Exit code `2` from `ci-gate` means a finding at or above `--fail-on`.

## Specification

[docs/SPEC.md](docs/SPEC.md) defines the evidence pack, `ML-DSA-87` envelope, CycloneDX 1.6 CBOM profile, SARIF gate output, and verifier exit codes.

## Security

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Do not file a public issue for an unfixed problem.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
