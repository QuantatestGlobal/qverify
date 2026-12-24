<!-- Copyright (c) 2026 Quantatest Global Inc. -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# Contributing

Thank you for helping improve the Quantatest Global open-source PQC tools.

## License of contributions

By submitting a change, you agree that your contribution is licensed under the Apache License 2.0, the same license as this tree. Keep the copyright notice on files you edit, and add your own copyright line when you hold copyright in a substantial change.

## What belongs here

This tree accepts changes to:

- `qverify` (`verify`, `explain`, `diff`)
- `qreadiness` Lite (scanner, CycloneDX 1.6 CBOM, CI/CD crypto gate, SARIF)
- The open specification in `docs/SPEC.md`
- Tests, packaging, and CI

## How to propose a change

1. Open an issue that describes the bug or the specification gap.
2. Fork the repository and create a branch.
3. Keep the change focused. Add or update tests.
4. Run `go test ./...` and `go build ./cmd/qverify ./cmd/qreadiness`.
5. Open a pull request that explains the change and the test evidence.

## Rules for cryptography

- Call the Go standard library (`crypto/mldsa`, `crypto/mlkem`, `crypto/tls`). Do not add a second implementation of `ML-DSA-87` or ML-KEM.
- Do not weaken a verification failure into a warning.
- Do not add a network call to `qverify`.
- Do not copy private key bytes into a CBOM, a log line, or a test fixture.

## Conduct

Be precise and respectful. Do not send secrets, customer inventories, private keys, or production hostnames in issues or pull requests.

Contact: hello@quantatest.ai
