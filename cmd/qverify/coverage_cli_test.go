// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
	"github.com/QuantatestGlobal/qverify/pkg/qsign/format"
)

func writeRaw(t *testing.T, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeJSONFile(t *testing.T, name string, v any) string {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return writeRaw(t, name, raw)
}

func signedBundle(t *testing.T) format.Bundle {
	t.Helper()
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := format.Canonical(format.Payload{
		Amount: "1", Algorithm: pqc.MLDSA87, Asset: "BTC",
		Destination: "tb1qexample", PolicyID: "p", RequestID: "r",
		RequestedAt: "2026-12-06T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqc.Sign(pqc.MLDSA87, seed, []byte(msg), pqc.ContextWithdrawal)
	if err != nil {
		t.Fatal(err)
	}
	return format.Bundle{
		Spec: format.Spec, CanonicalPayload: msg, Algorithm: pqc.MLDSA87,
		Context:   pqc.ContextWithdrawal,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

func TestVerifyBundleExitCodes(t *testing.T) {
	b := signedBundle(t)
	good := writeJSONFile(t, "bundle.json", b)
	if code := run([]string{"--file", good}); code != 0 {
		t.Fatalf("valid bundle exit = %d", code)
	}

	tampered := b
	sig, _ := base64.StdEncoding.DecodeString(b.Signature)
	sig[0] ^= 0x01
	tampered.Signature = base64.StdEncoding.EncodeToString(sig)
	if code := run([]string{"--file", writeJSONFile(t, "tampered.json", tampered)}); code != 1 {
		t.Fatalf("tampered bundle exit = %d", code)
	}

	noAlg := b
	noAlg.Algorithm = ""
	noAlg.Signature = tampered.Signature
	if code := run([]string{"--file", writeJSONFile(t, "noalg.json", noAlg)}); code != 1 {
		t.Fatalf("missing algorithm exit = %d", code)
	}

	wrongSpec := b
	wrongSpec.Spec = "other"
	if code := run([]string{"--file", writeJSONFile(t, "spec.json", wrongSpec)}); code != 1 {
		t.Fatalf("wrong spec exit = %d", code)
	}

	if code := run([]string{"--file", writeRaw(t, "bad.json", []byte("{not json"))}); code != 1 {
		t.Fatalf("malformed bundle exit = %d", code)
	}
	if code := run([]string{"--file", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Fatalf("missing bundle exit = %d", code)
	}
}

func signedReport(t *testing.T, key qaudit.Key) *qaudit.Report {
	t.Helper()
	rep, err := qaudit.Build(qaudit.Input{
		DataClassification: "test-fixture",
		Scan:               []byte(`{"schema":"quantatest.qscan.v1","tls_probes":[]}`),
		Now:                time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC),
		Algorithm:          pqc.MLDSA87,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func newKey(t *testing.T) qaudit.Key {
	t.Helper()
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	return qaudit.Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
}

func TestVerifyReportExitCodes(t *testing.T) {
	key := newKey(t)
	when := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	cutover := writeCLICutover(t, "cutover.json", "cli-r1", "X25519MLKEM768", when, &key)
	if code := run([]string{"--report", cutover}); code != 0 {
		t.Fatalf("cutover receipt exit = %d", code)
	}

	_, rec := writeCLICutoverRec(t, "chain-a.json", "chain-1", "X25519MLKEM768", when, &key)
	_, rec2 := writeCLICutoverRec(t, "chain-b.json", "chain-2", "X25519MLKEM768", when.Add(time.Minute), &key)
	chain := writeJSONFile(t, "chain.json", []qaudit.CutoverReceipt{rec, rec2})
	if code := run([]string{"--report", chain}); code != 0 {
		t.Fatalf("cutover chain exit = %d", code)
	}

	rep := signedReport(t, key)
	if code := run([]string{"--report", writeJSONFile(t, "report.json", rep)}); code != 0 {
		t.Fatalf("report exit = %d", code)
	}

	man := qaudit.AuditPackManifest{
		GeneratedAt: when.Format(time.RFC3339),
		Files:       []qaudit.PackFile{{Name: "cutover-receipt.json", SHA256: "00", Bytes: 1}},
	}
	if err := qaudit.SignManifest(&man, key); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"--report", writeJSONFile(t, "manifest.json", man)}); code != 0 {
		t.Fatalf("manifest exit = %d", code)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.conf"), []byte("ssl_protocols TLSv1.3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := cigate.Scan(dir, cigate.SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	att, err := cigate.SignResult(res, key.Seed, when)
	if err != nil {
		t.Fatal(err)
	}
	attRaw, err := cigate.MarshalAttestation(att)
	if err != nil {
		t.Fatal(err)
	}
	attPath := writeRaw(t, "gate.json", attRaw)
	if code := run([]string{"--report", attPath}); code != 0 {
		t.Fatalf("attestation exit = %d", code)
	}
	att.Passed = !att.Passed
	if code := run([]string{"--report", writeJSONFile(t, "gate-tampered.json", att)}); code != 1 {
		t.Fatalf("tampered attestation exit = %d", code)
	}

	// Tampered cutover receipt: payload hash or signature mismatch.
	_, bad := writeCLICutoverRec(t, "bad.json", "cli-bad", "X25519MLKEM768", when, &key)
	bad.HybridGroup = "secp256r1"
	if code := run([]string{"--report", writeJSONFile(t, "bad-cutover.json", bad)}); code != 1 {
		t.Fatalf("tampered cutover exit = %d", code)
	}

	badRep := *rep
	badRep.PublicKey = "!!not-base64!!"
	if code := run([]string{"--report", writeJSONFile(t, "bad-key.json", badRep)}); code != 1 {
		t.Fatalf("bad public key exit = %d", code)
	}
	noSig := *rep
	noSig.Signature = ""
	if code := run([]string{"--report", writeJSONFile(t, "no-sig.json", noSig)}); code != 1 {
		t.Fatalf("missing signature exit = %d", code)
	}

	if code := run([]string{"--report", writeRaw(t, "plain.json", []byte(`{"hello":"world"}`))}); code != 1 {
		t.Fatalf("unsigned document exit = %d", code)
	}
	if code := run([]string{"--report", writeRaw(t, "broken.json", []byte("["))}); code != 1 {
		t.Fatalf("malformed report exit = %d", code)
	}
	if code := run([]string{"--report", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Fatalf("missing report exit = %d", code)
	}
}

func TestRunFlagsAndVersion(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("no args exit = %d", code)
	}
	if code := run([]string{"--nope"}); code != 2 {
		t.Fatalf("unknown flag exit = %d", code)
	}
	for _, args := range [][]string{{"version"}, {"--version"}, {"-version"}} {
		if code := run(args); code != 0 {
			t.Fatalf("%v exit = %d", args, code)
		}
	}
	if code := run([]string{"-version=true"}); code != 0 {
		t.Fatalf("-version=true exit = %d", code)
	}
	if code, handled := verifyExtendedReport([]byte("{}")); handled || code != 0 {
		t.Fatalf("extended report = %d %v", code, handled)
	}
}

func TestPlainVerifyErrorMessages(t *testing.T) {
	cases := map[string]string{
		"payload hash mismatch":  "the report body does not match the signed hash",
		"bad public key":         "the report public key could not be read",
		"invalid signature":      "the ML-DSA-87 signature is missing or invalid",
		"unsupported schema xyz": "unsupported schema xyz",
	}
	for in, want := range cases {
		if got := plainVerifyError(errString(in)); got != want {
			t.Errorf("plainVerifyError(%q) = %q, want %q", in, got, want)
		}
	}
}

type errString string

func (e errString) Error() string { return string(e) }

