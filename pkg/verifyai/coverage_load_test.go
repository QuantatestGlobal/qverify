// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package verifyai

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
	"github.com/QuantatestGlobal/qverify/pkg/qsign/format"
)

func covKey(t *testing.T) qaudit.Key {
	t.Helper()
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	return qaudit.Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
}

func covWrite(t *testing.T, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func covJSON(t *testing.T, name string, v any) string {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return covWrite(t, name, raw)
}

func covLoad(t *testing.T, path string) *Snapshot {
	t.Helper()
	snap, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", filepath.Base(path), err)
	}
	return snap
}

func covBundle(t *testing.T, alg string) format.Bundle {
	t.Helper()
	seed, pub, err := pqc.Generate(alg)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := format.Canonical(format.Payload{
		Amount: "1", Algorithm: alg, Asset: "BTC", Destination: "tb1qexample",
		PolicyID: "p", RequestID: "r", RequestedAt: "2026-12-06T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqc.Sign(alg, seed, []byte(msg), pqc.ContextWithdrawal)
	if err != nil {
		t.Fatal(err)
	}
	return format.Bundle{
		Spec: format.Spec, CanonicalPayload: msg, Algorithm: alg,
		Context: pqc.ContextWithdrawal, PublicKey: base64.StdEncoding.EncodeToString(pub),
		Signature: base64.StdEncoding.EncodeToString(sig),
	}
}

func TestLoadRejectsUnreadableInputs(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing file loaded")
	}
	for name, body := range map[string]string{
		"empty.json":   "   \n",
		"broken.json":  "{\"schema\":",
		"listbad.json": "[{\"schema\":",
	} {
		if _, err := Load(covWrite(t, name, []byte(body))); err == nil {
			t.Errorf("%s loaded without error", name)
		}
	}
	if _, err := Load(covWrite(t, "bad.zip", []byte("PK\x03\x04garbage"))); err == nil {
		t.Fatal("corrupt zip loaded")
	}
	probe := covWrite(t, "probe.json", []byte(`{"schema":"quantatest.qconsole.probe-incident.v1"}`))
	if _, err := Load(probe); err == nil || !strings.Contains(err.Error(), "probe-incident") {
		t.Fatalf("probe incident err = %v", err)
	}
}

func TestLoadQSignBundle(t *testing.T) {
	b := covBundle(t, pqc.MLDSA87)
	snap := covLoad(t, covJSON(t, "bundle.json", b))
	if snap.Kind != KindQSign || !snap.Verified || snap.Timestamp != "2026-12-06T00:00:00Z" {
		t.Fatalf("qsign snap = %+v", snap)
	}
	sig, _ := base64.StdEncoding.DecodeString(b.Signature)
	sig[3] ^= 0x80
	bad := b
	bad.Signature = base64.StdEncoding.EncodeToString(sig)
	if snap := covLoad(t, covJSON(t, "bundle-bad.json", bad)); !snap.Tamper || snap.Verified {
		t.Fatalf("tampered qsign snap = %+v", snap)
	}
	lower := covBundle(t, pqc.MLDSA65)
	if snap := covLoad(t, covJSON(t, "bundle-65.json", lower)); !snap.Tamper {
		t.Fatalf("ML-DSA-65 bundle not flagged: %+v", snap)
	}
}

func TestLoadCutoverReceiptVariants(t *testing.T) {
	key := covKey(t)
	when := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	_, rec, _ := writeCutover(t, "c.json", "c-1", groupCompat, when, &key)
	rec.Nodes = append(rec.Nodes, qaudit.CutoverNode{ID: "node-2", ListenTLS: "127.0.0.1:9443", OK: true})
	if err := qaudit.SignCutover(&rec, key); err != nil {
		t.Fatal(err)
	}
	snap := covLoad(t, covJSON(t, "nodes.json", rec))
	if !snap.Verified || len(snap.Endpoints) != 2 || snap.Endpoints[1].Classification != "hybrid" {
		t.Fatalf("cutover nodes snap = %+v", snap)
	}

	_, classical, _ := writeCutover(t, "k.json", "c-2", "secp256r1", when, &key)
	if snap := covLoad(t, covJSON(t, "classical.json", classical)); snap.Endpoints[0].Classification != "classical" {
		t.Fatalf("classical cutover snap = %+v", snap)
	}

	badKey := rec
	badKey.PublicKey = "@@@"
	if snap := covLoad(t, covJSON(t, "badkey.json", badKey)); !snap.Tamper || snap.VerifyError == "" {
		t.Fatalf("bad key snap = %+v", snap)
	}
	badHash := rec
	badHash.Profile = "changed"
	if snap := covLoad(t, covJSON(t, "badhash.json", badHash)); !snap.Tamper {
		t.Fatalf("changed body snap = %+v", snap)
	}
}

func TestLoadCutoverReceiptChain(t *testing.T) {
	key := covKey(t)
	other := covKey(t)
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	_, a, _ := writeCutover(t, "a.json", "a", groupCompat, t0, &key)
	_, b, _ := writeCutover(t, "b.json", "b", groupCompat, t0.Add(time.Hour), &key)
	if snap := covLoad(t, covJSON(t, "chain.json", []qaudit.CutoverReceipt{a, b})); !snap.Verified || snap.Kind != KindCutoverList {
		t.Fatalf("chain snap = %+v", snap)
	}
	if snap := covLoad(t, covJSON(t, "backwards.json", []qaudit.CutoverReceipt{b, a})); !snap.Tamper {
		t.Fatalf("non monotonic chain snap = %+v", snap)
	}
	_, c, _ := writeCutover(t, "c.json", "c", groupCompat, t0.Add(2*time.Hour), &other)
	if snap := covLoad(t, covJSON(t, "mixed.json", []qaudit.CutoverReceipt{a, c})); !snap.Tamper {
		t.Fatalf("mixed signer chain snap = %+v", snap)
	}
	tampered := b
	tampered.HybridGroup = "secp256r1"
	if snap := covLoad(t, covJSON(t, "tampered-chain.json", []qaudit.CutoverReceipt{a, tampered})); !snap.Tamper {
		t.Fatalf("tampered chain snap = %+v", snap)
	}
	if snap := covLoad(t, covWrite(t, "empty-chain.json", []byte("[]"))); len(snap.Unsigned) == 0 {
		t.Fatalf("empty chain snap = %+v", snap)
	}
}

func signProtection(t *testing.T, rec protectionReceipt, key qaudit.Key) protectionReceipt {
	t.Helper()
	rec.Algorithm = pqc.MLDSA87
	rec.PublicKey = base64.StdEncoding.EncodeToString(key.Public)
	msg, err := protectionSignBytes(rec)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := pqc.Sign(pqc.MLDSA87, key.Seed, msg, protectContext)
	if err != nil {
		t.Fatal(err)
	}
	rec.Signature = base64.StdEncoding.EncodeToString(sig)
	return rec
}

func TestLoadProtectionReceipts(t *testing.T) {
	key := covKey(t)
	rec := signProtection(t, protectionReceipt{
		OK: true, Host: "edge.example:443", NegotiatedGroup: groupCompat,
		CipherSuite: "TLS_AES_128_GCM_SHA256", TLSVersion: "TLS1.3",
		Timestamp: "2026-12-22T12:00:00Z",
	}, key)
	snap := covLoad(t, covJSON(t, "protect.json", rec))
	if snap.Kind != KindProtection || !snap.Verified || len(snap.HybridGroups) != 1 {
		t.Fatalf("protection snap = %+v", snap)
	}

	classical := signProtection(t, protectionReceipt{OK: true, Host: "legacy.example:443", NegotiatedGroup: "x25519"}, key)
	if snap := covLoad(t, covJSON(t, "protect-classical.json", classical)); snap.Endpoints[0].Classification != "classical" {
		t.Fatalf("classical protection snap = %+v", snap)
	}

	tampered := rec
	tampered.NegotiatedGroup = "secp256r1"
	if snap := covLoad(t, covJSON(t, "protect-tampered.json", tampered)); !snap.Tamper {
		t.Fatalf("tampered protection snap = %+v", snap)
	}
	badPub := rec
	badPub.PublicKey = "%%%"
	if snap := covLoad(t, covJSON(t, "protect-badpub.json", badPub)); !snap.Tamper {
		t.Fatalf("bad public key protection snap = %+v", snap)
	}
	badSig := rec
	badSig.Signature = "%%%"
	if snap := covLoad(t, covJSON(t, "protect-badsig.json", badSig)); !snap.Tamper {
		t.Fatalf("bad signature encoding protection snap = %+v", snap)
	}
	unsigned := rec
	unsigned.Signature = ""
	if snap := covLoad(t, covJSON(t, "protect-unsigned.json", unsigned)); !snap.Tamper {
		t.Fatalf("unsigned protection snap = %+v", snap)
	}

	list := map[string]any{"receipts": []protectionReceipt{rec, classical}}
	if snap := covLoad(t, covJSON(t, "protect-list.json", list)); snap.Kind != KindProtectionList || !snap.Verified {
		t.Fatalf("protection list snap = %+v", snap)
	}
	badList := map[string]any{"receipts": []protectionReceipt{rec, tampered}}
	if snap := covLoad(t, covJSON(t, "protect-list-bad.json", badList)); !snap.Tamper {
		t.Fatalf("tampered protection list snap = %+v", snap)
	}
	if snap := covLoad(t, covWrite(t, "protect-list-empty.json", []byte(`{"receipts":[]}`))); len(snap.Unsigned) == 0 {
		t.Fatalf("empty protection list snap = %+v", snap)
	}
	if _, err := Load(covWrite(t, "protect-list-badtype.json", []byte(`{"receipts":"nope","host":"h","negotiated_group":"g","algorithm":"a","signature":"s"}`))); err == nil {
		t.Fatal("protection list with wrong receipts type loaded")
	}
}

func TestLoadAuditPackZipVariants(t *testing.T) {
	key := covKey(t)
	when := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	receiptPath, _, _ := writeCutover(t, "r.json", "zip-1", groupCompat, when, &key)
	receiptRaw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	notes := []byte("plain text member")
	broken := []byte("{broken")
	man := qaudit.AuditPackManifest{
		GeneratedAt: when.Format(time.RFC3339),
		Files: []qaudit.PackFile{
			{Name: "nested/cutover-receipt.json", SHA256: shaHex(receiptRaw), Bytes: len(receiptRaw)},
			{Name: "notes.txt", SHA256: shaHex(notes), Bytes: len(notes)},
			{Name: "broken.json", SHA256: shaHex(broken), Bytes: len(broken)},
			{Name: "absent.json", SHA256: shaHex([]byte("{}")), Bytes: 2},
		},
	}
	if err := qaudit.SignManifest(&man, key); err != nil {
		t.Fatal(err)
	}
	manRaw, _ := json.MarshalIndent(man, "", "  ")
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "pack.zip")
	if err := writeZip(zipPath, map[string][]byte{
		"manifest.json":              manRaw,
		"nested/cutover-receipt.json": receiptRaw,
		"notes.txt":                  notes,
		"broken.json":                broken,
	}); err != nil {
		t.Fatal(err)
	}
	snap := covLoad(t, zipPath)
	if !snap.Tamper || len(snap.Members) != 3 {
		t.Fatalf("pack snap = %+v", snap)
	}

	noManifest := filepath.Join(dir, "no-manifest.zip")
	if err := writeZip(noManifest, map[string][]byte{"cutover-receipt.json": receiptRaw}); err != nil {
		t.Fatal(err)
	}
	if snap := covLoad(t, noManifest); !snap.Tamper {
		t.Fatalf("zip without manifest snap = %+v", snap)
	}

	badManifest := filepath.Join(dir, "bad-manifest.zip")
	if err := writeZip(badManifest, map[string][]byte{"manifest.json": []byte("{bad")}); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badManifest); err == nil {
		t.Fatal("zip with malformed manifest loaded")
	}

	tamperedMan := man
	tamperedMan.GeneratedAt = when.Add(time.Hour).Format(time.RFC3339)
	tmRaw, _ := json.Marshal(tamperedMan)
	if snap := covLoad(t, covJSON(t, "manifest.json", tamperedMan)); !snap.Tamper || snap.Kind != KindAuditPack {
		t.Fatalf("tampered manifest snap = %+v", snap)
	}
	_ = tmRaw
	if snap := covLoad(t, covJSON(t, "manifest-ok.json", man)); !snap.Verified || snap.Kind != KindAuditPack {
		t.Fatalf("manifest snap = %+v", snap)
	}
}

func TestLoadCBOMVariants(t *testing.T) {
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "cbom.json")
	if err := writeSignedCBOM(path, seed, groupCompat); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var bom cbom.BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	if snap := covLoad(t, path); !snap.Verified {
		t.Fatalf("signed cbom snap = %+v", snap)
	}
	wrongAlg := bom
	sigCopy := *bom.Signature
	sigCopy.Algorithm = "ML-DSA-65"
	wrongAlg.Signature = &sigCopy
	if snap := covLoad(t, covJSON(t, "cbom-alg.json", wrongAlg)); !snap.Tamper {
		t.Fatalf("wrong algorithm cbom snap = %+v", snap)
	}
	tampered := bom
	tampered.SerialNumber = "urn:uuid:00000000-0000-4000-8000-00000000ffff"
	if snap := covLoad(t, covJSON(t, "cbom-tampered.json", tampered)); !snap.Tamper {
		t.Fatalf("tampered cbom snap = %+v", snap)
	}
}

func TestLoadCIGateFailureAndTamper(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "legacy.conf"), []byte("ssl_protocols TLSv1.1;\nssl_ciphers RC4;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := cigate.Scan(dir, cigate.SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	key := covKey(t)
	att, err := cigate.SignResult(res, key.Seed, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cigate.MarshalAttestation(att)
	if err != nil {
		t.Fatal(err)
	}
	snap := covLoad(t, covWrite(t, "gate.json", raw))
	if !snap.Verified || att.Passed || len(snap.Failures) == 0 {
		t.Fatalf("failed gate snap = %+v passed=%v", snap, att.Passed)
	}
	att.Path = att.Path + "-changed"
	if snap := covLoad(t, covJSON(t, "gate-tampered.json", att)); !snap.Tamper {
		t.Fatalf("tampered gate snap = %+v", snap)
	}
}

func TestLoadUnknownAndReportFallback(t *testing.T) {
	unknown := covWrite(t, "unknown.json", []byte(`{"note":"nothing signed","tls_probes":[{"endpoint":"a:443","negotiated_group":"x25519"}]}`))
	if snap := covLoad(t, unknown); snap.Kind != KindUnknown || len(snap.Unsigned) == 0 {
		t.Fatalf("unknown snap = %+v", snap)
	}
	key := covKey(t)
	rep, err := qaudit.Build(qaudit.Input{
		DataClassification: "test-fixture",
		Scan:               []byte(`{"schema":"quantatest.qscan.v1","tls_probes":[]}`),
		Now:                time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC),
		Algorithm:          pqc.MLDSA87,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rep)
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	delete(generic, "schema")
	snap := covLoad(t, covJSON(t, "no-schema-report.json", generic))
	if snap.Kind != KindReport || !snap.Tamper {
		t.Fatalf("schema-less report snap = %+v", snap)
	}
	generic["signature"] = "AAAA"
	if snap := covLoad(t, covJSON(t, "no-schema-bad.json", generic)); !snap.Tamper {
		t.Fatalf("tampered schema-less report snap = %+v", snap)
	}
}

func TestExplainCLIFormatsAndErrors(t *testing.T) {
	path, _, _ := writeCutover(t, "e.json", "e-1", groupCompat, time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), nil)
	for _, f := range []string{FormatText, FormatMarkdown, FormatJSON} {
		if code := RunExplain([]string{"--file", path, "--format", f}); code != ExitClean {
			t.Errorf("explain %s exit = %d", f, code)
		}
	}
	if code := RunExplain([]string{path, "--format", "xml"}); code != ExitClean {
		t.Errorf("bad format exit = %d", code)
	}
	if code := RunExplain([]string{"--bogus"}); code != ExitUsage {
		t.Errorf("bogus flag exit = %d", code)
	}
	if code := RunExplain([]string{"--file", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Errorf("missing file exit = %d", code)
	}
	if code := RunExplain([]string{covWrite(t, "broken.json", []byte("{"))}); code != 1 {
		t.Errorf("malformed exit = %d", code)
	}
}

func TestDiffCLIFormatsAndErrors(t *testing.T) {
	hybrid := writeScan(t, "h.json", "edge.example:443", groupCompat, "TLS_AES_128_GCM_SHA256", "TLS1.3")
	classical := writeScan(t, "c.json", "edge.example:443", "secp256r1", "TLS_AES_128_GCM_SHA256", "TLS1.3")
	for _, f := range []string{FormatText, FormatMarkdown, FormatJSON} {
		if code := RunDiff([]string{"--before", hybrid, "--after", classical, "--format", f}); code != ExitRegression {
			t.Errorf("diff %s exit = %d", f, code)
		}
	}
	if code := RunDiff([]string{"--before", hybrid, "--after", hybrid, "--format", "xml"}); code != ExitClean {
		t.Errorf("bad format exit = %d", code)
	}
	if code := RunDiff([]string{"--bogus"}); code != ExitUsage {
		t.Errorf("bogus flag exit = %d", code)
	}
	if code := RunDiff([]string{"--before", hybrid, "--after", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Errorf("missing after exit = %d", code)
	}
	if code := RunDiff([]string{"--before", hybrid, "--after", hybrid, "--strict-coverage"}); code != ExitClean {
		t.Errorf("strict coverage exit = %d", code)
	}
}

func TestCertExpiringWindows(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		in   string
		want bool
	}{
		{"", false},
		{"not a date", false},
		{"2026-12-25", true},
		{"2026-12-01 10:00:00", true},
		{"2030-01-01T00:00:00Z", false},
		{"2026-12-30T00:00:00.5Z", true},
	}
	for _, c := range cases {
		if got := certExpiring(c.in, now); got != c.want {
			t.Errorf("certExpiring(%q) = %v, want %v", c.in, got, c.want)
		}
	}
	if _, ok := parseTime("yesterday"); ok {
		t.Error("parseTime accepted garbage")
	}
	certs := appendCert(nil, Cert{Name: "a", NotAfter: "x"})
	certs = appendCert(certs, Cert{Name: "a", NotAfter: "x"})
	if len(certs) != 1 {
		t.Fatalf("duplicate cert kept: %+v", certs)
	}
}

var _ = zip.NewReader
var _ = bytes.TrimSpace
