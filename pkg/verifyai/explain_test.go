// Copyright (c) 2026 Quantatest Global Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package verifyai

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
)

func TestExplainValidMLDSA87Receipt(t *testing.T) {
	path, rec, _ := writeCutover(t, "cutover-ok.json", "rcpt-1", groupCompat, time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), nil)
	brief, snap, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Verified || snap.Tamper {
		t.Fatalf("expected a verified receipt: %+v", snap)
	}
	if snap.Algorithm != pqc.MLDSA87 {
		t.Fatalf("algorithm = %s", snap.Algorithm)
	}
	if snap.SignerFingerprint == "" || snap.SignerFingerprint != fingerprintPublic(rec.PublicKey) {
		t.Fatalf("fingerprint = %s", snap.SignerFingerprint)
	}
	if snap.HostCount != 1 {
		t.Fatalf("host count = %d", snap.HostCount)
	}
	if len(snap.HybridGroups) == 0 || snap.HybridGroups[0] != groupCompat {
		t.Fatalf("groups = %v", snap.HybridGroups)
	}
	text, err := RenderBrief(brief, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Quantatest Global offline proof brief",
		"ML-DSA-87",
		snap.SignerFingerprint,
		"X25519MLKEM768",
		"CNSA 2.0",
		"OMB M-23-02",
		"NIST IR 8547",
		"CMMC SC.L2-3.13.11",
		"Network calls: 0",
		"Quantatest Global",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("brief missing %q\n%s", want, text)
		}
	}
	assertBannedClean(t, text)
	md, err := RenderBrief(brief, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(md, "# Quantatest Global offline proof brief") {
		t.Fatalf("markdown heading: %s", md)
	}
	js, err := RenderBrief(brief, FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Brief
	if err := json.Unmarshal([]byte(js), &decoded); err != nil {
		t.Fatal(err)
	}
	if !decoded.SignatureHolds || decoded.NetworkCalls != 0 {
		t.Fatalf("json brief = %+v", decoded)
	}
}

func TestExplainTamperedPayload(t *testing.T) {
	path, rec, _ := writeCutover(t, "cutover-tamper.json", "rcpt-2", groupCNSA, time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC), nil)
	rec.HybridGroup = "secp256r1"
	rec.Nodes[0].VerifiedGroup = "secp256r1"
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	brief, snap, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Tamper || snap.Verified {
		t.Fatalf("tampered payload verified: %+v", snap)
	}
	text, err := RenderBrief(brief, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "payload hash") && !strings.Contains(strings.ToLower(text), "signature") {
		t.Fatalf("tamper brief: %s", text)
	}
	if brief.SignatureHolds {
		t.Fatal("signature should not hold")
	}
}

func TestExplainUnsignedCBOMAndScan(t *testing.T) {
	dir := t.TempDir()
	cbomPath := filepath.Join(dir, "cbom.json")
	cbom := `{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "metadata": {"timestamp": "2026-12-22T00:00:00Z"},
  "components": [{
    "type": "cryptographic-asset",
    "bom-ref": "ep-1",
    "name": "tls edge",
    "properties": [
      {"name": "quantatest:location", "value": "edge.example:443"},
      {"name": "quantatest:group", "value": "X25519MLKEM768"},
      {"name": "quantatest:cipher", "value": "TLS_AES_128_GCM_SHA256"}
    ]
  }]
}`
	if err := os.WriteFile(cbomPath, []byte(cbom), 0o644); err != nil {
		t.Fatal(err)
	}
	brief, snap, err := Explain(cbomPath)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Kind != KindCBOM || snap.Signed {
		t.Fatalf("cbom snap = %+v", snap)
	}
	if snap.HostCount < 1 {
		t.Fatalf("cbom hosts = %d endpoints=%v", snap.HostCount, snap.Endpoints)
	}
	text, err := RenderBrief(brief, FormatMarkdown)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "unsigned") {
		t.Fatalf("unsigned cbom brief: %s", text)
	}

	scanPath := filepath.Join(dir, "scan.json")
	scan := `{
  "schema": "quantatest.qscan.v1",
  "generated_at": "2026-12-22T01:00:00Z",
  "tls_probes": [{
    "endpoint": "db.internal:443",
    "negotiated_group": "SecP384r1MLKEM1024",
    "cipher_suite": "TLS_AES_256_GCM_SHA384",
    "tls_version": "TLS1.3"
  }]
}`
	if err := os.WriteFile(scanPath, []byte(scan), 0o644); err != nil {
		t.Fatal(err)
	}
	_, scanSnap, err := Explain(scanPath)
	if err != nil {
		t.Fatal(err)
	}
	if scanSnap.Kind != KindScan || len(scanSnap.HybridGroups) == 0 {
		t.Fatalf("scan snap = %+v", scanSnap)
	}
}

func TestExplainSignedCBOM(t *testing.T) {
	dir := t.TempDir()
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "signed-cbom.json")
	if err := writeSignedCBOM(path, seed, groupCompat); err != nil {
		t.Fatal(err)
	}
	_, snap, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Verified || snap.Algorithm != pqc.MLDSA87 {
		t.Fatalf("signed cbom = %+v", snap)
	}
}

func TestExplainSignedReportAndAuditPackZip(t *testing.T) {
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	key := qaudit.Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
	rep, err := qaudit.Build(qaudit.Input{
		DataClassification: "test-fixture",
		Scan:               []byte(`{"schema":"quantatest.qscan.v1","tls_probes":[{"endpoint":"edge.example:443","negotiated_group":"X25519MLKEM768","cipher_suite":"TLS_AES_128_GCM_SHA256","tls_version":"TLS1.3"}]}`),
		CBOM:               []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`),
		Now:                time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC),
		Algorithm:          pqc.MLDSA87,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	reportPath := filepath.Join(dir, "report.json")
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reportPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, snap, err := Explain(reportPath)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Verified || snap.Kind != KindReport {
		t.Fatalf("report snap = %+v", snap)
	}

	receiptPath, rec, _ := writeCutover(t, "pack-receipt.json", "pack-1", groupCompat, time.Date(2026, 12, 22, 15, 5, 0, 0, time.UTC), &key)
	receiptRaw, err := os.ReadFile(receiptPath)
	if err != nil {
		t.Fatal(err)
	}
	_ = rec
	man := qaudit.AuditPackManifest{
		GeneratedAt: time.Date(2026, 12, 22, 15, 6, 0, 0, time.UTC).Format(time.RFC3339),
		Files: []qaudit.PackFile{
			{Name: "cutover-receipt.json", SHA256: shaHex(receiptRaw), Bytes: len(receiptRaw)},
			{Name: "signed-cbom-report.json", SHA256: shaHex(raw), Bytes: len(raw)},
		},
	}
	if err := qaudit.SignManifest(&man, key); err != nil {
		t.Fatal(err)
	}
	manRaw, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	zipPath := filepath.Join(dir, "pack.zip")
	if err := writeZip(zipPath, map[string][]byte{
		"manifest.json":           manRaw,
		"cutover-receipt.json":    receiptRaw,
		"signed-cbom-report.json": raw,
	}); err != nil {
		t.Fatal(err)
	}
	brief, pack, err := Explain(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	if !pack.Verified || pack.Tamper || pack.Kind != KindAuditPackZip {
		t.Fatalf("pack = %+v", pack)
	}
	text, err := RenderBrief(brief, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "ML-DSA-87") {
		t.Fatalf("pack brief: %s", text)
	}

	man.Files[0].SHA256 = strings.Repeat("00", 32)
	if err := qaudit.SignManifest(&man, key); err != nil {
		t.Fatal(err)
	}
	badMan, _ := json.MarshalIndent(man, "", "  ")
	badZip := filepath.Join(dir, "pack-bad.zip")
	if err := writeZip(badZip, map[string][]byte{
		"manifest.json":           badMan,
		"cutover-receipt.json":    receiptRaw,
		"signed-cbom-report.json": raw,
	}); err != nil {
		t.Fatal(err)
	}
	_, badPack, err := Explain(badZip)
	if err != nil {
		t.Fatal(err)
	}
	if !badPack.Tamper {
		t.Fatalf("digest mismatch was not detected: %+v", badPack)
	}
}

func TestExplainCIGateAttestation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.conf"), []byte("ssl_protocols TLSv1.3;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := cigate.Scan(dir, cigate.SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	att, err := cigate.SignResult(res, seed, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := cigate.MarshalAttestation(att)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "cigate-attestation.json")
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_, snap, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Verified || snap.Kind != KindCIGate || snap.Algorithm != pqc.MLDSA87 {
		t.Fatalf("cigate snap = %+v", snap)
	}
}

func TestExplainDoesNotOpenNetwork(t *testing.T) {
	path, _, _ := writeCutover(t, "offline.json", "rcpt-off", groupCompat, time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC), nil)
	brief, _, err := Explain(path)
	if err != nil {
		t.Fatal(err)
	}
	if !brief.Offline || brief.NetworkCalls != 0 || !brief.VerifiedFirst {
		t.Fatalf("brief = %+v", brief)
	}
}

func writeCutover(t *testing.T, name, id, group string, when time.Time, key *qaudit.Key) (string, qaudit.CutoverReceipt, qaudit.Key) {
	t.Helper()
	var k qaudit.Key
	if key != nil {
		k = *key
	} else {
		seed, pub, err := pqc.Generate(pqc.MLDSA87)
		if err != nil {
			t.Fatal(err)
		}
		k = qaudit.Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
	}
	rec := qaudit.CutoverReceipt{
		GeneratedAt: when.UTC().Format(time.RFC3339),
		ID:          id,
		Profile:     "compatibility",
		HybridGroup: group,
		Nodes: []qaudit.CutoverNode{{
			ID: "node-1", Name: "edge", ListenTLS: "127.0.0.1:8443",
			PreviousProfile: "classical", NewProfile: "compatibility",
			VerifiedGroup: group, OK: true,
		}},
	}
	if err := qaudit.SignCutover(&rec, k); err != nil {
		t.Fatal(err)
	}
	if err := qaudit.VerifyCutover(&rec); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path, rec, k
}

func writeSignedCBOM(path string, seed []byte, group string) error {
	doc := map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
		"version":      1,
		"metadata": map[string]any{
			"timestamp": "2026-12-22T00:00:00Z",
			"tools":     map[string]any{"components": []any{}},
		},
		"components": []any{
			map[string]any{
				"type":    "cryptographic-asset",
				"bom-ref": "tls-1",
				"name":    "tls 127.0.0.1:443",
				"cryptoProperties": map[string]any{
					"assetType": "protocol",
				},
				"properties": []any{
					map[string]any{"name": "quantatest:location", "value": "127.0.0.1:443"},
					map[string]any{"name": "quantatest:group", "value": group},
				},
			},
		},
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	return signCBOMFile(path, seed, raw)
}

func shaHex(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func writeZip(path string, files map[string][]byte) error {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			return err
		}
		if _, err := w.Write(body); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

func assertBannedClean(t *testing.T, text string) {
	t.Helper()
	lower := strings.ToLower(text)
	for _, phrase := range bannedPhrases {
		if strings.Contains(lower, strings.ToLower(phrase)) {
			t.Errorf("banned phrase %q in output", phrase)
		}
	}
}
