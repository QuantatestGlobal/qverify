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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
)

func TestDiffCleanAndImproved(t *testing.T) {
	before := writeScan(t, "before-classical.json", "edge.example:443", "secp256r1", "TLS_AES_128_GCM_SHA256", "TLS1.3")
	after := writeScan(t, "after-hybrid.json", "edge.example:443", groupCompat, "TLS_AES_128_GCM_SHA256", "TLS1.3")
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitClean {
		t.Fatalf("improved exit = %d tamper=%v regressions=%v", diff.ExitCode, diff.Tamper, diff.Regressions)
	}
	if diff.Outcome != "improved" {
		t.Fatalf("outcome = %s", diff.Outcome)
	}

	same, err := Diff(after, after)
	if err != nil {
		t.Fatal(err)
	}
	if same.ExitCode != ExitClean || same.Outcome != "clean" {
		t.Fatalf("clean diff = %+v", same)
	}
}

func TestDiffDowngradeRegression(t *testing.T) {
	before := writeScan(t, "hybrid.json", "edge.example:443", groupCNSA, "TLS_AES_256_GCM_SHA384", "TLS1.3")
	after := writeScan(t, "classical.json", "edge.example:443", "secp256r1", "TLS_AES_256_GCM_SHA384", "TLS1.3")
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitRegression {
		t.Fatalf("downgrade exit = %d outcome=%s regressions=%v tamper=%v", diff.ExitCode, diff.Outcome, diff.Regressions, diff.Tamper)
	}
	found := false
	for _, c := range diff.Regressions {
		if c.Kind == "downgrade" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing downgrade: %+v", diff.Regressions)
	}
	text, err := RenderDiff(diff, FormatText)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "SecP384r1MLKEM1024") || !strings.Contains(text, "secp256r1") {
		t.Fatalf("diff text: %s", text)
	}
	assertBannedClean(t, text)
}

func TestDiffWeakCipherRegression(t *testing.T) {
	before := writeScan(t, "strong.json", "edge.example:443", groupCompat, "TLS_AES_128_GCM_SHA256", "TLS1.3")
	after := writeScan(t, "weak.json", "edge.example:443", groupCompat, "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS1.0")
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitRegression {
		t.Fatalf("weak cipher exit = %d %+v", diff.ExitCode, diff)
	}
}

func TestDiffTamperedPayloadExit(t *testing.T) {
	before, rec, key := writeCutover(t, "before.json", "chain-1", groupCompat, time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), nil)
	after, rec2, _ := writeCutover(t, "after.json", "chain-1", groupCompat, time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC), &key)
	rec2.HybridGroup = groupCNSA
	raw, _ := json.MarshalIndent(rec2, "", "  ")
	if err := os.WriteFile(after, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = rec
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitTamper {
		t.Fatalf("tamper exit = %d %+v", diff.ExitCode, diff)
	}
}

func TestDiffSignerMismatch(t *testing.T) {
	before, _, _ := writeCutover(t, "signer-a.json", "same-id", groupCompat, time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), nil)
	after, _, _ := writeCutover(t, "signer-b.json", "same-id", groupCompat, time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC), nil)
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitTamper {
		t.Fatalf("signer mismatch exit = %d %+v", diff.ExitCode, diff)
	}
	found := false
	for _, c := range diff.Tamper {
		if c.Kind == "signer-mismatch" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected signer mismatch: %+v", diff.Tamper)
	}
}

func TestDiffMissingReceiptAndTimestamp(t *testing.T) {
	_, rec1, key := writeCutover(t, "r1.json", "keep", groupCompat, time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), nil)
	_, rec2, _ := writeCutover(t, "r2.json", "drop", groupCompat, time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC), &key)
	before := filepath.Join(t.TempDir(), "chain-before.json")
	after := filepath.Join(t.TempDir(), "chain-after.json")
	writeJSON(t, before, []qaudit.CutoverReceipt{rec1, rec2})
	writeJSON(t, after, []qaudit.CutoverReceipt{rec1})
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if diff.ExitCode != ExitTamper {
		t.Fatalf("missing receipt exit = %d %+v", diff.ExitCode, diff)
	}

	_, later, _ := writeCutover(t, "later.json", "keep", groupCompat, time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC), &key)
	rewound := filepath.Join(t.TempDir(), "rewound.json")
	writeJSON(t, rewound, later)
	beforeOne := filepath.Join(t.TempDir(), "before-one.json")
	writeJSON(t, beforeOne, rec1)
	timeDiff, err := Diff(beforeOne, rewound)
	if err != nil {
		t.Fatal(err)
	}
	if timeDiff.ExitCode != ExitTamper {
		t.Fatalf("timestamp exit = %d %+v", timeDiff.ExitCode, timeDiff)
	}
}

func TestDiffExitCodesDocumented(t *testing.T) {
	if ExitClean != 0 || ExitRegression != 2 || ExitTamper != 3 {
		t.Fatalf("exit codes clean=%d regression=%d tamper=%d", ExitClean, ExitRegression, ExitTamper)
	}
}

func writeScan(t *testing.T, name, endpoint, group, cipher, version string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	doc := map[string]any{
		"schema":       "quantatest.qscan.v1",
		"generated_at": "2026-12-22T00:00:00Z",
		"tls_probes": []map[string]any{{
			"endpoint":         endpoint,
			"reachable":        true,
			"negotiated_group": group,
			"cipher_suite":     cipher,
			"tls_version":      version,
		}},
	}
	writeJSON(t, path, doc)
	return path
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func signCBOMFile(path string, seed, unsigned []byte) error {
	var bom cbom.BOM
	if err := json.Unmarshal(unsigned, &bom); err != nil {
		return err
	}
	if err := cbom.Sign(&bom, seed); err != nil {
		return err
	}
	raw, err := cbom.Marshal(&bom)
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func TestLoadUsesRealMLDSA87(t *testing.T) {
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("quantatest-verifyai-real")
	sig, err := pqc.Sign(pqc.MLDSA87, seed, msg, pqc.ContextAudit)
	if err != nil {
		t.Fatal(err)
	}
	if err := pqc.Verify(pqc.MLDSA87, pub, msg, sig, pqc.ContextAudit); err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x01
	if err := pqc.Verify(pqc.MLDSA87, pub, msg, sig, pqc.ContextAudit); err == nil {
		t.Fatal("tampered ML-DSA-87 signature verified")
	}
}
