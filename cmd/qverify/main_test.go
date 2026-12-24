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

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
	"github.com/QuantatestGlobal/qverify/pkg/verifyai"
)

func TestExplainCLIValidReceipt(t *testing.T) {
	path := writeCLICutover(t, "ok.json", "cli-1", "X25519MLKEM768", time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), nil)
	if code := run([]string{"explain", "--file", path, "--format", "json"}); code != 0 {
		t.Fatalf("explain exit = %d", code)
	}
}

func TestDiffCLIExitCodes(t *testing.T) {
	hybrid := writeCLIScan(t, "hybrid.json", "SecP384r1MLKEM1024")
	classical := writeCLIScan(t, "classical.json", "secp256r1")
	if code := run([]string{"diff", "--before", hybrid, "--after", hybrid}); code != 0 {
		t.Fatalf("clean exit = %d", code)
	}
	if code := run([]string{"diff", "--before", hybrid, "--after", classical}); code != verifyai.ExitRegression {
		t.Fatalf("regression exit = %d", code)
	}

	before := writeCLICutover(t, "a.json", "id-1", "X25519MLKEM768", time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), nil)
	after := writeCLICutover(t, "b.json", "id-1", "X25519MLKEM768", time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC), nil)
	if code := run([]string{"diff", "--before", before, "--after", after}); code != verifyai.ExitTamper {
		t.Fatalf("signer mismatch exit = %d", code)
	}

	path, rec := writeCLICutoverRec(t, "tamper.json", "id-2", "X25519MLKEM768", time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), nil)
	rec.HybridGroup = "secp256r1"
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"explain", path}); code != verifyai.ExitTamper {
		t.Fatalf("tampered explain exit = %d", code)
	}
	good := writeCLICutover(t, "good.json", "id-2", "X25519MLKEM768", time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC), nil)
	if code := run([]string{"diff", "--before", good, "--after", path}); code != verifyai.ExitTamper {
		t.Fatalf("tampered diff exit = %d", code)
	}
}

func TestExplainRequiresFile(t *testing.T) {
	if code := run([]string{"explain"}); code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if code := run([]string{"diff", "--before", "a.json"}); code != 2 {
		t.Fatalf("exit = %d", code)
	}
}

func writeCLICutover(t *testing.T, name, id, group string, when time.Time, key *qaudit.Key) string {
	t.Helper()
	path, _ := writeCLICutoverRec(t, name, id, group, when, key)
	return path
}

func writeCLICutoverRec(t *testing.T, name, id, group string, when time.Time, key *qaudit.Key) (string, qaudit.CutoverReceipt) {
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
			VerifiedGroup: group, OK: true,
		}},
	}
	if err := qaudit.SignCutover(&rec, k); err != nil {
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
	return path, rec
}

func writeCLIScan(t *testing.T, name, group string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	doc := map[string]any{
		"schema":       "quantatest.qscan.v1",
		"generated_at": "2026-12-22T00:00:00Z",
		"tls_probes": []map[string]any{{
			"endpoint":         "edge.example:443",
			"negotiated_group": group,
			"cipher_suite":     "TLS_AES_128_GCM_SHA256",
			"tls_version":      "TLS1.3",
		}},
	}
	raw, _ := json.Marshal(doc)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}
