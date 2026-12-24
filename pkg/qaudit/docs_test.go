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

package qaudit

import (
	"encoding/json"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func TestCutoverAndManifestSignatures(t *testing.T) {
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	key := Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
	rec := &CutoverReceipt{
		ID: "cut-1", Profile: "cnsa2.0", HybridGroup: "SecP384r1MLKEM1024", DurationMS: 12.5,
		Nodes: []CutoverNode{{
			ID: "local-1", Name: "local-1", ListenTLS: "127.0.0.1:9443",
			PreviousProfile: "compatibility", NewProfile: "cnsa2.0",
			VerifiedGroup: "SecP384r1MLKEM1024", LatencyMS: 4.2, OK: true, Detail: "ok",
		}},
	}
	if err := SignCutover(rec, key); err != nil {
		t.Fatal(err)
	}
	if rec.Algorithm != pqc.MLDSA87 || rec.Signature == "" || rec.PayloadSHA256 == "" {
		t.Fatalf("signed receipt %+v", rec)
	}
	if err := VerifyCutover(rec); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]*CutoverReceipt{rec})
	if err != nil {
		t.Fatal(err)
	}
	kind, err := VerifyDocument(raw)
	if err != nil || kind != "cutover-receipts" {
		t.Fatalf("list verify %s %v", kind, err)
	}

	man := &AuditPackManifest{
		Files: []PackFile{{Name: "VERIFY.txt", SHA256: "abc", Bytes: 3}},
	}
	if err := SignManifest(man, key); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(man); err != nil {
		t.Fatal(err)
	}
	manRaw, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	kind, err = VerifyDocument(manRaw)
	if err != nil || kind != "audit-pack" {
		t.Fatalf("manifest verify %s %v", kind, err)
	}

	rec.Signature = rec.Signature[:len(rec.Signature)-2] + "aa"
	if err := VerifyCutover(rec); err == nil {
		t.Fatal("expected tampered receipt to fail")
	}
}
