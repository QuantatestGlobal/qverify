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
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func TestSignedReportRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	again, err := LoadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(key.Seed) != string(again.Seed) {
		t.Fatal("key was not persisted")
	}
	when := time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)
	rep, err := Build(Input{
		DataClassification: "test-fixture",
		Scan:               []byte(`{"schema":"quantatest.qscan.v1","findings":[]}`),
		Plan:               []byte(`{"schema":"quantatest.qplan.v1","executes_changes":false}`),
		Compatibility:      []byte(`{"passed":true,"negotiated_group":"X25519MLKEM768"}`),
		Now:                when,
		ID:                 "aabbccddeeff0011",
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(rep); err != nil {
		t.Fatal(err)
	}
	if rep.Algorithm != pqc.MLDSA87 {
		t.Fatalf("algorithm %s", rep.Algorithm)
	}
	badKey := key
	badKey.Algorithm = pqc.MLDSA65
	if _, err := Build(Input{Now: when, ID: "other"}, badKey); err == nil || !strings.Contains(err.Error(), "ML-DSA-87 only") {
		t.Fatalf("build 65: %v", err)
	}
	rep.Context = pqc.ContextWithdrawal
	if err := Verify(rep); err == nil {
		t.Fatal("audit signature verified under the withdrawal context")
	}
	rep.Context = pqc.ContextAudit
	if err := Verify(rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(rep.Limitations, "third-party security review") {
		t.Fatal("limitations missing")
	}
}
