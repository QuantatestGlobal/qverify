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

package cigate

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func TestMLDSA87AttestationRoundTrip(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "clean"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed {
		t.Fatalf("clean fixture failed: %+v", res.Findings)
	}
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	att, err := SignResult(res, seed, time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if att.Algorithm != "ML-DSA-87" || att.Signature == "" || !att.Passed {
		t.Fatalf("attestation %+v", att)
	}
	if err := VerifyAttestation(att); err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalAttestation(att)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestationJSON(raw); err != nil {
		t.Fatal(err)
	}
	att.Passed = false
	if err := VerifyAttestation(att); err == nil {
		t.Fatal("tampered attestation verified")
	}
}
