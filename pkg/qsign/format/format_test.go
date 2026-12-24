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

package format

import (
	"encoding/base64"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func TestCanonicalBytes(t *testing.T) {
	got, err := Canonical(Payload{
		Amount: "0.25", Algorithm: pqc.MLDSA87, Asset: "BTC",
		Destination: "tb1qexample", PolicyID: "p", RequestID: "r",
		RequestedAt: "2026-12-06T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"amount":"0.25","algorithm":"ML-DSA-87","asset":"BTC","destination":"tb1qexample","policy_id":"p","request_id":"r","requested_at":"2026-12-06T00:00:00Z"}`
	if got != want {
		t.Fatalf("canonical\n got %s\nwant %s", got, want)
	}
}

func TestVerifierRejectsTamperAndWrongAlgorithm(t *testing.T) {
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := Canonical(Payload{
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
	b := Bundle{
		Spec: Spec, CanonicalPayload: msg, Algorithm: pqc.MLDSA87,
		Context:   pqc.ContextWithdrawal,
		PublicKey: base64.StdEncoding.EncodeToString(pub), Signature: base64.StdEncoding.EncodeToString(sig),
	}
	if err := Verify(b); err != nil {
		t.Fatal(err)
	}
	b.Algorithm = pqc.MLDSA65
	if err := Verify(b); err == nil {
		t.Fatal("wrong algorithm id was accepted")
	}
	b.Algorithm = pqc.MLDSA87
	b.CanonicalPayload = msg[:len(msg)-1] + `,"x":1}`
	if err := Verify(b); err == nil {
		t.Fatal("tampered payload was accepted")
	}
}
