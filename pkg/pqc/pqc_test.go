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

package pqc

import (
	"bytes"
	"errors"
	"testing"
)

func TestDefaultIsMLDSA87(t *testing.T) {
	if DefaultAlgorithm != MLDSA87 {
		t.Fatalf("default = %s", DefaultAlgorithm)
	}
	got, err := Normalize("")
	if err != nil || got != MLDSA87 {
		t.Fatalf("normalize empty = %s %v", got, err)
	}
}

func TestSignVerifyContextAndAlgorithmSeparation(t *testing.T) {
	for _, alg := range []string{MLDSA65, MLDSA87} {
		t.Run(alg, func(t *testing.T) {
			seed, pub, err := Generate(alg)
			if err != nil {
				t.Fatal(err)
			}
			if len(seed) != 32 {
				t.Fatalf("seed length = %d", len(seed))
			}
			again, err := PublicFromSeed(alg, seed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(pub, again) {
				t.Fatal("public key from seed did not match")
			}
			msg := []byte(`{"algorithm":"` + alg + `","amount":"1"}`)
			sig, err := Sign(alg, seed, msg, ContextWithdrawal)
			if err != nil {
				t.Fatal(err)
			}
			if err := Verify(alg, pub, msg, sig, ContextWithdrawal); err != nil {
				t.Fatal(err)
			}
			other := MLDSA65
			if alg == MLDSA65 {
				other = MLDSA87
			}
			if err := Verify(other, pub, msg, sig, ContextWithdrawal); err == nil {
				t.Fatal("signature verified under a different algorithm")
			}
			if err := Verify(alg, pub, msg, sig, ContextAudit); err == nil {
				t.Fatal("signature verified under a different context")
			}
			if _, err := Sign(alg, seed, msg, ""); !errors.Is(err, ErrContext) {
				t.Fatalf("empty context error = %v", err)
			}
		})
	}
}

func TestSLHDSARefusesToSubstitute(t *testing.T) {
	if Available(SLHDSA) {
		t.Fatal("SLH-DSA unexpectedly available")
	}
	if _, _, err := Generate(SLHDSA); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("generate err = %v", err)
	}
	seed, pub, err := Generate(MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("do-not-relabel")
	sig, err := Sign(MLDSA87, seed, msg, ContextWithdrawal)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(SLHDSA, pub, msg, sig, ContextWithdrawal); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("verify SLH-DSA err = %v", err)
	}
	if _, err := Normalize("not-an-algorithm"); !errors.Is(err, ErrAlgorithm) {
		t.Fatalf("normalize err = %v", err)
	}
}
