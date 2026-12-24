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

import "testing"

func TestMeasuredSizes(t *testing.T) {
	msg := []byte("quantatest-measurement")
	for _, alg := range []string{MLDSA65, MLDSA87} {
		seed, pub, err := Generate(alg)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := Sign(alg, seed, msg, ContextWithdrawal)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s public_key_bytes=%d signature_bytes=%d seed_bytes=%d", alg, len(pub), len(sig), len(seed))
	}
}

func BenchmarkGenerate(b *testing.B) {
	for _, alg := range []string{MLDSA65, MLDSA87} {
		b.Run(alg, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				if _, _, err := Generate(alg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	msg := []byte("quantatest-measurement")
	for _, alg := range []string{MLDSA65, MLDSA87} {
		seed, _, err := Generate(alg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(alg, func(b *testing.B) {
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := Sign(alg, seed, msg, ContextWithdrawal); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	msg := []byte("quantatest-measurement")
	for _, alg := range []string{MLDSA65, MLDSA87} {
		seed, pub, err := Generate(alg)
		if err != nil {
			b.Fatal(err)
		}
		sig, err := Sign(alg, seed, msg, ContextWithdrawal)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(alg, func(b *testing.B) {
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := Verify(alg, pub, msg, sig, ContextWithdrawal); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
