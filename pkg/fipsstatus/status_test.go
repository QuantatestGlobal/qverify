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

package fipsstatus

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"strings"
	"testing"
)

func TestNoticeWording(t *testing.T) {
	if Notice != "Uses the Go Cryptographic Module (CMVP certificate #5581)" {
		t.Fatalf("notice %q", Notice)
	}
	joined := strings.Join(Lines(), "\n")
	if !strings.Contains(joined, Notice) {
		t.Fatal(joined)
	}
}

func TestMLKEMAndMLDSAOperate(t *testing.T) {
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	ek := dk.EncapsulationKey()
	shared, ct := ek.Encapsulate()
	got, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(shared) != string(got) {
		t.Fatal("ML-KEM shared secret mismatch")
	}
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("quantatest-fips-mldsa87")
	sig, err := priv.Sign(nil, msg, &mldsa.Options{Context: "QuantatestGlobal/fipsstatus/test/v1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := mldsa.Verify(priv.PublicKey(), msg, sig, &mldsa.Options{Context: "QuantatestGlobal/fipsstatus/test/v1"}); err != nil {
		t.Fatal(err)
	}
}

func TestStartupDoesNotPanic(t *testing.T) {
	if err := Startup(); err != nil {
		st := Current()
		if st.Enabled {
			t.Fatal(err)
		}
	}
}

func TestFrozenModuleWhenBuilt(t *testing.T) {
	st := Current()
	if st.BuildValue == ModuleVersion || strings.HasPrefix(st.BuildValue, ModuleVersion+"-") {
		if !st.Enabled {
			t.Fatal("GOFIPS140 build did not enable FIPS 140-3 mode")
		}
		if st.Version != ModuleVersion {
			t.Fatalf("module version %s", st.Version)
		}
	}
}
