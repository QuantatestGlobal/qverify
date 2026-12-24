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

package cbom

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/scanner"
)

func TestBuildCycloneDX16(t *testing.T) {
	bom := Build([]scanner.Asset{{
		Kind:           "ssh",
		Name:           "ssh 127.0.0.1:22",
		Location:       "127.0.0.1:22",
		Protocol:       "ssh",
		Version:        "SSH-2.0-OpenSSH_9.9",
		Classification: scanner.ClassHybrid,
		Algorithms:     []string{"mlkem768x25519-sha256", "ssh-ed25519"},
		Properties:     map[string]string{"kex": "mlkem768x25519-sha256"},
	}})
	if bom.BOMFormat != "CycloneDX" || bom.SpecVersion != "1.6" {
		t.Fatalf("header = %+v", bom)
	}
	if len(bom.Components) == 0 {
		t.Fatal("empty cbom")
	}
	if bom.Components[0].Type != "cryptographic-asset" {
		t.Fatalf("type = %s", bom.Components[0].Type)
	}
	raw, err := Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
}

func TestCBOMOmitsPrivateKeyMaterial(t *testing.T) {
	dir := t.TempDir()
	keyPEM := []byte("-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIUniquePrivateKeyBytesForLeakTest0123456789abcdef\n-----END EC PRIVATE KEY-----\n")
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	assets, err := scanner.ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Marshal(Build(assets))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "PRIVATE KEY") || strings.Contains(text, "UniquePrivateKeyBytesForLeakTest") {
		t.Fatalf("cbom leaked private key material: %s", text)
	}
}

func TestMLDSA87SignAndVerify(t *testing.T) {
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	seedPath := filepath.Join(dir, "seed")
	if err := os.WriteFile(seedPath, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSeed(seedPath)
	if err != nil {
		t.Fatal(err)
	}
	bom := Build([]scanner.Asset{{Kind: "tls", Name: "tls", Location: "127.0.0.1:443", Protocol: "tls", Version: "TLS1.3"}})
	if err := Sign(bom, loaded); err != nil {
		t.Fatal(err)
	}
	if bom.Signature == nil || bom.Signature.Algorithm != "ML-DSA-87" {
		t.Fatalf("signature = %+v", bom.Signature)
	}
	raw, err := Marshal(bom)
	if err != nil {
		t.Fatal(err)
	}
	var round BOM
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	if err := Verify(&round); err != nil {
		t.Fatal(err)
	}
}
