// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package cbom

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/scanner"
)

func TestBuildCoversEveryAssetKind(t *testing.T) {
	meta := &scanner.CertMeta{Subject: "CN=edge", Issuer: "CN=edge", NotAfter: "2027-01-01T00:00:00Z", KeyAlgorithm: "ECDSA", KeySize: 256, SignatureAlgorithm: "ECDSA-SHA256"}
	bom := Build([]scanner.Asset{
		{Kind: "certificate", Name: "CN=edge", Location: "a.crt", Certificate: meta},
		{Kind: "certificate", Location: "b.crt"},
		{Kind: "private-key-skipped", Name: "tls.key", Location: "tls.key"},
		{Kind: "tls", Name: "tls", Location: "h:443", Protocol: "tls", Version: "TLS1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768", Certificate: meta, Classification: "hybrid", Properties: map[string]string{"empty": ""}},
		{Kind: "ikev2", Name: "ike", Location: "h:500", Error: "timeout"},
		{Kind: "db-tls", Name: "db", Location: "db:5432"},
		{Kind: "config", Name: "nginx.conf", Location: "nginx.conf", Group: "X25519"},
		{Kind: "artifact", Location: "x"},
	})
	if len(bom.Components) < 9 {
		t.Fatalf("components = %d", len(bom.Components))
	}
	if firstNonEmpty("", "", "x") != "x" || firstNonEmpty() != "" {
		t.Fatal("firstNonEmpty")
	}
}

func TestVerifyAndLoadSeedErrors(t *testing.T) {
	if err := Verify(nil); err == nil {
		t.Fatal("nil bom verified")
	}
	if err := Verify(&BOM{}); err == nil {
		t.Fatal("unsigned bom verified")
	}
	if err := Sign(nil, make([]byte, 32)); err == nil {
		t.Fatal("nil bom signed")
	}
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	if err := Sign(&BOM{}, []byte("short")); err == nil {
		t.Fatal("short seed signed")
	}
	bom := Build(nil)
	if err := Sign(bom, seed); err != nil {
		t.Fatal(err)
	}
	wrongAlg := *bom
	s := *bom.Signature
	s.Algorithm = "ML-DSA-65"
	wrongAlg.Signature = &s
	if err := Verify(&wrongAlg); err == nil {
		t.Fatal("wrong algorithm verified")
	}
	badPub := *bom
	s2 := *bom.Signature
	s2.PublicKey = "%%%"
	badPub.Signature = &s2
	if err := Verify(&badPub); err == nil {
		t.Fatal("bad public key verified")
	}
	badSig := *bom
	s3 := *bom.Signature
	s3.Value = "%%%"
	badSig.Signature = &s3
	if err := Verify(&badSig); err == nil {
		t.Fatal("bad signature verified")
	}
	noCtx := *bom
	s4 := *bom.Signature
	s4.Context = ""
	noCtx.Signature = &s4
	if err := Verify(&noCtx); err != nil {
		t.Fatalf("default context: %v", err)
	}

	dir := t.TempDir()
	for name, body := range map[string][]byte{
		"hex":  []byte(hex.EncodeToString(seed)),
		"b64":  []byte(base64.StdEncoding.EncodeToString(seed)),
		"junk": []byte("nope"),
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadSeed(path)
		if (name == "junk") != (err != nil) {
			t.Errorf("%s seed err = %v", name, err)
		}
	}
	if _, err := LoadSeed(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing seed loaded")
	}
}
