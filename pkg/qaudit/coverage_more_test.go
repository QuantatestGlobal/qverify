// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package qaudit

import (
	"encoding/json"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func covKey(t *testing.T) Key {
	t.Helper()
	seed, pub, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	return Key{Algorithm: pqc.MLDSA87, Seed: seed, Public: pub}
}

func TestSigningRejectsMissingAndWrongAlgorithm(t *testing.T) {
	key := covKey(t)
	bad := Key{Algorithm: pqc.MLDSA65, Seed: key.Seed, Public: key.Public}
	unknown := Key{Algorithm: "RSA", Seed: key.Seed, Public: key.Public}
	if err := SignCutover(nil, key); err == nil {
		t.Fatal("nil cutover signed")
	}
	if err := SignManifest(nil, key); err == nil {
		t.Fatal("nil manifest signed")
	}
	if err := SignCutover(&CutoverReceipt{}, bad); err == nil {
		t.Fatal("ML-DSA-65 cutover signed")
	}
	if err := SignManifest(&AuditPackManifest{}, unknown); err == nil {
		t.Fatal("unknown algorithm manifest signed")
	}
	short := Key{Algorithm: pqc.MLDSA87, Seed: []byte("short"), Public: key.Public}
	if err := SignCutover(&CutoverReceipt{}, short); err == nil {
		t.Fatal("short seed signed cutover")
	}
	if err := SignManifest(&AuditPackManifest{}, short); err == nil {
		t.Fatal("short seed signed manifest")
	}
	if err := VerifyCutover(nil); err == nil {
		t.Fatal("nil cutover verified")
	}
	if err := VerifyManifest(nil); err == nil {
		t.Fatal("nil manifest verified")
	}
	if err := VerifyCutover(&CutoverReceipt{Schema: "other"}); err == nil {
		t.Fatal("wrong cutover schema verified")
	}
	if err := VerifyManifest(&AuditPackManifest{Schema: "other"}); err == nil {
		t.Fatal("wrong manifest schema verified")
	}

	rec := &CutoverReceipt{ID: "x"}
	if err := SignCutover(rec, key); err != nil {
		t.Fatal(err)
	}
	badCtx := *rec
	badCtx.Context = "other"
	if err := VerifyCutover(&badCtx); err == nil {
		t.Fatal("wrong context verified")
	}
	badAlg := *rec
	badAlg.Algorithm = pqc.MLDSA65
	if err := VerifyCutover(&badAlg); err == nil {
		t.Fatal("wrong algorithm verified")
	}
	badPub := *rec
	badPub.PublicKey = "%%%"
	if err := VerifyCutover(&badPub); err == nil {
		t.Fatal("bad public key verified")
	}
	badSig := *rec
	badSig.Signature = "%%%"
	if err := VerifyCutover(&badSig); err == nil {
		t.Fatal("bad signature encoding verified")
	}
	badHash := *rec
	badHash.PayloadSHA256 = "00"
	if err := VerifyCutover(&badHash); err == nil {
		t.Fatal("bad payload hash verified")
	}
	noSig := *rec
	noSig.Signature = ""
	if err := VerifyCutover(&noSig); err == nil {
		t.Fatal("missing signature verified")
	}

	man := &AuditPackManifest{}
	if err := SignManifest(man, key); err != nil {
		t.Fatal(err)
	}
	manBad := *man
	manBad.Context = "other"
	if err := VerifyManifest(&manBad); err == nil {
		t.Fatal("wrong manifest context verified")
	}
}

func TestVerifyDocumentVariants(t *testing.T) {
	key := covKey(t)
	if _, err := VerifyDocument([]byte("  ")); err == nil {
		t.Fatal("empty document verified")
	}
	if _, err := VerifyDocument([]byte("[{")); err == nil {
		t.Fatal("malformed list verified")
	}
	if kind, err := VerifyDocument([]byte("[]")); err != nil || kind != "cutover-receipts" {
		t.Fatalf("empty list = %s %v", kind, err)
	}
	if _, err := VerifyDocument([]byte("{")); err == nil {
		t.Fatal("malformed object verified")
	}
	rec := &CutoverReceipt{ID: "y"}
	if err := SignCutover(rec, key); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(rec)
	if kind, err := VerifyDocument(raw); err != nil || kind != "cutover" {
		t.Fatalf("cutover = %s %v", kind, err)
	}
	bad := *rec
	bad.ID = "z"
	badRaw, _ := json.Marshal([]CutoverReceipt{*rec, bad})
	if kind, err := VerifyDocument(badRaw); err == nil || kind != "cutover-receipts" {
		t.Fatalf("tampered list = %s %v", kind, err)
	}
	for _, schema := range []string{Schema, SchemaCutover, SchemaAuditPack, ""} {
		doc, _ := json.Marshal(map[string]any{"schema": schema, "nodes": "wrong-type", "files": "wrong-type"})
		if _, err := VerifyDocument(doc); err == nil {
			t.Errorf("schema %q with wrong types verified", schema)
		}
	}
	if _, err := jsonIndent(map[string]any{"a": 1}); err != nil {
		t.Fatal(err)
	}
	var dst map[string]any
	if err := jsonUnmarshal([]byte(`{"a":1}`), &dst); err != nil || dst["a"] == nil {
		t.Fatal("jsonUnmarshal")
	}
}
