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
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

const (
	// SchemaCutover is the signed fleet crypto-agility receipt.
	SchemaCutover = "quantatest.qconsole.cutover.v1"
	// SchemaAuditPack is the signed offline auditor-pack manifest.
	SchemaAuditPack = "quantatest.qconsole.audit-pack.v1"
	// ContextCutover is the FIPS 204 context for cutover receipts.
	ContextCutover = "QuantatestGlobal/qconsole/fleet-cutover/v1"
	// ContextAuditPack is the FIPS 204 context for audit-pack manifests.
	ContextAuditPack = "QuantatestGlobal/qconsole/audit-pack/v1"
)

// CutoverNode is one node's live result from a fleet crypto-agility switch.
type CutoverNode struct {
	ID              string  `json:"id"`
	Name            string  `json:"name"`
	ListenTLS       string  `json:"listen_tls"`
	PreviousProfile string  `json:"previous_profile"`
	NewProfile      string  `json:"new_profile"`
	VerifiedGroup   string  `json:"verified_group"`
	LatencyMS       float64 `json:"latency_ms"`
	OK              bool    `json:"ok"`
	Detail          string  `json:"detail"`
}

// CutoverReceipt is the ML-DSA-87 signed record of one fleet cutover.
type CutoverReceipt struct {
	Schema        string        `json:"schema"`
	Generator     string        `json:"generator"`
	Version       string        `json:"version"`
	GeneratedAt   string        `json:"generated_at"`
	ID            string        `json:"id"`
	Profile       string        `json:"profile"`
	HybridGroup   string        `json:"hybrid_group"`
	DurationMS    float64       `json:"duration_ms"`
	Nodes         []CutoverNode `json:"nodes"`
	Algorithm     string        `json:"algorithm"`
	Context       string        `json:"context"`
	PublicKey     string        `json:"public_key"`
	PayloadSHA256 string        `json:"payload_sha256"`
	Signature     string        `json:"signature"`
}

// PackFile is one hashed member of an offline auditor pack.
type PackFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

// AuditPackManifest is the ML-DSA-87 signed inventory of an auditor pack.
type AuditPackManifest struct {
	Schema        string     `json:"schema"`
	Generator     string     `json:"generator"`
	Version       string     `json:"version"`
	GeneratedAt   string     `json:"generated_at"`
	Files         []PackFile `json:"files"`
	Algorithm     string     `json:"algorithm"`
	Context       string     `json:"context"`
	PublicKey     string     `json:"public_key"`
	PayloadSHA256 string     `json:"payload_sha256"`
	Signature     string     `json:"signature"`
}

// SignCutover fills algorithm, hash, and ML-DSA-87 signature on rec.
func SignCutover(rec *CutoverReceipt, key Key) error {
	if rec == nil {
		return fmt.Errorf("qaudit: cutover receipt is missing")
	}
	if rec.Schema == "" {
		rec.Schema = SchemaCutover
	}
	if rec.Generator == "" {
		rec.Generator = "qaudit"
	}
	if rec.Version == "" {
		rec.Version = version.Version
	}
	if rec.GeneratedAt == "" {
		rec.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.Nodes == nil {
		rec.Nodes = []CutoverNode{}
	}
	if err := attachKey(&rec.Algorithm, &rec.Context, &rec.PublicKey, key, ContextCutover); err != nil {
		return err
	}
	payload, err := cutoverPayload(rec)
	if err != nil {
		return err
	}
	return seal(payload, key, rec.Context, &rec.PayloadSHA256, &rec.Signature)
}

// VerifyCutover checks the ML-DSA-87 signature on a cutover receipt.
func VerifyCutover(rec *CutoverReceipt) error {
	if rec == nil {
		return fmt.Errorf("qaudit: cutover receipt is missing")
	}
	if rec.Schema != SchemaCutover {
		return fmt.Errorf("qaudit: cutover schema %s is not recognized", rec.Schema)
	}
	payload, err := cutoverPayload(rec)
	if err != nil {
		return err
	}
	return openSeal(payload, rec.Algorithm, rec.Context, rec.PublicKey, rec.PayloadSHA256, rec.Signature, ContextCutover)
}

// SignManifest fills algorithm, hash, and ML-DSA-87 signature on man.
func SignManifest(man *AuditPackManifest, key Key) error {
	if man == nil {
		return fmt.Errorf("qaudit: audit-pack manifest is missing")
	}
	if man.Schema == "" {
		man.Schema = SchemaAuditPack
	}
	if man.Generator == "" {
		man.Generator = "qaudit"
	}
	if man.Version == "" {
		man.Version = version.Version
	}
	if man.GeneratedAt == "" {
		man.GeneratedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if man.Files == nil {
		man.Files = []PackFile{}
	}
	if err := attachKey(&man.Algorithm, &man.Context, &man.PublicKey, key, ContextAuditPack); err != nil {
		return err
	}
	payload, err := manifestPayload(man)
	if err != nil {
		return err
	}
	return seal(payload, key, man.Context, &man.PayloadSHA256, &man.Signature)
}

// VerifyManifest checks the ML-DSA-87 signature on an audit-pack manifest.
func VerifyManifest(man *AuditPackManifest) error {
	if man == nil {
		return fmt.Errorf("qaudit: audit-pack manifest is missing")
	}
	if man.Schema != SchemaAuditPack {
		return fmt.Errorf("qaudit: audit-pack schema %s is not recognized", man.Schema)
	}
	payload, err := manifestPayload(man)
	if err != nil {
		return err
	}
	return openSeal(payload, man.Algorithm, man.Context, man.PublicKey, man.PayloadSHA256, man.Signature, ContextAuditPack)
}

// VerifyDocument checks a qaudit report, a cutover receipt, a receipt list, or an audit-pack manifest.
func VerifyDocument(raw []byte) (string, error) {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return "", fmt.Errorf("qaudit: document is empty")
	}
	if trim[0] == '[' {
		var recs []CutoverReceipt
		if err := json.Unmarshal(trim, &recs); err != nil {
			return "", fmt.Errorf("qaudit: receipt list: %w", err)
		}
		if len(recs) == 0 {
			return "cutover-receipts", nil
		}
		for i := range recs {
			if err := VerifyCutover(&recs[i]); err != nil {
				return "cutover-receipts", fmt.Errorf("receipt %d: %w", i, err)
			}
		}
		return "cutover-receipts", nil
	}
	var probe struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(trim, &probe); err != nil {
		return "", err
	}
	switch probe.Schema {
	case Schema:
		var rep Report
		if err := json.Unmarshal(trim, &rep); err != nil {
			return "", err
		}
		return "report", Verify(&rep)
	case SchemaCutover:
		var rec CutoverReceipt
		if err := json.Unmarshal(trim, &rec); err != nil {
			return "", err
		}
		return "cutover", VerifyCutover(&rec)
	case SchemaAuditPack:
		var man AuditPackManifest
		if err := json.Unmarshal(trim, &man); err != nil {
			return "", err
		}
		return "audit-pack", VerifyManifest(&man)
	default:
		var rep Report
		if err := json.Unmarshal(trim, &rep); err != nil {
			return "", err
		}
		return "report", Verify(&rep)
	}
}

func attachKey(alg, context, public *string, key Key, wantContext string) error {
	norm, err := pqc.Normalize(key.Algorithm)
	if err != nil {
		return err
	}
	if norm != pqc.MLDSA87 {
		return fmt.Errorf("qaudit: documents are signed with ML-DSA-87 only; refusing %s", norm)
	}
	*alg = norm
	*context = wantContext
	*public = base64.StdEncoding.EncodeToString(key.Public)
	return nil
}

func seal(payload []byte, key Key, context string, digest, signature *string) error {
	sum := sha256.Sum256(payload)
	sig, err := pqc.Sign(pqc.MLDSA87, key.Seed, payload, context)
	if err != nil {
		return err
	}
	*digest = hex.EncodeToString(sum[:])
	*signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func openSeal(payload []byte, alg, context, public, digest, signature, wantContext string) error {
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != digest {
		return fmt.Errorf("qaudit: payload hash does not match")
	}
	if context == "" {
		return fmt.Errorf("qaudit: missing context")
	}
	if context != wantContext {
		return fmt.Errorf("qaudit: unexpected context %s", context)
	}
	norm, err := pqc.Normalize(alg)
	if err != nil {
		return err
	}
	if norm != pqc.MLDSA87 {
		return fmt.Errorf("qaudit: documents are signed with ML-DSA-87 only; refusing %s", norm)
	}
	pub, err := base64.StdEncoding.DecodeString(public)
	if err != nil {
		return fmt.Errorf("qaudit: public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return fmt.Errorf("qaudit: signature: %w", err)
	}
	return pqc.Verify(pqc.MLDSA87, pub, payload, sig, context)
}

func cutoverPayload(rec *CutoverReceipt) ([]byte, error) {
	body := struct {
		Schema      string        `json:"schema"`
		Generator   string        `json:"generator"`
		Version     string        `json:"version"`
		GeneratedAt string        `json:"generated_at"`
		ID          string        `json:"id"`
		Profile     string        `json:"profile"`
		HybridGroup string        `json:"hybrid_group"`
		DurationMS  float64       `json:"duration_ms"`
		Nodes       []CutoverNode `json:"nodes"`
		Algorithm   string        `json:"algorithm"`
		Context     string        `json:"context"`
		PublicKey   string        `json:"public_key"`
	}{
		Schema: rec.Schema, Generator: rec.Generator, Version: rec.Version,
		GeneratedAt: rec.GeneratedAt, ID: rec.ID, Profile: rec.Profile,
		HybridGroup: rec.HybridGroup, DurationMS: rec.DurationMS, Nodes: rec.Nodes,
		Algorithm: rec.Algorithm, Context: rec.Context, PublicKey: rec.PublicKey,
	}
	if body.Nodes == nil {
		body.Nodes = []CutoverNode{}
	}
	return canonicalJSON(body)
}

func manifestPayload(man *AuditPackManifest) ([]byte, error) {
	body := struct {
		Schema      string     `json:"schema"`
		Generator   string     `json:"generator"`
		Version     string     `json:"version"`
		GeneratedAt string     `json:"generated_at"`
		Files       []PackFile `json:"files"`
		Algorithm   string     `json:"algorithm"`
		Context     string     `json:"context"`
		PublicKey   string     `json:"public_key"`
	}{
		Schema: man.Schema, Generator: man.Generator, Version: man.Version,
		GeneratedAt: man.GeneratedAt, Files: man.Files,
		Algorithm: man.Algorithm, Context: man.Context, PublicKey: man.PublicKey,
	}
	if body.Files == nil {
		body.Files = []PackFile{}
	}
	return canonicalJSON(body)
}

func canonicalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}
