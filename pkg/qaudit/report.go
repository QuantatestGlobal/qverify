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

// Package qaudit builds a signed inventory report.
//
// The default signature is ML-DSA-87, a FIPS 204 algorithm, over the canonical
// JSON of the report body. The algorithm id is inside the signed bytes.
// The context string separates this signature from any other use of the same key.
package qaudit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

// Schema is the report document type.
const Schema = "quantatest.qaudit.v1"

// Limitations is included in every signed report.
const Limitations = "This report has not been independently audited and needs a third-party security review before production use. The signature uses ML-DSA-87, a FIPS 204 algorithm, from the Go standard library, unless the report names another algorithm id."

// MethodologyRef points at the audit method shipped beside the tool.
const MethodologyRef = "docs/SPEC.md"

// Report is the signed document. Signature and PayloadSHA256 are not part of
// the signed bytes.
type Report struct {
	Schema             string          `json:"schema"`
	Generator          string          `json:"generator"`
	Version            string          `json:"version"`
	DataClassification string          `json:"data_classification"`
	GeneratedAt        string          `json:"generated_at"`
	ID                 string          `json:"id"`
	Limitations        string          `json:"limitations"`
	MethodologyRef     string          `json:"methodology_ref"`
	Scan               json.RawMessage `json:"scan"`
	CBOM               json.RawMessage `json:"cbom"`
	Plan               json.RawMessage `json:"plan"`
	Compatibility      json.RawMessage `json:"compatibility"`
	Algorithm          string          `json:"algorithm"`
	Context            string          `json:"context"`
	PublicKey          string          `json:"public_key"`
	PayloadSHA256      string          `json:"payload_sha256"`
	Signature          string          `json:"signature"`
}

// Input is the evidence the operator asks to include.
type Input struct {
	DataClassification string
	Scan               json.RawMessage
	CBOM               json.RawMessage
	Plan               json.RawMessage
	Compatibility      json.RawMessage
	Now                time.Time
	ID                 string
	Algorithm          string
}

// Key material for the report signer. Seed is the private seed for Algorithm.
type Key struct {
	Algorithm string
	Seed      []byte
	Public    []byte
}

// LoadKey reads or creates the report signing key in dir.
func LoadKey(dir string) (Key, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Key{}, err
	}
	path := filepath.Join(dir, "audit."+pqc.DefaultAlgorithm+".seed")
	seed, err := os.ReadFile(path)
	if err != nil {
		if !os.IsNotExist(err) {
			return Key{}, err
		}
		seed, pub, err := pqc.Generate(pqc.DefaultAlgorithm)
		if err != nil {
			return Key{}, err
		}
		if err := os.WriteFile(path, seed, 0o600); err != nil {
			return Key{}, err
		}
		return Key{Algorithm: pqc.DefaultAlgorithm, Seed: seed, Public: pub}, nil
	}
	pub, err := pqc.PublicFromSeed(pqc.DefaultAlgorithm, seed)
	if err != nil {
		return Key{}, err
	}
	return Key{Algorithm: pqc.DefaultAlgorithm, Seed: seed, Public: pub}, nil
}

// Build signs a report. The signed bytes are the canonical JSON of the body
// with signature and payload hash removed.
func Build(in Input, key Key) (*Report, error) {
	if in.Now.IsZero() {
		in.Now = time.Now().UTC()
	}
	if in.ID == "" {
		var b [8]byte
		sum := sha256.Sum256(append(key.Public, []byte(in.Now.Format(time.RFC3339Nano))...))
		copy(b[:], sum[:])
		in.ID = hex.EncodeToString(b[:])
	}
	if in.DataClassification == "" {
		in.DataClassification = "unspecified"
	}
	alg := key.Algorithm
	if alg == "" {
		alg = pqc.MLDSA87
	}
	norm, err := pqc.Normalize(alg)
	if err != nil {
		return nil, err
	}
	if in.Algorithm != "" {
		asked, err := pqc.Normalize(in.Algorithm)
		if err != nil {
			return nil, err
		}
		if asked != norm {
			return nil, fmt.Errorf("qaudit: signing key is %s and the report asked for %s", norm, asked)
		}
	}
	if norm != pqc.MLDSA87 {
		return nil, fmt.Errorf("qaudit: reports are signed with ML-DSA-87 only; refusing %s", norm)
	}
	alg = norm
	rep := &Report{
		Schema:             Schema,
		Generator:          "qaudit",
		Version:            version.Version,
		DataClassification: in.DataClassification,
		GeneratedAt:        in.Now.UTC().Format(time.RFC3339),
		ID:                 in.ID,
		Limitations:        Limitations,
		MethodologyRef:     MethodologyRef,
		Scan:               orNull(in.Scan),
		CBOM:               orNull(in.CBOM),
		Plan:               orNull(in.Plan),
		Compatibility:      orNull(in.Compatibility),
		Algorithm:          alg,
		Context:            pqc.ContextAudit,
		PublicKey:          base64.StdEncoding.EncodeToString(key.Public),
	}
	payload, err := signedPayload(rep)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(payload)
	sig, err := pqc.Sign(alg, key.Seed, payload, pqc.ContextAudit)
	if err != nil {
		return nil, err
	}
	rep.PayloadSHA256 = hex.EncodeToString(sum[:])
	rep.Signature = base64.StdEncoding.EncodeToString(sig)
	return rep, nil
}

// Verify checks the signature on a report using the algorithm id in the body.
func Verify(rep *Report) error {
	payload, err := signedPayload(rep)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != rep.PayloadSHA256 {
		return fmt.Errorf("qaudit: payload hash does not match")
	}
	pub, err := base64.StdEncoding.DecodeString(rep.PublicKey)
	if err != nil {
		return fmt.Errorf("qaudit: public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(rep.Signature)
	if err != nil {
		return fmt.Errorf("qaudit: signature: %w", err)
	}
	if rep.Context == "" {
		return fmt.Errorf("qaudit: missing context")
	}
	alg, err := pqc.Normalize(rep.Algorithm)
	if err != nil {
		return err
	}
	if alg != pqc.MLDSA87 {
		return fmt.Errorf("qaudit: reports are signed with ML-DSA-87 only; refusing %s", alg)
	}
	return pqc.Verify(pqc.MLDSA87, pub, payload, sig, rep.Context)
}

func signedPayload(rep *Report) ([]byte, error) {
	body := struct {
		Schema             string          `json:"schema"`
		Generator          string          `json:"generator"`
		Version            string          `json:"version"`
		DataClassification string          `json:"data_classification"`
		GeneratedAt        string          `json:"generated_at"`
		ID                 string          `json:"id"`
		Limitations        string          `json:"limitations"`
		MethodologyRef     string          `json:"methodology_ref"`
		Scan               json.RawMessage `json:"scan"`
		CBOM               json.RawMessage `json:"cbom"`
		Plan               json.RawMessage `json:"plan"`
		Compatibility      json.RawMessage `json:"compatibility"`
		Algorithm          string          `json:"algorithm"`
		Context            string          `json:"context"`
		PublicKey          string          `json:"public_key"`
	}{
		Schema:             rep.Schema,
		Generator:          rep.Generator,
		Version:            rep.Version,
		DataClassification: rep.DataClassification,
		GeneratedAt:        rep.GeneratedAt,
		ID:                 rep.ID,
		Limitations:        rep.Limitations,
		MethodologyRef:     rep.MethodologyRef,
		Scan:               orNull(rep.Scan),
		CBOM:               orNull(rep.CBOM),
		Plan:               orNull(rep.Plan),
		Compatibility:      orNull(rep.Compatibility),
		Algorithm:          rep.Algorithm,
		Context:            rep.Context,
		PublicKey:          rep.PublicKey,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func orNull(raw json.RawMessage) json.RawMessage {
	if len(bytes.TrimSpace(raw)) == 0 {
		return json.RawMessage("null")
	}
	return raw
}
