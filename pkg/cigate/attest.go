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
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

// SignResult writes an ML-DSA-87 attestation over the canonical scan result.
func SignResult(res *Result, seed []byte, now time.Time) (*Attestation, error) {
	if res == nil {
		return nil, fmt.Errorf("cigate: nil result")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	if len(seed) == 0 {
		var err error
		seed, _, err = pqc.Generate(pqc.MLDSA87)
		if err != nil {
			return nil, err
		}
	}
	if len(seed) != 32 {
		return nil, fmt.Errorf("cigate: ML-DSA-87 seed must be 32 bytes")
	}
	resultJSON, err := canonicalResult(res)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(resultJSON)
	pub, err := pqc.PublicFromSeed(pqc.MLDSA87, seed)
	if err != nil {
		return nil, err
	}
	att := &Attestation{
		Schema:       SchemaAttestation,
		Generator:    "qreadiness-ci-gate",
		GeneratedAt:  now.UTC().Format(time.RFC3339),
		Path:         res.Path,
		FailOn:       res.FailOn,
		Passed:       res.Passed,
		FindingCount: len(res.Findings),
		ResultSHA256: hex.EncodeToString(sum[:]),
		Algorithm:    pqc.MLDSA87,
		Context:      SignContext,
		PublicKey:    base64.StdEncoding.EncodeToString(pub),
	}
	payload, err := attestationPayload(att)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(payload)
	sig, err := pqc.Sign(pqc.MLDSA87, seed, payload, SignContext)
	if err != nil {
		return nil, err
	}
	att.PayloadSHA256 = hex.EncodeToString(digest[:])
	att.Signature = base64.StdEncoding.EncodeToString(sig)
	if err := VerifyAttestation(att); err != nil {
		return nil, err
	}
	return att, nil
}

// VerifyAttestation checks an ML-DSA-87 CI gate attestation.
func VerifyAttestation(att *Attestation) error {
	if att == nil {
		return fmt.Errorf("cigate: nil attestation")
	}
	if att.Schema != SchemaAttestation {
		return fmt.Errorf("cigate: schema %s is not a CI gate attestation", att.Schema)
	}
	if att.Algorithm != pqc.MLDSA87 {
		return fmt.Errorf("cigate: attestation is signed with ML-DSA-87 only")
	}
	if att.Context != SignContext {
		return fmt.Errorf("cigate: unexpected context %s", att.Context)
	}
	payload, err := attestationPayload(att)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(payload)
	if hex.EncodeToString(sum[:]) != att.PayloadSHA256 {
		return fmt.Errorf("cigate: payload hash does not match")
	}
	pub, err := base64.StdEncoding.DecodeString(att.PublicKey)
	if err != nil {
		return fmt.Errorf("cigate: public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(att.Signature)
	if err != nil {
		return fmt.Errorf("cigate: signature: %w", err)
	}
	return pqc.Verify(pqc.MLDSA87, pub, payload, sig, SignContext)
}

// VerifyAttestationJSON checks raw attestation JSON.
func VerifyAttestationJSON(raw []byte) error {
	var att Attestation
	if err := json.Unmarshal(raw, &att); err != nil {
		return err
	}
	return VerifyAttestation(&att)
}

// MarshalAttestation encodes an attestation as indented JSON.
func MarshalAttestation(att *Attestation) ([]byte, error) {
	raw, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

func canonicalResult(res *Result) ([]byte, error) {
	clone := *res
	if clone.Findings == nil {
		clone.Findings = []Finding{}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(clone); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func attestationPayload(att *Attestation) ([]byte, error) {
	body := struct {
		Schema       string `json:"schema"`
		Generator    string `json:"generator"`
		GeneratedAt  string `json:"generated_at"`
		Path         string `json:"path"`
		FailOn       string `json:"fail_on"`
		Passed       bool   `json:"passed"`
		FindingCount int    `json:"finding_count"`
		ResultSHA256 string `json:"result_sha256"`
		Algorithm    string `json:"algorithm"`
		Context      string `json:"context"`
		PublicKey    string `json:"public_key"`
	}{
		Schema: att.Schema, Generator: att.Generator, GeneratedAt: att.GeneratedAt,
		Path: att.Path, FailOn: att.FailOn, Passed: att.Passed,
		FindingCount: att.FindingCount, ResultSHA256: att.ResultSHA256,
		Algorithm: att.Algorithm, Context: att.Context, PublicKey: att.PublicKey,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// LoadSeed reads a 32-byte ML-DSA-87 seed from a file. Raw, hex, or base64.
func LoadSeed(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	trim := strings.TrimSpace(string(raw))
	if decoded, err := hex.DecodeString(trim); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trim); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, fmt.Errorf("cigate: seed file must hold a 32-byte ML-DSA-87 seed")
}
