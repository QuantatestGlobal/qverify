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

// Package format is the published qsign signature format and its verifier.
// The rules are specified in SPEC.md. This package does not implement a
// signature scheme; it calls pkg/pqc.
package format

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

// Spec is the format identifier carried beside a signature bundle.
const Spec = "quantatest.qsign.signature.v1"

// Payload is the withdrawal-approval document. Field order in the signed
// bytes is the order of this struct: amount, algorithm, asset, destination,
// policy_id, request_id, requested_at.
type Payload struct {
	Amount      string
	Algorithm   string
	Asset       string
	Destination string
	PolicyID    string
	RequestID   string
	RequestedAt string
}

// Bundle is the detached signature a verifier needs.
type Bundle struct {
	Spec             string `json:"spec"`
	CanonicalPayload string `json:"canonical_payload"`
	Algorithm        string `json:"algorithm"`
	Context          string `json:"context"`
	PublicKey        string `json:"public_key"`
	Signature        string `json:"signature"`
}

// Canonical returns the exact UTF-8 bytes that are signed, as a string
// without a trailing newline. HTML escaping is disabled so a destination
// containing '&' is not rewritten.
func Canonical(p Payload) (string, error) {
	alg, err := pqc.Normalize(p.Algorithm)
	if err != nil {
		return "", err
	}
	body := struct {
		Amount      string `json:"amount"`
		Algorithm   string `json:"algorithm"`
		Asset       string `json:"asset"`
		Destination string `json:"destination"`
		PolicyID    string `json:"policy_id"`
		RequestID   string `json:"request_id"`
		RequestedAt string `json:"requested_at"`
	}{
		Amount:      p.Amount,
		Algorithm:   alg,
		Asset:       p.Asset,
		Destination: p.Destination,
		PolicyID:    p.PolicyID,
		RequestID:   p.RequestID,
		RequestedAt: p.RequestedAt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(body); err != nil {
		return "", err
	}
	return string(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

// AlgorithmOf reads the algorithm id from a canonical payload.
func AlgorithmOf(canonical string) (string, error) {
	var got struct {
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal([]byte(canonical), &got); err != nil {
		return "", fmt.Errorf("format: canonical payload is not JSON")
	}
	if got.Algorithm == "" {
		return "", fmt.Errorf("format: signed payload is missing an algorithm id")
	}
	alg, err := pqc.Normalize(got.Algorithm)
	if err != nil {
		return "", err
	}
	if alg != got.Algorithm {
		return "", fmt.Errorf("format: algorithm id must be the canonical form %s", alg)
	}
	return alg, nil
}

// Verify checks one bundle. It rejects a spec mismatch, an algorithm id that
// does not match the payload, an empty context, and a signature that does
// not verify under that algorithm and context.
func Verify(b Bundle) error {
	if b.Spec != Spec {
		return fmt.Errorf("format: spec %q", b.Spec)
	}
	recorded, err := AlgorithmOf(b.CanonicalPayload)
	if err != nil {
		return err
	}
	if b.Algorithm != recorded {
		return errors.New("format: algorithm does not match the signed payload")
	}
	if b.Context == "" {
		return pqc.ErrContext
	}
	pub, err := base64.StdEncoding.DecodeString(b.PublicKey)
	if err != nil {
		return fmt.Errorf("format: public key: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(b.Signature)
	if err != nil {
		return fmt.Errorf("format: signature: %w", err)
	}
	return pqc.Verify(recorded, pub, []byte(b.CanonicalPayload), sig, b.Context)
}
