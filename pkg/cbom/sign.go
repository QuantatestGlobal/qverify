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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

// SignContext is the FIPS 204 context for CBOM signatures.
const SignContext = "QuantatestGlobal/qreadiness/cbom/v1"

// Sign adds an ML-DSA-87 signature over the unsigned CBOM JSON.
func Sign(bom *BOM, seed []byte) error {
	if bom == nil {
		return fmt.Errorf("cbom: nil document")
	}
	unsigned := *bom
	unsigned.Signature = nil
	msg, err := json.Marshal(&unsigned)
	if err != nil {
		return err
	}
	sig, err := pqc.Sign(pqc.MLDSA87, seed, msg, SignContext)
	if err != nil {
		return err
	}
	pub, err := pqc.PublicFromSeed(pqc.MLDSA87, seed)
	if err != nil {
		return err
	}
	bom.Signature = &Signature{
		Algorithm: pqc.MLDSA87,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Value:     base64.StdEncoding.EncodeToString(sig),
		Context:   SignContext,
	}
	return nil
}

// Verify checks an ML-DSA-87 CBOM signature.
func Verify(bom *BOM) error {
	if bom == nil || bom.Signature == nil {
		return fmt.Errorf("cbom: missing signature")
	}
	if bom.Signature.Algorithm != pqc.MLDSA87 {
		return fmt.Errorf("cbom: signature algorithm must be ML-DSA-87")
	}
	unsigned := *bom
	unsigned.Signature = nil
	msg, err := json.Marshal(&unsigned)
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(bom.Signature.PublicKey)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(bom.Signature.Value)
	if err != nil {
		return err
	}
	ctx := bom.Signature.Context
	if ctx == "" {
		ctx = SignContext
	}
	return pqc.Verify(pqc.MLDSA87, pub, msg, sig, ctx)
}

// LoadSeed reads a 32-byte ML-DSA-87 seed from a file. The file may contain
// raw bytes or lowercase hex. The seed is not written to the CBOM.
func LoadSeed(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trim := strings.TrimSpace(string(raw))
	if len(raw) == 32 {
		return append([]byte(nil), raw...), nil
	}
	if decoded, err := hex.DecodeString(trim); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	if decoded, err := base64.StdEncoding.DecodeString(trim); err == nil && len(decoded) == 32 {
		return decoded, nil
	}
	return nil, fmt.Errorf("cbom: seed file must hold a 32-byte ML-DSA-87 seed")
}
