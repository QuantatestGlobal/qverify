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

package sourcecrypto

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

// SignCBOM adds an ML-DSA-87 signature over the unsigned source-scan CBOM.
func SignCBOM(doc *Document, seed []byte) error {
	if doc == nil {
		return fmt.Errorf("sourcecrypto: nil CBOM")
	}
	unsigned := *doc
	unsigned.Signature = nil
	msg, err := json.Marshal(&unsigned)
	if err != nil {
		return err
	}
	sig, err := pqc.Sign(pqc.MLDSA87, seed, msg, cbom.SignContext)
	if err != nil {
		return err
	}
	pub, err := pqc.PublicFromSeed(pqc.MLDSA87, seed)
	if err != nil {
		return err
	}
	doc.Signature = &cbom.Signature{
		Algorithm: pqc.MLDSA87,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Value:     base64.StdEncoding.EncodeToString(sig),
		Context:   cbom.SignContext,
	}
	return nil
}

// VerifyCBOM checks an ML-DSA-87 signature on a source-scan CBOM.
func VerifyCBOM(doc *Document) error {
	if doc == nil || doc.Signature == nil {
		return fmt.Errorf("sourcecrypto: missing signature")
	}
	if doc.Signature.Algorithm != pqc.MLDSA87 {
		return fmt.Errorf("sourcecrypto: signature algorithm must be ML-DSA-87")
	}
	unsigned := *doc
	unsigned.Signature = nil
	msg, err := json.Marshal(&unsigned)
	if err != nil {
		return err
	}
	pub, err := base64.StdEncoding.DecodeString(doc.Signature.PublicKey)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(doc.Signature.Value)
	if err != nil {
		return err
	}
	ctx := doc.Signature.Context
	if ctx == "" {
		ctx = cbom.SignContext
	}
	return pqc.Verify(pqc.MLDSA87, pub, msg, sig, ctx)
}
