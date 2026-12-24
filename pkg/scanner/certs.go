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

package scanner

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"time"
)

func certMeta(c *x509.Certificate) CertMeta {
	if c == nil {
		return CertMeta{}
	}
	meta := CertMeta{
		Subject:            c.Subject.String(),
		Issuer:             c.Issuer.String(),
		NotBefore:          c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:           c.NotAfter.UTC().Format(time.RFC3339),
		KeyAlgorithm:       publicKeyAlgorithm(c),
		KeySize:            publicKeySize(c),
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		Serial:             c.SerialNumber.Text(16),
		DNSNames:           strings.Join(c.DNSNames, ","),
	}
	return meta
}

func publicKeyAlgorithm(c *x509.Certificate) string {
	switch c.PublicKeyAlgorithm {
	case x509.RSA:
		return "RSA"
	case x509.ECDSA:
		return "ECDSA"
	case x509.Ed25519:
		return "Ed25519"
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

func publicKeySize(c *x509.Certificate) int {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N != nil {
			return k.N.BitLen()
		}
	case *ecdsa.PublicKey:
		if k.Curve != nil {
			return k.Curve.Params().BitSize
		}
	case ed25519.PublicKey:
		return 256
	}
	return 0
}

func isPrivatePEMType(typ string) bool {
	u := strings.ToUpper(typ)
	return strings.Contains(u, "PRIVATE KEY") || strings.Contains(u, "PRIVATEKEY")
}

// parsePublicCerts extracts X.509 certificates from PEM or DER bytes.
// PEM blocks whose type names a private key are skipped without inspecting
// the body.
func parsePublicCerts(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	rest := raw
	sawPEM := false
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if isPrivatePEMType(block.Type) {
			continue
		}
		if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
			if certs := extractCertsFromDER(block.Bytes); len(certs) > 0 {
				out = append(out, certs...)
			}
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err == nil {
			out = append(out, cert)
		}
	}
	if sawPEM {
		return out
	}
	if cert, err := x509.ParseCertificate(raw); err == nil {
		return []*x509.Certificate{cert}
	}
	return extractCertsFromDER(raw)
}

func extractCertsFromDER(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	seen := map[string]bool{}
	walkASN1(raw, func(der []byte) {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		id := hex.EncodeToString(cert.Raw[:min(16, len(cert.Raw))])
		if seen[id] {
			return
		}
		seen[id] = true
		out = append(out, cert)
	})
	return out
}

func walkASN1(raw []byte, fn func([]byte)) {
	rest := raw
	for len(rest) > 0 {
		var val asn1.RawValue
		next, err := asn1.Unmarshal(rest, &val)
		if err != nil {
			return
		}
		if val.Class == asn1.ClassUniversal && val.Tag == asn1.TagSequence && len(val.FullBytes) > 32 {
			fn(val.FullBytes)
		}
		if len(val.Bytes) > 0 && (val.IsCompound || val.Class != asn1.ClassUniversal) {
			walkASN1(val.Bytes, fn)
		}
		if len(next) >= len(rest) {
			return
		}
		rest = next
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
