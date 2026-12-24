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
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/scanner"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

// BOM is a CycloneDX 1.6 cryptographic bill of materials.
type BOM struct {
	BOMFormat       string          `json:"bomFormat"`
	SpecVersion     string          `json:"specVersion"`
	SerialNumber    string          `json:"serialNumber"`
	Version         int             `json:"version"`
	Metadata        Metadata        `json:"metadata"`
	Components      []Component     `json:"components"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities,omitempty"`
	Signature       *Signature      `json:"signature,omitempty"`
}

// Vulnerability is a CycloneDX 1.6 vulnerability linked to a component.
type Vulnerability struct {
	BOMRef         string        `json:"bom-ref,omitempty"`
	ID             string        `json:"id"`
	Source         VulnSource    `json:"source"`
	Ratings        []VulnRating  `json:"ratings,omitempty"`
	Description    string        `json:"description,omitempty"`
	Recommendation string        `json:"recommendation,omitempty"`
	Affects        []VulnAffects `json:"affects,omitempty"`
	Properties     []Property    `json:"properties,omitempty"`
}

// VulnSource names the inventory that produced the vulnerability.
type VulnSource struct {
	Name string `json:"name"`
}

// VulnRating is a CycloneDX severity rating.
type VulnRating struct {
	Severity string `json:"severity"`
	Method   string `json:"method,omitempty"`
}

// VulnAffects links a vulnerability to a component bom-ref.
type VulnAffects struct {
	Ref string `json:"ref"`
}

// Metadata identifies the tool that produced the document.
type Metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      Tools      `json:"tools"`
	Component  *Component `json:"component,omitempty"`
	Properties []Property `json:"properties,omitempty"`
}

// Tools lists the generator. CycloneDX 1.6 accepts a components array.
type Tools struct {
	Components []ToolComponent `json:"components"`
}

// ToolComponent names the scanner.
type ToolComponent struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Author  string `json:"author,omitempty"`
}

// Component is one cryptographic asset.
type Component struct {
	Type             string           `json:"type"`
	BOMRef           string           `json:"bom-ref"`
	Name             string           `json:"name"`
	Version          string           `json:"version,omitempty"`
	CryptoProperties CryptoProperties `json:"cryptoProperties"`
	Properties       []Property       `json:"properties,omitempty"`
}

// CryptoProperties holds CycloneDX 1.6 cryptographic-asset fields.
type CryptoProperties struct {
	AssetType                       string                           `json:"assetType"`
	AlgorithmProperties             *AlgorithmProperties             `json:"algorithmProperties,omitempty"`
	CertificateProperties           *CertificateProperties           `json:"certificateProperties,omitempty"`
	ProtocolProperties              *ProtocolProperties              `json:"protocolProperties,omitempty"`
	RelatedCryptoMaterialProperties *RelatedCryptoMaterialProperties `json:"relatedCryptoMaterialProperties,omitempty"`
	OID                             string                           `json:"oid,omitempty"`
}

// AlgorithmProperties describes a primitive.
type AlgorithmProperties struct {
	Primitive                string `json:"primitive"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	ExecutionEnvironment     string `json:"executionEnvironment,omitempty"`
	ImplementationPlatform   string `json:"implementationPlatform,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

// CertificateProperties holds public X.509 metadata.
type CertificateProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	IssuerName            string `json:"issuerName,omitempty"`
	NotValidBefore        string `json:"notValidBefore,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
	CertificateFormat     string `json:"certificateFormat,omitempty"`
	CertificateExtension  string `json:"certificateExtension,omitempty"`
}

// ProtocolProperties describes a cryptographic protocol occurrence.
type ProtocolProperties struct {
	Type         string        `json:"type,omitempty"`
	Version      string        `json:"version,omitempty"`
	CipherSuites []CipherSuite `json:"cipherSuites,omitempty"`
}

// CipherSuite names a negotiated or offered suite.
type CipherSuite struct {
	Name       string   `json:"name,omitempty"`
	Algorithms []string `json:"algorithms,omitempty"`
}

// RelatedCryptoMaterialProperties records that key material was observed
// and skipped. It never stores the material itself.
type RelatedCryptoMaterialProperties struct {
	Type  string `json:"type,omitempty"`
	State string `json:"state,omitempty"`
}

// Property is a name/value annotation.
type Property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Signature is an ML-DSA-87 signature over the unsigned CBOM bytes.
type Signature struct {
	Algorithm string `json:"algorithm"`
	PublicKey string `json:"publicKey,omitempty"`
	Value     string `json:"value"`
	Context   string `json:"context,omitempty"`
}

const inventoryNote = "Quantatest Global cryptographic discovery inventory. CycloneDX is a trademark of the OWASP Foundation. Field names follow CycloneDX 1.6. The CycloneDX project has not reviewed or endorsed this document."

// Build turns discovered assets into a CycloneDX 1.6 CBOM.
func Build(assets []scanner.Asset) *BOM {
	bom := &BOM{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + newUUID(),
		Version:      1,
		Metadata: Metadata{
			Timestamp: time.Now().UTC().Format(time.RFC3339),
			Tools: Tools{Components: []ToolComponent{{
				Type:    "application",
				Name:    "qreadiness",
				Version: version.Version,
				Author:  "Quantatest Global",
			}}},
			Component: &Component{
				Type:   "application",
				BOMRef: "quantatest-global-qreadiness",
				Name:   "Quantatest Global qreadiness",
				CryptoProperties: CryptoProperties{
					AssetType: "protocol",
					ProtocolProperties: &ProtocolProperties{
						Type: "inventory",
					},
				},
			},
			Properties: []Property{
				{Name: "quantatest:vendor", Value: "Quantatest Global"},
				{Name: "quantatest:note", Value: inventoryNote},
			},
		},
		Components: []Component{},
	}
	for i, a := range assets {
		bom.Components = append(bom.Components, componentsFor(a, i)...)
	}
	return bom
}

func componentsFor(a scanner.Asset, i int) []Component {
	ref := bomRef(a, i)
	comp := Component{
		Type:   "cryptographic-asset",
		BOMRef: ref,
		Name:   a.Name,
		CryptoProperties: CryptoProperties{
			AssetType: assetType(a),
		},
		Properties: propertiesFor(a),
	}
	switch comp.CryptoProperties.AssetType {
	case "certificate":
		if a.Certificate != nil {
			comp.CryptoProperties.CertificateProperties = &CertificateProperties{
				SubjectName:           a.Certificate.Subject,
				IssuerName:            a.Certificate.Issuer,
				NotValidBefore:        a.Certificate.NotBefore,
				NotValidAfter:         a.Certificate.NotAfter,
				SignatureAlgorithmRef: a.Certificate.SignatureAlgorithm,
				SubjectPublicKeyRef:   a.Certificate.KeyAlgorithm,
				CertificateFormat:     "X.509",
			}
		}
	case "protocol":
		comp.Version = a.Version
		cs := CipherSuite{Name: a.Cipher, Algorithms: a.Algorithms}
		comp.CryptoProperties.ProtocolProperties = &ProtocolProperties{
			Type:         protocolType(a),
			Version:      a.Version,
			CipherSuites: []CipherSuite{cs},
		}
	case "related-crypto-material":
		comp.CryptoProperties.RelatedCryptoMaterialProperties = &RelatedCryptoMaterialProperties{
			Type:  "private-key",
			State: "skipped",
		}
	default:
		prim := "other"
		if a.Group != "" {
			prim = "key-agree"
		}
		comp.CryptoProperties.AlgorithmProperties = &AlgorithmProperties{
			Primitive:              prim,
			ParameterSetIdentifier: firstNonEmpty(a.Group, a.Cipher, a.Name),
			ExecutionEnvironment:   "software",
			ImplementationPlatform: "generic",
		}
	}
	out := []Component{comp}
	if a.Certificate != nil && comp.CryptoProperties.AssetType != "certificate" {
		cert := Component{
			Type:   "cryptographic-asset",
			BOMRef: ref + "-cert",
			Name:   a.Certificate.Subject,
			CryptoProperties: CryptoProperties{
				AssetType: "certificate",
				CertificateProperties: &CertificateProperties{
					SubjectName:           a.Certificate.Subject,
					IssuerName:            a.Certificate.Issuer,
					NotValidBefore:        a.Certificate.NotBefore,
					NotValidAfter:         a.Certificate.NotAfter,
					SignatureAlgorithmRef: a.Certificate.SignatureAlgorithm,
					SubjectPublicKeyRef:   fmt.Sprintf("%s-%d", a.Certificate.KeyAlgorithm, a.Certificate.KeySize),
					CertificateFormat:     "X.509",
				},
			},
			Properties: []Property{
				{Name: "quantatest:location", Value: a.Location},
				{Name: "quantatest:keyAlgorithm", Value: a.Certificate.KeyAlgorithm},
				{Name: "quantatest:signatureAlgorithm", Value: a.Certificate.SignatureAlgorithm},
				{Name: "quantatest:notAfter", Value: a.Certificate.NotAfter},
			},
		}
		out = append(out, cert)
	}
	return out
}

func assetType(a scanner.Asset) string {
	switch a.Kind {
	case "certificate":
		return "certificate"
	case "private-key-skipped":
		return "related-crypto-material"
	case "tls", "ssh", "ikev2", "db-tls":
		return "protocol"
	default:
		return "algorithm"
	}
}

func protocolType(a scanner.Asset) string {
	switch a.Kind {
	case "ssh":
		return "ssh"
	case "ikev2":
		return "ipsec"
	case "tls", "db-tls":
		return "tls"
	default:
		return a.Protocol
	}
}

func propertiesFor(a scanner.Asset) []Property {
	props := []Property{
		{Name: "quantatest:kind", Value: a.Kind},
		{Name: "quantatest:location", Value: a.Location},
	}
	if a.Classification != "" {
		props = append(props, Property{Name: "quantatest:classification", Value: a.Classification})
	}
	if a.Protocol != "" {
		props = append(props, Property{Name: "quantatest:protocol", Value: a.Protocol})
	}
	if a.Version != "" {
		props = append(props, Property{Name: "quantatest:version", Value: a.Version})
	}
	if a.Cipher != "" {
		props = append(props, Property{Name: "quantatest:cipher", Value: a.Cipher})
	}
	if a.Group != "" {
		props = append(props, Property{Name: "quantatest:group", Value: a.Group})
	}
	if a.Error != "" {
		props = append(props, Property{Name: "quantatest:error", Value: a.Error})
	}
	for k, v := range a.Properties {
		if v == "" {
			continue
		}
		props = append(props, Property{Name: "quantatest:" + k, Value: v})
	}
	return props
}

func bomRef(a scanner.Asset, i int) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%d", a.Kind, a.Location, a.Name, i)))
	return hex.EncodeToString(sum[:8])
}

// Marshal returns indented CBOM JSON.
func Marshal(bom *BOM) ([]byte, error) {
	return json.MarshalIndent(bom, "", "  ")
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "00000000-0000-4000-8000-000000000000"
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
