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
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

// Document is a CycloneDX 1.6 CBOM with components and vulnerabilities.
type Document struct {
	BOMFormat       string               `json:"bomFormat"`
	SpecVersion     string               `json:"specVersion"`
	SerialNumber    string               `json:"serialNumber"`
	Version         int                  `json:"version"`
	Metadata        cbom.Metadata        `json:"metadata"`
	Components      []cbom.Component     `json:"components"`
	Vulnerabilities []cbom.Vulnerability `json:"vulnerabilities"`
	Signature       *cbom.Signature      `json:"signature,omitempty"`
}

const cbomNote = "Quantatest Global source-code cryptographic inventory. Field names follow CycloneDX 1.6. The CycloneDX project has not reviewed or endorsed this document."

// BuildCBOM turns a source-scan report into a CycloneDX 1.6 document.
func BuildCBOM(rep *Report) *Document {
	now := time.Now().UTC().Format(time.RFC3339)
	if rep != nil && rep.GeneratedAt != "" {
		now = rep.GeneratedAt
	}
	doc := &Document{
		BOMFormat:    "CycloneDX",
		SpecVersion:  "1.6",
		SerialNumber: "urn:uuid:" + newUUID(),
		Version:      1,
		Metadata: cbom.Metadata{
			Timestamp: now,
			Tools: cbom.Tools{Components: []cbom.ToolComponent{{
				Type:    "application",
				Name:    "qreadiness",
				Version: version.Version,
				Author:  "Quantatest Global",
			}}},
			Properties: []cbom.Property{
				{Name: "quantatest:vendor", Value: "Quantatest Global"},
				{Name: "quantatest:note", Value: cbomNote},
			},
		},
		Components:      []cbom.Component{},
		Vulnerabilities: []cbom.Vulnerability{},
	}
	if rep == nil {
		return doc
	}
	doc.Metadata.Properties = append(doc.Metadata.Properties,
		cbom.Property{Name: "quantatest:source-target", Value: rep.Target},
		cbom.Property{Name: "quantatest:files-read", Value: strconv.Itoa(rep.FilesRead)},
	)
	for _, f := range rep.Findings {
		ref := f.ID
		comp := cbom.Component{
			Type:   "cryptographic-asset",
			BOMRef: ref,
			Name:   f.Primitive,
			CryptoProperties: cbom.CryptoProperties{
				AssetType: assetType(f),
			},
			Properties: []cbom.Property{
				{Name: "quantatest:path", Value: f.Path},
				{Name: "quantatest:line", Value: strconv.Itoa(f.Line)},
				{Name: "quantatest:language", Value: f.Language},
				{Name: "quantatest:rule", Value: f.Rule},
				{Name: "quantatest:severity", Value: f.Severity},
				{Name: "quantatest:snippet", Value: f.Snippet},
				{Name: "quantatest:recommendation", Value: f.Recommendation},
			},
		}
		if f.Redacted {
			comp.CryptoProperties.AssetType = "related-crypto-material"
			comp.CryptoProperties.RelatedCryptoMaterialProperties = &cbom.RelatedCryptoMaterialProperties{
				Type:  "private-key",
				State: "redacted",
			}
		} else if f.Rule == "tls-1.0" || f.Rule == "tls-1.1" || f.Rule == "tls-1.2-without-hybrid-mlkem" {
			comp.CryptoProperties.AssetType = "protocol"
			comp.CryptoProperties.ProtocolProperties = &cbom.ProtocolProperties{
				Type:    "tls",
				Version: f.Primitive,
			}
		} else {
			comp.CryptoProperties.AlgorithmProperties = &cbom.AlgorithmProperties{
				Primitive:              cyclonedxPrimitive(f),
				ParameterSetIdentifier: f.Primitive,
				ExecutionEnvironment:   "software",
				ImplementationPlatform: "generic",
			}
		}
		doc.Components = append(doc.Components, comp)
		doc.Vulnerabilities = append(doc.Vulnerabilities, cbom.Vulnerability{
			BOMRef: "vuln-" + f.ID,
			ID:     f.ID,
			Source: cbom.VulnSource{Name: "Quantatest Global"},
			Ratings: []cbom.VulnRating{{
				Severity: cyclonedxSeverity(f.Severity),
				Method:   "other",
			}},
			Description:    fmt.Sprintf("%s:%d %s matched %s", f.Path, f.Line, f.Rule, f.Snippet),
			Recommendation: f.Recommendation,
			Affects:        []cbom.VulnAffects{{Ref: ref}},
			Properties: []cbom.Property{
				{Name: "quantatest:path", Value: f.Path},
				{Name: "quantatest:line", Value: strconv.Itoa(f.Line)},
			},
		})
	}
	return doc
}

// EnrichBOM appends source-scan components onto an existing discovery CBOM
// and returns the matching CycloneDX vulnerabilities.
func EnrichBOM(bom *cbom.BOM, rep *Report) {
	if bom == nil || rep == nil {
		return
	}
	src := BuildCBOM(rep)
	bom.Components = append(bom.Components, src.Components...)
	bom.Vulnerabilities = append(bom.Vulnerabilities, src.Vulnerabilities...)
	bom.Metadata.Properties = append(bom.Metadata.Properties,
		cbom.Property{Name: "quantatest:source-scan", Value: "disk walk of " + rep.Target},
		cbom.Property{Name: "quantatest:source-findings", Value: strconv.Itoa(len(rep.Findings))},
	)
}

func assetType(f Finding) string {
	if f.Redacted {
		return "related-crypto-material"
	}
	if f.Rule == "tls-1.0" || f.Rule == "tls-1.1" || f.Rule == "tls-1.2-without-hybrid-mlkem" {
		return "protocol"
	}
	return "algorithm"
}

func cyclonedxPrimitive(f Finding) string {
	switch f.Rule {
	case "ecdh", "diffie-hellman", "rsa-below-3072", "rsa-classical-keygen", "rsa-classical":
		if f.Rule == "ecdh" || f.Rule == "diffie-hellman" {
			return "key-agree"
		}
		return "pke"
	case "ecdsa", "dsa":
		return "signature"
	case "legacy-md5", "legacy-sha1":
		return "hash"
	case "legacy-des", "legacy-rc4", "legacy-ecb":
		return "block-cipher"
	case "crypto-dependency":
		return "other"
	default:
		return "other"
	}
}

func cyclonedxSeverity(sev string) string {
	switch sev {
	case SeverityCritical:
		return "critical"
	case SeverityHigh:
		return "high"
	case SeverityMedium:
		return "medium"
	default:
		return "info"
	}
}

// MarshalCBOM returns indented CycloneDX JSON.
func MarshalCBOM(doc *Document) ([]byte, error) {
	return json.MarshalIndent(doc, "", "  ")
}

// AsBOM copies a source-scan document into the discovery CBOM type so the
// same ML-DSA-87 sign and verify path can be used.
func AsBOM(doc *Document) *cbom.BOM {
	if doc == nil {
		return nil
	}
	return &cbom.BOM{
		BOMFormat:       doc.BOMFormat,
		SpecVersion:     doc.SpecVersion,
		SerialNumber:    doc.SerialNumber,
		Version:         doc.Version,
		Metadata:        doc.Metadata,
		Components:      doc.Components,
		Vulnerabilities: doc.Vulnerabilities,
		Signature:       doc.Signature,
	}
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
