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

package verifyai

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
	"github.com/QuantatestGlobal/qverify/pkg/qsign/format"
)

const (
	protectContext      = "QuantatestGlobal/qconsole/protect/v1"
	schemaProbeIncident = "quantatest.qconsole.probe-incident.v1"
)

// Load reads one local JSON or ZIP artifact and verifies any ML-DSA-87
// signature before inventory is trusted. No network is used.
func Load(path string) (*Snapshot, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("verifyai: cannot read %s: %w", path, err)
	}
	return LoadBytes(path, raw)
}

// LoadBytes verifies an in-memory artifact. Tests use it with real signatures.
func LoadBytes(path string, raw []byte) (*Snapshot, error) {
	snap := &Snapshot{
		Path:         path,
		Kind:         KindUnknown,
		HybridGroups: []string{},
		Endpoints:    []Endpoint{},
		Certs:        []Cert{},
		Receipts:     []ReceiptMeta{},
		Guarantees:   []string{},
		Failures:     []string{},
		Unsigned:     []string{},
	}
	if isZip(path, raw) {
		if err := loadZip(snap, raw); err != nil {
			return snap, err
		}
		return snap, nil
	}
	if err := loadJSON(snap, raw); err != nil {
		return snap, err
	}
	return snap, nil
}

func isZip(path string, raw []byte) bool {
	if strings.EqualFold(filepath.Ext(path), ".zip") {
		return true
	}
	return len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K'
}

func loadJSON(snap *Snapshot, raw []byte) error {
	trim := bytes.TrimSpace(raw)
	if len(trim) == 0 {
		return fmt.Errorf("verifyai: document is empty")
	}
	if trim[0] == '[' {
		return loadCutoverList(snap, trim)
	}
	var peek map[string]any
	if err := json.Unmarshal(trim, &peek); err != nil {
		return fmt.Errorf("verifyai: document is not JSON this tool can read")
	}
	schema, _ := peek["schema"].(string)
	spec, _ := peek["spec"].(string)
	bomFormat, _ := peek["bomFormat"].(string)

	switch {
	case spec == format.Spec:
		return loadQSign(snap, trim)
	case schema == schemaProbeIncident:
		return loadProbe(snap, trim)
	case schema == qaudit.Schema:
		return loadReport(snap, trim)
	case schema == qaudit.SchemaCutover:
		return loadCutover(snap, trim)
	case schema == qaudit.SchemaAuditPack:
		return loadManifest(snap, trim, nil)
	case schema == cigate.SchemaAttestation:
		return loadCIGate(snap, trim)
	case schema == "quantatest.qscan.v1" || schema == "quantatest.qreadiness.v1":
		return loadUnsignedScan(snap, trim, schema)
	case strings.EqualFold(bomFormat, "CycloneDX"):
		return loadCBOM(snap, trim)
	case looksLikeProtectionList(peek):
		return loadProtectionList(snap, trim)
	case looksLikeProtection(peek):
		return loadProtection(snap, trim)
	default:
		if _, ok := peek["signature"]; ok && peek["algorithm"] != nil {
			return loadReport(snap, trim)
		}
		collectInventory(trim, snap)
		snap.Kind = KindUnknown
		snap.Unsigned = append(snap.Unsigned, "This document has no ML-DSA-87 signature.")
		snap.Failures = append(snap.Failures, "No cryptographic signature was present to verify.")
		return nil
	}
}

func loadQSign(snap *Snapshot, raw []byte) error {
	snap.Kind = KindQSign
	var bundle format.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return err
	}
	snap.Signed = bundle.Signature != ""
	snap.Algorithm = bundle.Algorithm
	snap.SignerFingerprint = fingerprintPublic(bundle.PublicKey)
	if err := format.Verify(bundle); err != nil {
		markTamper(snap, "The ML-DSA-87 signature on the qsign bundle failed verification: "+err.Error())
		return nil
	}
	if bundle.Algorithm != pqc.MLDSA87 {
		markTamper(snap, "The bundle is not signed with ML-DSA-87.")
		return nil
	}
	snap.Verified = true
	snap.Guarantees = append(snap.Guarantees, "The qsign withdrawal-approval signature verified with ML-DSA-87.")
	var payload struct {
		RequestedAt string `json:"requested_at"`
	}
	_ = json.Unmarshal([]byte(bundle.CanonicalPayload), &payload)
	snap.Timestamp = payload.RequestedAt
	return nil
}

func loadReport(snap *Snapshot, raw []byte) error {
	snap.Kind = KindReport
	var rep qaudit.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return err
	}
	fillSeal(snap, rep.Algorithm, rep.PublicKey, rep.GeneratedAt, rep.PayloadSHA256, rep.Signature)
	if err := qaudit.Verify(&rep); err != nil {
		markVerifyFailure(snap, err)
		collectInventory(raw, snap)
		return nil
	}
	snap.Verified = true
	snap.Guarantees = append(snap.Guarantees, "The signed report payload hash matched and the ML-DSA-87 signature verified.")
	collectInventory(raw, snap)
	if len(bytes.TrimSpace(rep.Scan)) > 0 && string(bytes.TrimSpace(rep.Scan)) != "null" {
		collectInventory(rep.Scan, snap)
	}
	if len(bytes.TrimSpace(rep.CBOM)) > 0 && string(bytes.TrimSpace(rep.CBOM)) != "null" {
		collectInventory(rep.CBOM, snap)
	}
	return nil
}

func loadCutover(snap *Snapshot, raw []byte) error {
	snap.Kind = KindCutover
	var rec qaudit.CutoverReceipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		return err
	}
	fillSeal(snap, rec.Algorithm, rec.PublicKey, rec.GeneratedAt, rec.PayloadSHA256, rec.Signature)
	snap.Receipts = append(snap.Receipts, ReceiptMeta{
		ID: rec.ID, Timestamp: rec.GeneratedAt, Fingerprint: snap.SignerFingerprint,
	})
	if hybridGroup(rec.HybridGroup) {
		snap.HybridGroups = uniqueSorted(append(snap.HybridGroups, rec.HybridGroup))
	}
	for _, n := range rec.Nodes {
		group := n.VerifiedGroup
		if group == "" {
			group = rec.HybridGroup
		}
		class := "classical"
		if hybridGroup(group) {
			class = "hybrid"
		}
		snap.Endpoints = appendEndpoint(snap.Endpoints, Endpoint{
			ID: n.ID, Location: n.ListenTLS, Group: group, Classification: class,
		})
	}
	snap.HostCount = len(rec.Nodes)
	if err := qaudit.VerifyCutover(&rec); err != nil {
		markVerifyFailure(snap, err)
		return nil
	}
	snap.Verified = true
	snap.Receipts[0].Verified = true
	snap.Guarantees = append(snap.Guarantees, "The fleet cutover receipt payload hash matched and the ML-DSA-87 signature verified.")
	return nil
}

func loadCutoverList(snap *Snapshot, raw []byte) error {
	snap.Kind = KindCutoverList
	var recs []qaudit.CutoverReceipt
	if err := json.Unmarshal(raw, &recs); err != nil {
		return fmt.Errorf("verifyai: receipt list: %w", err)
	}
	if len(recs) == 0 {
		snap.Unsigned = append(snap.Unsigned, "The receipt chain is empty.")
		return nil
	}
	snap.Signed = true
	var prev time.Time
	prevSet := false
	fps := map[string]bool{}
	for i := range recs {
		child := &Snapshot{Endpoints: []Endpoint{}, HybridGroups: []string{}, Receipts: []ReceiptMeta{}}
		body, _ := json.Marshal(recs[i])
		_ = loadCutover(child, body)
		snap.Receipts = append(snap.Receipts, child.Receipts...)
		snap.Endpoints = append(snap.Endpoints, child.Endpoints...)
		snap.HybridGroups = uniqueSorted(append(snap.HybridGroups, child.HybridGroups...))
		snap.HostCount += child.HostCount
		if child.Timestamp != "" {
			snap.Timestamp = child.Timestamp
		}
		if child.SignerFingerprint != "" {
			fps[child.SignerFingerprint] = true
			snap.SignerFingerprint = child.SignerFingerprint
		}
		snap.Algorithm = child.Algorithm
		if child.Tamper {
			snap.Tamper = true
			snap.TamperReasons = append(snap.TamperReasons, fmt.Sprintf("Receipt %d: %s", i, strings.Join(child.TamperReasons, "; ")))
			snap.Failures = append(snap.Failures, child.Failures...)
		}
		if ts, ok := parseTime(recs[i].GeneratedAt); ok {
			if prevSet && ts.Before(prev) {
				markTamper(snap, fmt.Sprintf("Receipt timestamps are not monotonic at entry %d.", i))
			}
			prev = ts
			prevSet = true
		}
	}
	if len(fps) > 1 {
		markTamper(snap, "Receipt chain entries were signed by different ML-DSA-87 keys.")
	}
	if !snap.Tamper {
		snap.Verified = true
		snap.Guarantees = append(snap.Guarantees, fmt.Sprintf("All %d cutover receipts verified with ML-DSA-87.", len(recs)))
	}
	return nil
}

func loadCBOM(snap *Snapshot, raw []byte) error {
	snap.Kind = KindCBOM
	var bom cbom.BOM
	_ = json.Unmarshal(raw, &bom)
	collectInventory(raw, snap)
	if bom.Metadata.Timestamp != "" {
		snap.Timestamp = bom.Metadata.Timestamp
	}
	if bom.Signature == nil || bom.Signature.Value == "" {
		snap.Unsigned = append(snap.Unsigned, "This CycloneDX 1.6 CBOM is unsigned.")
		snap.Failures = append(snap.Failures, "No ML-DSA-87 signature is present on the CBOM.")
		return nil
	}
	snap.Signed = true
	snap.Algorithm = bom.Signature.Algorithm
	snap.SignerFingerprint = fingerprintPublic(bom.Signature.PublicKey)
	if err := cbom.Verify(&bom); err != nil {
		// qscan-style CBOMs may not match the internal/cbom canonical form.
		if err2 := verifyGenericCBOM(raw); err2 != nil {
			markVerifyFailure(snap, err)
			return nil
		}
	}
	if snap.Algorithm != "" && snap.Algorithm != pqc.MLDSA87 {
		markTamper(snap, "The CBOM signature algorithm is not ML-DSA-87.")
		return nil
	}
	snap.Verified = true
	snap.Algorithm = pqc.MLDSA87
	snap.Guarantees = append(snap.Guarantees, "The CycloneDX 1.6 CBOM ML-DSA-87 signature verified.")
	return nil
}

func verifyGenericCBOM(raw []byte) error {
	var bom cbom.BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		return err
	}
	return cbom.Verify(&bom)
}

func loadCIGate(snap *Snapshot, raw []byte) error {
	snap.Kind = KindCIGate
	var att cigate.Attestation
	if err := json.Unmarshal(raw, &att); err != nil {
		return err
	}
	fillSeal(snap, att.Algorithm, att.PublicKey, att.GeneratedAt, att.PayloadSHA256, att.Signature)
	if att.Path != "" {
		snap.HostCount = 1
		snap.Endpoints = appendEndpoint(snap.Endpoints, Endpoint{ID: att.Path, Location: att.Path})
	}
	if err := cigate.VerifyAttestationJSON(raw); err != nil {
		markVerifyFailure(snap, err)
		return nil
	}
	snap.Verified = true
	snap.Guarantees = append(snap.Guarantees, "The CI gate attestation payload hash matched and the ML-DSA-87 signature verified.")
	if att.Passed {
		snap.Guarantees = append(snap.Guarantees, "The signed CI gate result recorded a pass.")
	} else {
		snap.Failures = append(snap.Failures, "The signed CI gate result recorded a policy failure.")
	}
	return nil
}

func loadUnsignedScan(snap *Snapshot, raw []byte, schema string) error {
	snap.Kind = KindScan
	collectInventory(raw, snap)
	var peek struct {
		GeneratedAt string `json:"generated_at"`
	}
	_ = json.Unmarshal(raw, &peek)
	snap.Timestamp = peek.GeneratedAt
	snap.Unsigned = append(snap.Unsigned, "This scan report ("+schema+") is unsigned.")
	snap.Failures = append(snap.Failures, "A scan report without an ML-DSA-87 signature cannot prove integrity.")
	return nil
}

func loadManifest(snap *Snapshot, raw []byte, members map[string][]byte) error {
	snap.Kind = KindAuditPack
	var man qaudit.AuditPackManifest
	if err := json.Unmarshal(raw, &man); err != nil {
		return err
	}
	fillSeal(snap, man.Algorithm, man.PublicKey, man.GeneratedAt, man.PayloadSHA256, man.Signature)
	if err := qaudit.VerifyManifest(&man); err != nil {
		markVerifyFailure(snap, err)
		return nil
	}
	snap.Verified = true
	snap.Guarantees = append(snap.Guarantees, "The audit-pack manifest ML-DSA-87 signature verified.")
	if members == nil {
		return nil
	}
	for _, f := range man.Files {
		body, ok := members[f.Name]
		if !ok {
			markTamper(snap, "Audit pack is missing chain entry "+f.Name+".")
			continue
		}
		sum := sha256.Sum256(body)
		if hex.EncodeToString(sum[:]) != f.SHA256 || len(body) != f.Bytes {
			markTamper(snap, "Audit pack member "+f.Name+" does not match the signed digest.")
			continue
		}
		snap.Members = append(snap.Members, f.Name)
		if strings.HasSuffix(strings.ToLower(f.Name), ".json") {
			child, err := LoadBytes(f.Name, body)
			if err != nil {
				markTamper(snap, "Audit pack member "+f.Name+" could not be read.")
				continue
			}
			mergeChild(snap, child)
		}
	}
	return nil
}

func loadZip(snap *Snapshot, raw []byte) error {
	snap.Kind = KindAuditPackZip
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return fmt.Errorf("verifyai: zip: %w", err)
	}
	members := map[string][]byte{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		body, err := io.ReadAll(rc)
		rc.Close()
		if err != nil {
			return err
		}
		members[f.Name] = body
		members[filepath.Base(f.Name)] = body
	}
	man, ok := members["manifest.json"]
	if !ok {
		markTamper(snap, "The auditor pack has no manifest.json.")
		return nil
	}
	if err := loadManifest(snap, man, members); err != nil {
		return err
	}
	snap.Kind = KindAuditPackZip
	return nil
}

func looksLikeProtection(obj map[string]any) bool {
	_, hasHost := obj["host"]
	_, hasGroup := obj["negotiated_group"]
	_, hasAlg := obj["algorithm"]
	_, hasSig := obj["signature"]
	return hasHost && hasGroup && hasAlg && hasSig
}

func looksLikeProtectionList(obj map[string]any) bool {
	_, ok := obj["receipts"]
	return ok
}

type protectionReceipt struct {
	OK              bool    `json:"ok"`
	Host            string  `json:"host"`
	Upstream        string  `json:"upstream"`
	NodeID          string  `json:"node_id"`
	NodeName        string  `json:"node_name"`
	ListenTLS       string  `json:"listen_tls"`
	Profile         string  `json:"profile"`
	TLSVersion      string  `json:"tls_version"`
	NegotiatedGroup string  `json:"negotiated_group"`
	CipherSuite     string  `json:"cipher_suite"`
	HandshakeMS     float64 `json:"handshake_ms"`
	Timestamp       string  `json:"timestamp"`
	Algorithm       string  `json:"algorithm"`
	Signature       string  `json:"signature"`
	PublicKey       string  `json:"public_key"`
	Verified        bool    `json:"verified"`
	Detail          string  `json:"detail"`
}

func loadProtection(snap *Snapshot, raw []byte) error {
	snap.Kind = KindProtection
	var rec protectionReceipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		return err
	}
	fillSeal(snap, rec.Algorithm, rec.PublicKey, rec.Timestamp, "", rec.Signature)
	class := "classical"
	if hybridGroup(rec.NegotiatedGroup) {
		class = "hybrid"
	}
	snap.Endpoints = appendEndpoint(snap.Endpoints, Endpoint{
		ID: rec.Host, Location: rec.Host, Group: rec.NegotiatedGroup,
		Cipher: rec.CipherSuite, TLSVersion: rec.TLSVersion, Classification: class,
	})
	snap.HostCount = 1
	if hybridGroup(rec.NegotiatedGroup) {
		snap.HybridGroups = []string{rec.NegotiatedGroup}
	}
	snap.Receipts = append(snap.Receipts, ReceiptMeta{ID: rec.Host, Timestamp: rec.Timestamp, Fingerprint: snap.SignerFingerprint})
	if err := verifyProtection(rec); err != nil {
		markVerifyFailure(snap, err)
		return nil
	}
	snap.Verified = true
	snap.Receipts[0].Verified = true
	snap.Guarantees = append(snap.Guarantees, "The protection receipt ML-DSA-87 signature verified.")
	return nil
}

func loadProtectionList(snap *Snapshot, raw []byte) error {
	snap.Kind = KindProtectionList
	var file struct {
		Receipts []protectionReceipt `json:"receipts"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return err
	}
	if len(file.Receipts) == 0 {
		snap.Unsigned = append(snap.Unsigned, "The protection receipt list is empty.")
		return nil
	}
	snap.Signed = true
	for i, rec := range file.Receipts {
		body, _ := json.Marshal(rec)
		child := &Snapshot{Endpoints: []Endpoint{}, HybridGroups: []string{}, Receipts: []ReceiptMeta{}}
		_ = loadProtection(child, body)
		mergeChild(snap, child)
		if child.Tamper {
			snap.TamperReasons = append(snap.TamperReasons, fmt.Sprintf("Protection receipt %d failed verification.", i))
		}
	}
	if !snap.Tamper {
		snap.Verified = true
		snap.Guarantees = append(snap.Guarantees, "Every protection receipt verified with ML-DSA-87.")
	}
	return nil
}

func verifyProtection(rec protectionReceipt) error {
	if rec.Algorithm != pqc.MLDSA87 || rec.Signature == "" || rec.PublicKey == "" {
		return fmt.Errorf("protection receipt is missing an ML-DSA-87 signature")
	}
	msg, err := protectionSignBytes(rec)
	if err != nil {
		return err
	}
	pub, err := decodeB64(rec.PublicKey)
	if err != nil {
		return err
	}
	sig, err := decodeB64(rec.Signature)
	if err != nil {
		return err
	}
	return pqc.Verify(pqc.MLDSA87, pub, msg, sig, protectContext)
}

func protectionSignBytes(rec protectionReceipt) ([]byte, error) {
	cp := rec
	cp.Signature = ""
	cp.PublicKey = ""
	cp.Verified = false
	cp.Detail = ""
	return json.Marshal(cp)
}

func fillSeal(snap *Snapshot, alg, pub, ts, digest, sig string) {
	snap.Signed = sig != "" || pub != ""
	snap.Algorithm = alg
	snap.SignerFingerprint = fingerprintPublic(pub)
	snap.Timestamp = ts
	snap.PayloadSHA256 = digest
}

func markVerifyFailure(snap *Snapshot, err error) {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "payload hash"):
		markTamper(snap, "The payload hash does not match the signed body.")
	case strings.Contains(msg, "public key"):
		markTamper(snap, "The recorded public key could not be read.")
	default:
		markTamper(snap, "The ML-DSA-87 signature is missing or invalid.")
	}
	snap.VerifyError = msg
}

func markTamper(snap *Snapshot, reason string) {
	snap.Tamper = true
	snap.Verified = false
	snap.TamperReasons = append(snap.TamperReasons, reason)
	snap.Failures = append(snap.Failures, reason)
}

func mergeChild(dst, child *Snapshot) {
	if child == nil {
		return
	}
	dst.Endpoints = append(dst.Endpoints, child.Endpoints...)
	dst.Certs = append(dst.Certs, child.Certs...)
	dst.Receipts = append(dst.Receipts, child.Receipts...)
	dst.HybridGroups = uniqueSorted(append(dst.HybridGroups, child.HybridGroups...))
	dst.HostCount += child.HostCount
	if child.Tamper {
		dst.Tamper = true
		dst.TamperReasons = append(dst.TamperReasons, child.TamperReasons...)
		dst.Failures = append(dst.Failures, child.Failures...)
	}
	if child.Verified {
		dst.Guarantees = append(dst.Guarantees, child.Guarantees...)
	}
	dst.Unsigned = append(dst.Unsigned, child.Unsigned...)
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(strings.TrimSpace(s))
}
