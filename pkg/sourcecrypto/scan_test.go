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
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func TestScanPolyglotFixturesFromDisk(t *testing.T) {
	root := filepath.Join("testdata", "polyglot")
	rep, err := Scan(Options{Root: root, Now: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FilesRead < 10 {
		t.Fatalf("files_read = %d, want the fixture tree", rep.FilesRead)
	}
	need := map[string]bool{
		"hardcoded-private-key":        false,
		"legacy-md5":                   false,
		"legacy-sha1":                  false,
		"legacy-des":                   false,
		"legacy-rc4":                   false,
		"legacy-ecb":                   false,
		"rsa-below-3072":               false,
		"ecdsa":                        false,
		"ecdh":                         false,
		"dsa":                          false,
		"diffie-hellman":               false,
		"tls-1.0":                      false,
		"tls-1.1":                      false,
		"tls-1.2-without-hybrid-mlkem": false,
		"crypto-dependency":            false,
	}
	langs := map[string]bool{}
	for _, f := range rep.Findings {
		if _, ok := need[f.Rule]; ok {
			need[f.Rule] = true
		}
		langs[f.Language] = true
		if f.Path == "" || f.Line <= 0 || f.Snippet == "" || f.Severity == "" || f.Recommendation == "" {
			t.Fatalf("incomplete finding %+v", f)
		}
		if !strings.Contains(f.Recommendation, "ML-KEM-1024") && !strings.Contains(f.Recommendation, "ML-DSA-87") && !strings.Contains(f.Recommendation, "AES-GCM") && !strings.Contains(f.Recommendation, "SHA-256") && !strings.Contains(f.Recommendation, "hybrid") {
			t.Fatalf("recommendation missing PQC or replacement guidance: %s", f.Recommendation)
		}
	}
	for rule, ok := range need {
		if !ok {
			t.Errorf("missing rule %s in %+v", rule, summaryRules(rep))
		}
	}
	for _, lang := range []string{"go", "python", "java", "javascript", "c", "csharp"} {
		if !langs[lang] {
			t.Errorf("no findings for language %s", lang)
		}
	}
	if !hasPathRule(rep, "c/legacy.c", "legacy-md5") || !hasPathRule(rep, "csharp/Legacy.cs", "legacy-md5") {
		t.Fatal("one-line PEM header hid later C or C# findings")
	}
	if !hasPathRule(rep, "c/legacy.c", "rsa-below-3072") || !hasPathRule(rep, "csharp/Legacy.cs", "rsa-below-3072") {
		t.Fatal("RSA key size below 3072 was not read from C or C# source")
	}
}

func TestPrivateKeyBodiesAreRedacted(t *testing.T) {
	root := filepath.Join("testdata", "polyglot")
	rep, err := Scan(Options{Root: root})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := FormatJSON(rep)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw) + FormatText(rep)
	cbom, err := MarshalCBOM(BuildCBOM(rep))
	if err != nil {
		t.Fatal(err)
	}
	text += string(cbom)
	for _, leak := range []string{
		"UNIQUE_GO_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR",
		"UNIQUE_PY_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR",
		"UNIQUE_JAVA_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR",
		"UNIQUE_JS_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR",
	} {
		if strings.Contains(text, leak) {
			t.Fatalf("private key body leaked: %s", leak)
		}
	}
	found := false
	for _, f := range rep.Findings {
		if f.Rule != "hardcoded-private-key" {
			continue
		}
		found = true
		if !f.Redacted || !strings.Contains(f.Snippet, redactedMarker) {
			t.Fatalf("snippet not redacted: %+v", f)
		}
		if strings.Contains(f.Snippet, "UNIQUE_") {
			t.Fatalf("snippet still holds key body: %s", f.Snippet)
		}
	}
	if !found {
		t.Fatal("expected hardcoded private key findings")
	}
}

func TestTLS12WithHybridMLKEMIsNotFlagged(t *testing.T) {
	rep, err := Scan(Options{Root: filepath.Join("testdata", "polyglot")})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range rep.Findings {
		if f.Path == filepath.Join("tls", "hybrid.go") && f.Rule == "tls-1.2-without-hybrid-mlkem" {
			t.Fatalf("hybrid file flagged: %+v", f)
		}
	}
}

func TestScanReadsLiveFilesNotACannedReport(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "app.py")
	if err := os.WriteFile(src, []byte("import hashlib\nhashlib.md5(b'live-disk-token-aaa')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := Scan(Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(rep, "legacy-md5") {
		t.Fatalf("live md5 not found: %+v", summaryRules(rep))
	}
	if err := os.WriteFile(src, []byte("import hashlib\nhashlib.sha256(b'live-disk-token-bbb')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err = Scan(Options{Root: dir})
	if err != nil {
		t.Fatal(err)
	}
	if hasRule(rep, "legacy-md5") {
		t.Fatal("scanner reported md5 after the file on disk was rewritten")
	}
}

func TestCycloneDX16ComponentsAndVulnerabilities(t *testing.T) {
	rep, err := Scan(Options{Root: filepath.Join("testdata", "polyglot")})
	if err != nil {
		t.Fatal(err)
	}
	doc := BuildCBOM(rep)
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" {
		t.Fatalf("header = %+v", doc)
	}
	if len(doc.Components) == 0 || len(doc.Vulnerabilities) == 0 {
		t.Fatal("cbom missing components or vulnerabilities")
	}
	if len(doc.Components) != len(rep.Findings) || len(doc.Vulnerabilities) != len(rep.Findings) {
		t.Fatalf("components=%d vulns=%d findings=%d", len(doc.Components), len(doc.Vulnerabilities), len(rep.Findings))
	}
	raw, err := MarshalCBOM(doc)
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["specVersion"] != "1.6" {
		t.Fatalf("specVersion = %v", parsed["specVersion"])
	}
	if _, ok := parsed["vulnerabilities"]; !ok {
		t.Fatal("vulnerabilities missing from JSON")
	}
	text := string(raw)
	if strings.Contains(text, "UNIQUE_GO_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR") {
		t.Fatal("cbom leaked key body")
	}
}

func TestMLDSA87SignedCBOM(t *testing.T) {
	rep, err := Scan(Options{Root: filepath.Join("testdata", "polyglot")})
	if err != nil {
		t.Fatal(err)
	}
	doc := BuildCBOM(rep)
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	if err := SignCBOM(doc, seed); err != nil {
		t.Fatal(err)
	}
	if doc.Signature == nil || doc.Signature.Algorithm != "ML-DSA-87" {
		t.Fatalf("signature = %+v", doc.Signature)
	}
	raw, err := MarshalCBOM(doc)
	if err != nil {
		t.Fatal(err)
	}
	var round Document
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCBOM(&round); err != nil {
		t.Fatal(err)
	}
	round.Vulnerabilities[0].Description = "tampered"
	if err := VerifyCBOM(&round); err == nil {
		t.Fatal("tampered cbom verified")
	}
}

func TestReportAvoidsBannedWording(t *testing.T) {
	rep, err := Scan(Options{Root: filepath.Join("testdata", "polyglot")})
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ToLower(FormatText(rep))
	raw, _ := FormatJSON(rep)
	text += strings.ToLower(string(raw))
	cbom, _ := MarshalCBOM(BuildCBOM(rep))
	text += strings.ToLower(string(cbom))
	banned := []string{
		"fips " + "validated", "fips " + "certified", "quantum-" + "proof", "unbreak" + "able",
		"compl" + "iant", "cnsa " + "compl" + "iant", "patent " + "pending", "certif" + "ied",
		"guaran" + "teed", "harvest now, " + "decrypt later", "hn" + "dl",
	}
	for _, phrase := range banned {
		if strings.Contains(text, phrase) {
			t.Errorf("output contains banned phrase %q", phrase)
		}
	}
}

func hasPathRule(rep *Report, path, rule string) bool {
	for _, f := range rep.Findings {
		if f.Path == path && f.Rule == rule {
			return true
		}
	}
	return false
}

func hasRule(rep *Report, rule string) bool {
	for _, f := range rep.Findings {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

func summaryRules(rep *Report) []string {
	var out []string
	for _, f := range rep.Findings {
		out = append(out, f.Path+":"+f.Rule)
	}
	return out
}
