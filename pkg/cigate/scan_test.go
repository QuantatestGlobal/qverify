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
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNginxViolations(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "nginx"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed {
		t.Fatal("legacy nginx should fail the gate")
	}
	need := []string{"CIGATE-TLS-001", "CIGATE-TLS-002", "CIGATE-TLS-003", "CIGATE-TLS-004", "CIGATE-TLS-005", "CIGATE-TLS-008"}
	for _, rule := range need {
		if !hasRule(res.Findings, rule) {
			t.Errorf("missing %s in %+v", rule, ruleIDs(res.Findings))
		}
	}
	for _, f := range res.Findings {
		if f.Path == "" || f.Line < 1 || f.RuleID == "" || f.Severity == "" {
			t.Errorf("incomplete finding %+v", f)
		}
		if f.Patch == "" {
			t.Errorf("finding %s missing patch", f.RuleID)
		}
	}
	if !strings.Contains(res.Patch, "TLSv1.3") || !strings.Contains(res.Patch, "--- a/") {
		t.Fatalf("expected unified patch, got:\n%s", res.Patch)
	}
}

func TestModernNginxPasses(t *testing.T) {
	dir := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", "nginx", "modern.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := Scan(dir, SeverityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Passed {
		t.Fatalf("modern nginx failed: %+v", res.Findings)
	}
}

func TestKubernetesIngressAndAnnotations(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "k8s"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if res.Passed {
		t.Fatal("legacy ingress should fail")
	}
	if !hasRule(res.Findings, "CIGATE-K8S-001") {
		t.Errorf("missing unencrypted ingress: %v", ruleIDs(res.Findings))
	}
	if !hasRule(res.Findings, "CIGATE-K8S-002") {
		t.Errorf("missing legacy annotation: %v", ruleIDs(res.Findings))
	}
	if res.Patch == "" || !strings.Contains(res.Patch, "tls:") {
		t.Fatalf("ingress patch should add TLS:\n%s", res.Patch)
	}
}

func TestDockerfileWeakRSA(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "docker"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRule(res.Findings, "CIGATE-CTR-001") || !hasRule(res.Findings, "CIGATE-CTR-002") {
		t.Fatalf("dockerfile rules: %v", ruleIDs(res.Findings))
	}
	if !strings.Contains(res.Patch, "ML-DSA-87") {
		t.Fatalf("dockerfile patch:\n%s", res.Patch)
	}
}

func TestTerraformLegacyPolicies(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "terraform"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"CIGATE-TF-001", "CIGATE-TF-002", "CIGATE-TF-003"} {
		if !hasRule(res.Findings, rule) {
			t.Errorf("missing %s in %v", rule, ruleIDs(res.Findings))
		}
	}
	if !strings.Contains(res.Patch, "ELBSecurityPolicy-TLS13-1-2-2021-06") {
		t.Fatalf("terraform patch:\n%s", res.Patch)
	}
	if !strings.Contains(res.Patch, "encrypted         = true") && !strings.Contains(res.Patch, "encrypted = true") {
		t.Fatalf("expected encryption patch:\n%s", res.Patch)
	}
}

func TestFailOnMediumIncludesHybridGap(t *testing.T) {
	dir := t.TempDir()
	body := "# Copyright (c) 2026 Quantatest Global Inc. All rights reserved.\nssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\n"
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	high, err := Scan(dir, SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	if !high.Passed {
		t.Fatalf("medium-only hybrid gap should pass --fail-on high: %+v", high.Findings)
	}
	med, err := Scan(dir, SeverityMedium)
	if err != nil {
		t.Fatal(err)
	}
	if med.Passed {
		t.Fatal("medium hybrid gap should fail --fail-on medium")
	}
}

func ruleIDs(findings []Finding) []string {
	var out []string
	for _, f := range findings {
		out = append(out, f.RuleID)
	}
	return out
}
