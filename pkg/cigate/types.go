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

const (
	// SchemaResult is the JSON result document.
	SchemaResult = "quantatest.cigate.result.v1"
	// SchemaAttestation is the ML-DSA-87 signed CI gate attestation.
	SchemaAttestation = "quantatest.cigate.attestation.v1"
	// SignContext is the FIPS 204 context for CI gate attestations.
	SignContext = "QuantatestGlobal/cigate/attestation/v1"

	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"

	ExitPass      = 0
	ExitError     = 1
	ExitViolation = 2
)

// Finding is one policy violation with a ready-to-apply unified diff.
type Finding struct {
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	RuleID   string `json:"rule_id"`
	Message  string `json:"message"`
	Evidence string `json:"evidence"`
	Patch    string `json:"patch,omitempty"`
}

// Result is the deterministic scan output.
type Result struct {
	Schema    string    `json:"schema"`
	Generator string    `json:"generator"`
	Path      string    `json:"path"`
	FailOn    string    `json:"fail_on"`
	Passed    bool      `json:"passed"`
	Findings  []Finding `json:"findings"`
	Patch     string    `json:"patch,omitempty"`
}

// Attestation is the signed CI gate result qverify can check offline.
type Attestation struct {
	Schema        string `json:"schema"`
	Generator     string `json:"generator"`
	GeneratedAt   string `json:"generated_at"`
	Path          string `json:"path"`
	FailOn        string `json:"fail_on"`
	Passed        bool   `json:"passed"`
	FindingCount  int    `json:"finding_count"`
	ResultSHA256  string `json:"result_sha256"`
	Algorithm     string `json:"algorithm"`
	Context       string `json:"context"`
	PublicKey     string `json:"public_key"`
	PayloadSHA256 string `json:"payload_sha256"`
	Signature     string `json:"signature"`
}

func severityRank(s string) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

func failsGate(findings []Finding, failOn string) bool {
	need := severityRank(failOn)
	if need == 0 {
		need = severityRank(SeverityHigh)
	}
	for _, f := range findings {
		if severityRank(f.Severity) >= need {
			return true
		}
	}
	return false
}
