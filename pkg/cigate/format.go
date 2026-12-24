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
	"encoding/json"
	"fmt"
	"strings"
)

// Format renders a scan result as text, JSON, or SARIF 2.1.0.
func Format(res *Result, format string) ([]byte, error) {
	if res == nil {
		return nil, fmt.Errorf("cigate: nil result")
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "", "text":
		return []byte(formatText(res)), nil
	case "json":
		raw, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return nil, err
		}
		return append(raw, '\n'), nil
	case "sarif":
		return formatSARIF(res)
	default:
		return nil, fmt.Errorf("cigate: --format must be text, json, or sarif")
	}
}

func formatText(res *Result) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Quantatest Global CI crypto gate\n")
	fmt.Fprintf(&b, "path: %s\n", res.Path)
	fmt.Fprintf(&b, "fail-on: %s\n", res.FailOn)
	if res.Passed {
		fmt.Fprintf(&b, "result: pass\n")
	} else {
		fmt.Fprintf(&b, "result: fail\n")
	}
	fmt.Fprintf(&b, "findings: %d\n", len(res.Findings))
	for _, f := range res.Findings {
		fmt.Fprintf(&b, "%s:%d: %s %s %s\n", f.Path, f.Line, f.Severity, f.RuleID, f.Message)
		if f.Evidence != "" {
			fmt.Fprintf(&b, "  evidence: %s\n", f.Evidence)
		}
		if f.Patch != "" {
			fmt.Fprintf(&b, "  patch:\n%s", indentPatch(f.Patch))
		}
	}
	if res.Patch != "" {
		fmt.Fprintf(&b, "\nunified patch:\n%s", res.Patch)
	}
	fmt.Fprintf(&b, "Quantatest Global\n")
	return b.String()
}

func indentPatch(p string) string {
	lines := strings.Split(strings.TrimSuffix(p, "\n"), "\n")
	var b strings.Builder
	for _, line := range lines {
		b.WriteString("    ")
		b.WriteString(line)
		b.WriteByte('\n')
	}
	return b.String()
}

func formatSARIF(res *Result) ([]byte, error) {
	type region struct {
		StartLine int `json:"startLine"`
	}
	type artifact struct {
		URI string `json:"uri"`
	}
	type phys struct {
		ArtifactLocation artifact `json:"artifactLocation"`
		Region           region   `json:"region"`
	}
	type loc struct {
		PhysicalLocation phys `json:"physicalLocation"`
	}
	type message struct {
		Text string `json:"text"`
	}
	type result struct {
		RuleID    string  `json:"ruleId"`
		Level     string  `json:"level"`
		Message   message `json:"message"`
		Locations []loc   `json:"locations"`
	}
	type rule struct {
		ID               string  `json:"id"`
		ShortDescription message `json:"shortDescription"`
	}
	rulesSeen := map[string]bool{}
	var rules []rule
	var results []result
	for _, f := range res.Findings {
		if !rulesSeen[f.RuleID] {
			rulesSeen[f.RuleID] = true
			rules = append(rules, rule{ID: f.RuleID, ShortDescription: message{Text: f.Message}})
		}
		level := "warning"
		if f.Severity == SeverityCritical || f.Severity == SeverityHigh {
			level = "error"
		}
		results = append(results, result{
			RuleID:  f.RuleID,
			Level:   level,
			Message: message{Text: f.Message},
			Locations: []loc{{
				PhysicalLocation: phys{
					ArtifactLocation: artifact{URI: f.Path},
					Region:           region{StartLine: f.Line},
				},
			}},
		})
	}
	if rules == nil {
		rules = []rule{}
	}
	if results == nil {
		results = []result{}
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{
				"driver": map[string]any{
					"name":           "Quantatest Global CI crypto gate",
					"informationUri": "https://quantatest.example/ci-gate",
					"organization":   "Quantatest Global",
					"rules":          rules,
				},
			},
			"results": results,
		}},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}
