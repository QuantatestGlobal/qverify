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
	"encoding/json"
	"fmt"
	"strings"
)

// RenderBrief formats a brief as text, markdown, or JSON.
func RenderBrief(brief *Brief, format string) (string, error) {
	if brief == nil {
		return "", fmt.Errorf("verifyai: brief is missing")
	}
	format = normalizeFormat(format)
	var text string
	switch format {
	case FormatJSON:
		raw, err := json.MarshalIndent(brief, "", "  ")
		if err != nil {
			return "", err
		}
		text = string(raw) + "\n"
	case FormatMarkdown:
		text = renderBriefMarkdown(brief)
	default:
		text = renderBriefText(brief)
	}
	text = cleanCopy(text)
	if err := assertClean(text); err != nil {
		return "", err
	}
	return text, nil
}

// RenderDiff formats a diff as text, markdown, or JSON.
func RenderDiff(diff *DiffResult, format string) (string, error) {
	if diff == nil {
		return "", fmt.Errorf("verifyai: diff is missing")
	}
	format = normalizeFormat(format)
	var text string
	switch format {
	case FormatJSON:
		raw, err := json.MarshalIndent(diff, "", "  ")
		if err != nil {
			return "", err
		}
		text = string(raw) + "\n"
	case FormatMarkdown:
		text = renderDiffMarkdown(diff)
	default:
		text = renderDiffText(diff)
	}
	text = cleanCopy(text)
	if err := assertClean(text); err != nil {
		return "", err
	}
	return text, nil
}

func normalizeFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatMarkdown, "md":
		return FormatMarkdown
	case FormatJSON:
		return FormatJSON
	default:
		return FormatText
	}
}

func renderBriefText(b *Brief) string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s\n", b.Title)
	fmt.Fprintf(&s, "Offline check. Network calls: %d.\n\n", b.NetworkCalls)
	fmt.Fprintf(&s, "What was verified\n")
	fmt.Fprintf(&s, "  Document: %s\n", b.Kind)
	fmt.Fprintf(&s, "  Algorithm: %s\n", dash(b.Algorithm))
	fmt.Fprintf(&s, "  Signer key fingerprint: %s\n", dash(b.SignerFingerprint))
	fmt.Fprintf(&s, "  Timestamp: %s\n", dash(b.Timestamp))
	fmt.Fprintf(&s, "  Host count: %d\n", b.HostCount)
	fmt.Fprintf(&s, "  Hybrid groups active: %s\n", joinOrNone(b.HybridGroups))
	fmt.Fprintf(&s, "  Signature holds: %t\n\n", b.SignatureHolds)
	writeList(&s, "Cryptographic guarantees that hold", b.Guarantees)
	writeList(&s, "What failed", b.Failures)
	writeList(&s, "What is unsigned or unrecorded", b.Unsigned)
	fmt.Fprintf(&s, "Mapped control readiness\n")
	for _, c := range b.Controls {
		fmt.Fprintf(&s, "  %s [%s]: %s\n", c.Name, c.Status, c.Summary)
	}
	fmt.Fprintf(&s, "\n%s\n", b.Limitations)
	return s.String()
}

func renderBriefMarkdown(b *Brief) string {
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\n\n", b.Title)
	fmt.Fprintf(&s, "Offline check. Network calls: %d.\n\n", b.NetworkCalls)
	fmt.Fprintf(&s, "## What was verified\n\n")
	fmt.Fprintf(&s, "- Document: `%s`\n", b.Kind)
	fmt.Fprintf(&s, "- Algorithm: `%s`\n", dash(b.Algorithm))
	fmt.Fprintf(&s, "- Signer key fingerprint: `%s`\n", dash(b.SignerFingerprint))
	fmt.Fprintf(&s, "- Timestamp: `%s`\n", dash(b.Timestamp))
	fmt.Fprintf(&s, "- Host count: %d\n", b.HostCount)
	fmt.Fprintf(&s, "- Hybrid groups active: %s\n", joinOrNone(b.HybridGroups))
	fmt.Fprintf(&s, "- Signature holds: %t\n\n", b.SignatureHolds)
	writeMDList(&s, "Cryptographic guarantees that hold", b.Guarantees)
	writeMDList(&s, "What failed", b.Failures)
	writeMDList(&s, "What is unsigned or unrecorded", b.Unsigned)
	fmt.Fprintf(&s, "## Mapped control readiness\n\n")
	for _, c := range b.Controls {
		fmt.Fprintf(&s, "- **%s** (%s): %s\n", c.Name, c.Status, c.Summary)
	}
	fmt.Fprintf(&s, "\n%s\n", b.Limitations)
	return s.String()
}

func renderDiffText(d *DiffResult) string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s\n", d.Title)
	fmt.Fprintf(&s, "Before: %s\nAfter: %s\nOutcome: %s\nExit code: %d\n\n", d.Before, d.After, d.Outcome, d.ExitCode)
	writeChanges(&s, "Tamper and chain-of-custody anomalies", d.Tamper)
	writeChanges(&s, "Cryptographic regressions", d.Regressions)
	writeChanges(&s, "Improvements", d.Improvements)
	lost, retired := splitCoverage(d.Coverage)
	writeChanges(&s, "Lost scan coverage", lost)
	if len(retired) > 0 {
		writeChanges(&s, "Retired targets", retired)
	}
	fmt.Fprintf(&s, "%s\n", d.Limitations)
	return s.String()
}

func renderDiffMarkdown(d *DiffResult) string {
	var s strings.Builder
	fmt.Fprintf(&s, "# %s\n\n", d.Title)
	fmt.Fprintf(&s, "- Before: `%s`\n- After: `%s`\n- Outcome: **%s**\n- Exit code: %d\n\n", d.Before, d.After, d.Outcome, d.ExitCode)
	writeMDChanges(&s, "Tamper and chain-of-custody anomalies", d.Tamper)
	writeMDChanges(&s, "Cryptographic regressions", d.Regressions)
	writeMDChanges(&s, "Improvements", d.Improvements)
	lost, retired := splitCoverage(d.Coverage)
	writeMDChanges(&s, "Lost scan coverage", lost)
	if len(retired) > 0 {
		writeMDChanges(&s, "Retired targets", retired)
	}
	fmt.Fprintf(&s, "%s\n", d.Limitations)
	return s.String()
}

func writeList(s *strings.Builder, title string, items []string) {
	fmt.Fprintf(s, "%s\n", title)
	if len(items) == 0 {
		fmt.Fprintf(s, "  (none)\n\n")
		return
	}
	for _, item := range items {
		fmt.Fprintf(s, "  - %s\n", item)
	}
	s.WriteString("\n")
}

func writeMDList(s *strings.Builder, title string, items []string) {
	fmt.Fprintf(s, "## %s\n\n", title)
	if len(items) == 0 {
		fmt.Fprintf(s, "- (none)\n\n")
		return
	}
	for _, item := range items {
		fmt.Fprintf(s, "- %s\n", item)
	}
	s.WriteString("\n")
}

func writeChanges(s *strings.Builder, title string, items []Change) {
	fmt.Fprintf(s, "%s\n", title)
	if len(items) == 0 {
		fmt.Fprintf(s, "  (none)\n\n")
		return
	}
	for _, item := range items {
		fmt.Fprintf(s, "  - %s\n", item.Detail)
	}
	s.WriteString("\n")
}

func writeMDChanges(s *strings.Builder, title string, items []Change) {
	fmt.Fprintf(s, "## %s\n\n", title)
	if len(items) == 0 {
		fmt.Fprintf(s, "- (none)\n\n")
		return
	}
	for _, item := range items {
		fmt.Fprintf(s, "- %s\n", item.Detail)
	}
	s.WriteString("\n")
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "(none)"
	}
	return s
}

func joinOrNone(items []string) string {
	if len(items) == 0 {
		return "(none)"
	}
	return strings.Join(items, ", ")
}
