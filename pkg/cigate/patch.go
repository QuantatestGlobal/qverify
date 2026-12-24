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
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

var (
	reSSLProtocols   = regexp.MustCompile(`(?i)(ssl_protocols\s+)[^;]+;`)
	reSSLCiphers     = regexp.MustCompile(`(?i)(ssl_ciphers\s+)[^;]+;`)
	reSSLProtocol    = regexp.MustCompile(`(?i)(SSLProtocol\s+).+`)
	reSSLCipherSuite = regexp.MustCompile(`(?i)(SSLCipherSuite\s+).+`)
	reMinVersion     = regexp.MustCompile(`(?i)(MinVersion:\s*)tls\.VersionTLS1[012]`)
	reNodeMin        = regexp.MustCompile(`(?i)(minVersion:\s*['"])TLSv1(?:\.[0-2])?(['"])`)
	reGenRSA         = regexp.MustCompile(`(?i)openssl\s+genrsa\b.*`)
	reSSLPolicy      = regexp.MustCompile(`(?i)(ssl_policy\s*=\s*")[^"]+(")`)
	reMinProto       = regexp.MustCompile(`(?i)(minimum_protocol_version\s*=\s*")[^"]+(")`)
	reEncryptedOff   = regexp.MustCompile(`(?i)((?:storage_)?encrypted\s*=\s*)false`)
)

const tls13Ciphers = "TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256"

func applyFindingPatches(raw []byte, findings []Finding) []byte {
	text := strings.ReplaceAll(string(raw), "\r\n", "\n")
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	if text == "" {
		return raw
	}
	changed := false
	seenLine := map[int]bool{}
	for _, f := range findings {
		idx := f.Line - 1
		if idx < 0 || idx >= len(lines) {
			continue
		}
		if seenLine[idx] && f.RuleID != "CIGATE-TLS-008" && f.RuleID != "CIGATE-K8S-001" && f.RuleID != "CIGATE-TF-005" {
			continue
		}
		next, extra, ok := rewriteLine(lines[idx], f)
		if !ok {
			continue
		}
		seenLine[idx] = true
		changed = true
		if len(extra) == 0 {
			lines[idx] = next
			continue
		}
		repl := append([]string{next}, extra...)
		lines = append(lines[:idx], append(repl, lines[idx+1:]...)...)
	}
	if needsHybridInsert(findings) && !hasHybrid(strings.Join(lines, "\n")) {
		lines = insertHybridHint(lines, findings)
		changed = true
	}
	if needsIngressTLS(findings) {
		lines = insertIngressTLS(lines)
		changed = true
	}
	if !changed {
		return raw
	}
	out := strings.Join(lines, "\n")
	if strings.HasSuffix(text, "\n") || strings.HasSuffix(string(raw), "\n") {
		out += "\n"
	}
	return []byte(out)
}

func rewriteLine(line string, f Finding) (string, []string, bool) {
	switch f.RuleID {
	case "CIGATE-TLS-001", "CIGATE-TLS-002", "CIGATE-TLS-003":
		if reSSLProtocols.MatchString(line) {
			return reSSLProtocols.ReplaceAllString(line, `${1}TLSv1.3;`), nil, true
		}
		if reSSLProtocol.MatchString(line) {
			return reSSLProtocol.ReplaceAllString(line, `${1}TLSv1.3`), nil, true
		}
		if reMinVersion.MatchString(line) {
			return reMinVersion.ReplaceAllString(line, `${1}tls.VersionTLS13`), nil, true
		}
		if reNodeMin.MatchString(line) {
			return reNodeMin.ReplaceAllString(line, `${1}TLSv1.3${2}`), nil, true
		}
		if strings.Contains(strings.ToLower(line), "ssl-min-ver") {
			return regexp.MustCompile(`(?i)ssl-min-ver\s+\S+`).ReplaceAllString(line, "ssl-min-ver TLSv1.3"), nil, true
		}
		if strings.Contains(line, "TLSv1") || strings.Contains(line, "VersionTLS") {
			next := line
			next = strings.ReplaceAll(next, "TLSv1.2", "TLSv1.3")
			next = strings.ReplaceAll(next, "TLSv1.1", "TLSv1.3")
			next = strings.ReplaceAll(next, "TLSv1.0", "TLSv1.3")
			next = strings.ReplaceAll(next, "TLSv1 ", "TLSv1.3 ")
			next = strings.ReplaceAll(next, "VersionTLS12", "VersionTLS13")
			next = strings.ReplaceAll(next, "VersionTLS11", "VersionTLS13")
			next = strings.ReplaceAll(next, "VersionTLS10", "VersionTLS13")
			return next, nil, next != line
		}
	case "CIGATE-TLS-004", "CIGATE-TLS-005", "CIGATE-TLS-006", "CIGATE-TLS-007":
		if reSSLCiphers.MatchString(line) {
			return reSSLCiphers.ReplaceAllString(line, `${1}`+tls13Ciphers+`;`), nil, true
		}
		if reSSLCipherSuite.MatchString(line) {
			return reSSLCipherSuite.ReplaceAllString(line, `${1}`+tls13Ciphers), nil, true
		}
		return indentOf(line) + "# Quantatest Global: replace weak ciphers with TLS 1.3 AEAD suites: " + tls13Ciphers, nil, true
	case "CIGATE-CTR-001", "CIGATE-CTR-002":
		if reGenRSA.MatchString(line) {
			next := reGenRSA.ReplaceAllString(line, "openssl genpkey -algorithm ML-DSA-87 -out pqc.key")
			return next, []string{indentOf(line) + "# Enable hybrid TLS (X25519MLKEM768); do not ship a classical RSA listener."}, true
		}
	case "CIGATE-TF-001", "CIGATE-TF-002":
		if reSSLPolicy.MatchString(line) {
			return reSSLPolicy.ReplaceAllString(line, `${1}ELBSecurityPolicy-TLS13-1-2-2021-06${2}`), nil, true
		}
		if reMinProto.MatchString(line) {
			return reMinProto.ReplaceAllString(line, `${1}TLSv1.2_2021${2}`), nil, true
		}
		next := reLegacyELB2016.ReplaceAllString(line, "ELBSecurityPolicy-TLS13-1-2-2021-06")
		next = reLegacyTLS12.ReplaceAllString(next, "ELBSecurityPolicy-TLS13-1-2-2021-06")
		return next, nil, next != line
	case "CIGATE-TF-003":
		if reEncryptedOff.MatchString(line) {
			return reEncryptedOff.ReplaceAllString(line, `${1}true`), nil, true
		}
		if strings.Contains(strings.ToLower(line), "disabled") {
			return strings.ReplaceAll(line, "disabled", "required"), nil, true
		}
	case "CIGATE-K8S-002":
		next := line
		next = strings.ReplaceAll(next, "TLSv1.2", "TLSv1.3")
		next = strings.ReplaceAll(next, "TLSv1.1", "TLSv1.3")
		next = strings.ReplaceAll(next, "TLSv1.0", "TLSv1.3")
		next = strings.ReplaceAll(next, "TLSv1.3.3", "TLSv1.3")
		return next, nil, next != line
	}
	return line, nil, false
}

func needsHybridInsert(findings []Finding) bool {
	for _, f := range findings {
		if f.RuleID == "CIGATE-TLS-008" || f.RuleID == "CIGATE-K8S-004" || f.RuleID == "CIGATE-TF-005" {
			return true
		}
	}
	return false
}

func needsIngressTLS(findings []Finding) bool {
	for _, f := range findings {
		if f.RuleID == "CIGATE-K8S-001" {
			return true
		}
	}
	return false
}

func insertHybridHint(lines []string, findings []Finding) []string {
	hint := "# Quantatest Global: enable TLS 1.3 with X25519MLKEM768."
	insertAt := 0
	for _, f := range findings {
		if f.RuleID == "CIGATE-TLS-008" || f.RuleID == "CIGATE-K8S-004" || f.RuleID == "CIGATE-TF-005" {
			if f.Line-1 >= 0 && f.Line-1 < len(lines) {
				insertAt = f.Line
			}
			break
		}
	}
	if insertAt > len(lines) {
		insertAt = len(lines)
	}
	out := append([]string{}, lines[:insertAt]...)
	out = append(out, hint)
	out = append(out, lines[insertAt:]...)
	return out
}

func insertIngressTLS(lines []string) []string {
	joined := strings.Join(lines, "\n")
	if strings.Contains(joined, "\n  tls:") || strings.Contains(joined, "\ntls:") {
		return lines
	}
	block := []string{
		"  tls:",
		"    - hosts:",
		"        - app.example",
		"      secretName: pqc-tls",
		"  # Quantatest Global: enable TLS 1.3 and X25519MLKEM768.",
	}
	// Insert before the last line of an Ingress spec when possible.
	for i, line := range lines {
		if strings.TrimSpace(line) == "spec:" {
			out := append([]string{}, lines[:i+1]...)
			out = append(out, block...)
			out = append(out, lines[i+1:]...)
			return out
		}
	}
	return append(lines, block...)
}

func indentOf(line string) string {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	return line[:i]
}

func singleFindingPatch(rel string, raw []byte, f Finding) string {
	patched := applyFindingPatches(raw, []Finding{f})
	return UnifiedDiff(rel, raw, patched)
}

func combinePatches(root string, files map[string][]byte) string {
	if len(files) == 0 {
		return ""
	}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	for _, name := range names {
		orig, err := readOriginal(root, name)
		if err != nil {
			continue
		}
		diff := UnifiedDiff(name, orig, files[name])
		if diff != "" {
			b.WriteString(diff)
			if !strings.HasSuffix(diff, "\n") {
				b.WriteByte('\n')
			}
		}
	}
	return b.String()
}

func readOriginal(root, rel string) ([]byte, error) {
	return readFile(filepath.Join(root, filepath.FromSlash(rel)))
}

// UnifiedDiff returns a ready-to-apply unified diff from old to new.
func UnifiedDiff(path string, oldRaw, newRaw []byte) string {
	oldText := strings.ReplaceAll(string(oldRaw), "\r\n", "\n")
	newText := strings.ReplaceAll(string(newRaw), "\r\n", "\n")
	if oldText == newText {
		return ""
	}
	a := splitDiffLines(oldText)
	b := splitDiffLines(newText)
	ops := diffOps(a, b)
	hunks := buildHunks(ops)
	if len(hunks) == 0 {
		return ""
	}
	var buf strings.Builder
	fmt.Fprintf(&buf, "--- a/%s\n+++ b/%s\n", path, path)
	for _, h := range hunks {
		fmt.Fprintf(&buf, "@@ -%d,%d +%d,%d @@\n", h.oldStart, h.oldCount, h.newStart, h.newCount)
		for _, line := range h.lines {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	return buf.String()
}

func splitDiffLines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	return strings.Split(text, "\n")
}

type diffOp struct {
	kind byte // ' ', '-', '+'
	line string
	ai   int
	bi   int
}

func diffOps(a, b []string) []diffOp {
	n, m := len(a), len(b)
	dp := make([][]int, n+1)
	for i := range dp {
		dp[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	var ops []diffOp
	i, j := 0, 0
	for i < n && j < m {
		if a[i] == b[j] {
			ops = append(ops, diffOp{kind: ' ', line: a[i], ai: i, bi: j})
			i++
			j++
			continue
		}
		if dp[i+1][j] >= dp[i][j+1] {
			ops = append(ops, diffOp{kind: '-', line: a[i], ai: i, bi: j})
			i++
			continue
		}
		ops = append(ops, diffOp{kind: '+', line: b[j], ai: i, bi: j})
		j++
	}
	for ; i < n; i++ {
		ops = append(ops, diffOp{kind: '-', line: a[i], ai: i, bi: j})
	}
	for ; j < m; j++ {
		ops = append(ops, diffOp{kind: '+', line: b[j], ai: i, bi: j})
	}
	return ops
}

type hunk struct {
	oldStart, oldCount int
	newStart, newCount int
	lines              []string
}

func buildHunks(ops []diffOp) []hunk {
	const ctx = 3
	var changeIdx []int
	for i, op := range ops {
		if op.kind != ' ' {
			changeIdx = append(changeIdx, i)
		}
	}
	if len(changeIdx) == 0 {
		return nil
	}
	var hunks []hunk
	i := 0
	for i < len(changeIdx) {
		start := changeIdx[i] - ctx
		if start < 0 {
			start = 0
		}
		end := changeIdx[i] + ctx
		j := i
		for j+1 < len(changeIdx) && changeIdx[j+1]-ctx <= end+1 {
			j++
			end = changeIdx[j] + ctx
		}
		if end >= len(ops) {
			end = len(ops) - 1
		}
		h := hunk{oldStart: 1, newStart: 1}
		if start < len(ops) {
			h.oldStart = ops[start].ai + 1
			h.newStart = ops[start].bi + 1
		}
		for k := start; k <= end; k++ {
			op := ops[k]
			h.lines = append(h.lines, string(op.kind)+op.line)
			switch op.kind {
			case ' ':
				h.oldCount++
				h.newCount++
			case '-':
				h.oldCount++
			case '+':
				h.newCount++
			}
		}
		if h.oldCount == 0 {
			h.oldStart = ops[start].ai
			if h.oldStart < 1 {
				h.oldStart = 1
			}
		}
		if h.newCount == 0 {
			h.newStart = ops[start].bi
			if h.newStart < 1 {
				h.newStart = 1
			}
		}
		hunks = append(hunks, h)
		i = j + 1
	}
	return hunks
}
