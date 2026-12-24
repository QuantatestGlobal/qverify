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
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	maxFile = 1 << 20
	maxLine = 64 << 10
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, "dist": true,
	".next": true, ".terraform": true, ".pilot-data": true,
}

// Scan walks root and returns policy findings plus a combined unified patch.
func Scan(root, failOn string) (*Result, error) {
	if failOn == "" {
		failOn = SeverityHigh
	}
	switch failOn {
	case SeverityCritical, SeverityHigh, SeverityMedium:
	default:
		return nil, fmt.Errorf("cigate: --fail-on must be critical, high, or medium")
	}
	resolved, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("cigate: path %s is not a directory", root)
	}

	var findings []Finding
	filePatches := map[string][]byte{}
	err = filepath.WalkDir(resolved, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxFile {
			return nil
		}
		rel, err := filepath.Rel(resolved, path)
		if err != nil {
			rel = path
		}
		rel = filepath.ToSlash(rel)
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if isBinary(raw) {
			return nil
		}
		found, patched := scanFile(rel, raw)
		findings = append(findings, found...)
		if patched != nil && !bytes.Equal(raw, patched) {
			filePatches[rel] = patched
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
	if findings == nil {
		findings = []Finding{}
	}

	res := &Result{
		Schema:    SchemaResult,
		Generator: "qreadiness-ci-gate",
		Path:      resolved,
		FailOn:    failOn,
		Findings:  findings,
		Patch:     combinePatches(resolved, filePatches),
	}
	res.Passed = !failsGate(findings, failOn)
	return res, nil
}

func scanFile(rel string, raw []byte) ([]Finding, []byte) {
	text := string(raw)
	lines := splitKeep(text)
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))

	var findings []Finding
	switch {
	case isDockerfile(base):
		findings = append(findings, scanDockerfile(rel, lines)...)
	case ext == ".tf" || ext == ".tf.json":
		findings = append(findings, scanTerraform(rel, lines, text)...)
	case isYAML(ext) && looksLikeKubeOrHelm(base, text):
		findings = append(findings, scanContainers(rel, lines, text)...)
	case isTLSCandidate(rel, base, ext, text):
		findings = append(findings, scanTLS(rel, lines, text)...)
	}
	if extra := scanWeakKeygen(rel, lines); len(extra) > 0 {
		findings = mergeFindings(findings, extra)
	}

	if len(findings) == 0 {
		return nil, nil
	}
	patched := applyFindingPatches(raw, findings)
	for i := range findings {
		findings[i].Patch = singleFindingPatch(rel, raw, findings[i])
	}
	return findings, patched
}

func isDockerfile(base string) bool {
	return base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile")
}

func isYAML(ext string) bool {
	return ext == ".yaml" || ext == ".yml"
}

func looksLikeKubeOrHelm(base, text string) bool {
	if base == "values.yaml" || base == "values.yml" {
		return true
	}
	lower := strings.ToLower(text)
	return strings.Contains(lower, "apiversion:") && (strings.Contains(lower, "kind: ingress") ||
		strings.Contains(lower, "kind: service") || strings.Contains(lower, "kind: deployment") ||
		strings.Contains(lower, "kind: daemonset") || strings.Contains(lower, "kind: statefulset"))
}

func isTLSCandidate(rel, base, ext, text string) bool {
	switch base {
	case "nginx.conf", "haproxy.cfg", "httpd.conf", "apache2.conf", "ssl.conf", "envoy.yaml", "envoy.yml":
		return true
	}
	if strings.Contains(base, "nginx") || strings.Contains(base, "haproxy") || strings.Contains(base, "envoy") {
		return true
	}
	lower := strings.ToLower(text)
	switch ext {
	case ".conf", ".cfg", ".cnf", ".config":
		return strings.Contains(lower, "ssl_") || strings.Contains(lower, "sslprotocol") ||
			strings.Contains(lower, "tls") || strings.Contains(lower, "bind ")
	case ".go":
		return strings.Contains(text, "crypto/tls") || strings.Contains(text, "tls.Config")
	case ".js", ".ts", ".mjs", ".cjs":
		return strings.Contains(lower, "tls.") || strings.Contains(lower, "https.") ||
			strings.Contains(lower, "createserver") || strings.Contains(lower, "minversion")
	case ".py":
		return strings.Contains(lower, "ssl.") || strings.Contains(lower, "sslcontext")
	case ".yaml", ".yml":
		return strings.Contains(lower, "tls") || strings.Contains(lower, "ssl")
	}
	_ = rel
	return false
}

func isBinary(raw []byte) bool {
	n := len(raw)
	if n > 512 {
		n = 512
	}
	if bytes.IndexByte(raw[:n], 0) >= 0 {
		return true
	}
	return !utf8.Valid(raw[:n])
}

func splitKeep(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if text == "" {
		return nil
	}
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), maxLine)
	var lines []string
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	if strings.HasSuffix(text, "\n") {
		return lines
	}
	return lines
}

func mergeFindings(a, b []Finding) []Finding {
	seen := map[string]bool{}
	var out []Finding
	for _, f := range append(a, b...) {
		key := fmt.Sprintf("%s:%d:%s", f.Path, f.Line, f.RuleID)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	return out
}

func finding(path string, line int, severity, rule, msg, evidence string) Finding {
	if len(evidence) > 160 {
		evidence = evidence[:160]
	}
	return Finding{
		Path: path, Line: line, Severity: severity, RuleID: rule,
		Message: msg, Evidence: strings.TrimSpace(evidence),
	}
}

func hasHybrid(text string) bool {
	upper := strings.ToUpper(text)
	return strings.Contains(upper, "X25519MLKEM768") ||
		strings.Contains(upper, "SECP384R1MLKEM1024") ||
		strings.Contains(upper, "SECP256R1MLKEM768") ||
		strings.Contains(upper, "ML-KEM") ||
		strings.Contains(upper, "MLKEM")
}
