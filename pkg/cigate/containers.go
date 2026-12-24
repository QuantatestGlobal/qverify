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
	"regexp"
	"strings"
)

var (
	reGenRSA1024 = regexp.MustCompile(`(?i)openssl\s+genrsa\b[^\n]*\b1024\b`)
	reGenRSA2048 = regexp.MustCompile(`(?i)openssl\s+genrsa\b[^\n]*\b2048\b`)
	reLegacyAnn  = regexp.MustCompile(`(?i)(?:nginx\.ingress\.kubernetes\.io/ssl-(?:protocols|ciphers)|ingress\.kubernetes\.io/ssl-|haproxy\.org/ssl)`)
)

func scanDockerfile(rel string, lines []string) []Finding {
	return scanWeakKeygen(rel, lines)
}

func scanWeakKeygen(rel string, lines []string) []Finding {
	var out []Finding
	for i, line := range lines {
		n := i + 1
		if reGenRSA1024.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-CTR-001",
				"openssl genrsa 1024 creates a weak RSA key. Prefer an ML-DSA-87 key and TLS 1.3 with hybrid ML-KEM.", line))
		} else if reGenRSA2048.MatchString(line) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-CTR-002",
				"openssl genrsa 2048 creates a classical RSA key. Move to TLS 1.3 with hybrid ML-KEM and sign with ML-DSA-87.", line))
		}
	}
	return out
}

func scanContainers(rel string, lines []string, text string) []Finding {
	var out []Finding
	docs := splitYAMLDocs(lines)
	for _, doc := range docs {
		kind := yamlKind(doc.lines)
		switch strings.ToLower(kind) {
		case "ingress":
			out = append(out, scanIngress(rel, doc)...)
		case "service":
			out = append(out, scanService(rel, doc)...)
		case "deployment", "daemonset", "statefulset":
			out = append(out, scanWorkload(rel, doc)...)
		}
		if kind == "" && (strings.HasSuffix(strings.ToLower(rel), "values.yaml") || strings.HasSuffix(strings.ToLower(rel), "values.yml")) {
			out = append(out, scanHelmValues(rel, doc)...)
		}
	}
	for i, line := range lines {
		if reLegacyAnn.MatchString(line) {
			if reTLS10.MatchString(line) || reTLS11.MatchString(line) || reTLS12.MatchString(line) ||
				reRC4.MatchString(line) || re3DES.MatchString(line) || reCBC.MatchString(line) ||
				strings.Contains(strings.ToLower(line), "tlsv1") {
				out = append(out, finding(rel, i+1, SeverityHigh, "CIGATE-K8S-002",
					"Legacy TLS annotation. Set ingress TLS to 1.3 and enable hybrid ML-KEM (X25519MLKEM768 or SecP384r1MLKEM1024).", line))
			}
		}
	}
	if looksLikeTLSConfig(text) && !hasHybrid(text) {
		out = append(out, finding(rel, 1, SeverityMedium, "CIGATE-K8S-004",
			"Kubernetes or Helm TLS settings do not name a hybrid ML-KEM group.", firstNonEmpty(lines)))
	}
	return mergeFindings(nil, out)
}

type yamlDoc struct {
	start int
	lines []string
}

func splitYAMLDocs(lines []string) []yamlDoc {
	var docs []yamlDoc
	start := 0
	cur := []string{}
	flush := func(at int) {
		if len(cur) == 0 {
			return
		}
		docs = append(docs, yamlDoc{start: at, lines: append([]string(nil), cur...)})
		cur = nil
	}
	for i, line := range lines {
		if strings.TrimSpace(line) == "---" {
			flush(start)
			start = i + 1
			continue
		}
		if len(cur) == 0 {
			start = i
		}
		cur = append(cur, line)
	}
	flush(start)
	if len(docs) == 0 {
		docs = append(docs, yamlDoc{start: 0, lines: lines})
	}
	return docs
}

func yamlKind(lines []string) string {
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(strings.ToLower(trim), "kind:") {
			return strings.TrimSpace(trim[5:])
		}
	}
	return ""
}

func scanIngress(rel string, doc yamlDoc) []Finding {
	var out []Finding
	hasTLS := false
	tlsLine := doc.start + 1
	for i, line := range doc.lines {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "tls:") || trim == "tls:" {
			hasTLS = true
			tlsLine = doc.start + i + 1
		}
	}
	if !hasTLS {
		out = append(out, finding(rel, doc.start+1, SeverityHigh, "CIGATE-K8S-001",
			"Ingress has no TLS block. Terminate HTTPS with TLS 1.3 and hybrid ML-KEM.", "kind: Ingress"))
	}
	_ = tlsLine
	return out
}

func scanService(rel string, doc yamlDoc) []Finding {
	text := strings.ToLower(strings.Join(doc.lines, "\n"))
	if strings.Contains(text, "type: loadbalancer") && !strings.Contains(text, "443") && strings.Contains(text, "port: 80") {
		return []Finding{finding(rel, doc.start+1, SeverityHigh, "CIGATE-K8S-003",
			"LoadBalancer Service exposes unencrypted port 80 without 443. Expose TLS 1.3 on port 443 with hybrid ML-KEM.", "type: LoadBalancer")}
	}
	return nil
}

func scanWorkload(rel string, doc yamlDoc) []Finding {
	var out []Finding
	for i, line := range doc.lines {
		if reGenRSA1024.MatchString(line) || reGenRSA2048.MatchString(line) {
			out = append(out, scanWeakKeygen(rel, []string{line})...)
			if len(out) > 0 {
				out[len(out)-1].Line = doc.start + i + 1
			}
		}
	}
	return out
}

func scanHelmValues(rel string, doc yamlDoc) []Finding {
	var out []Finding
	text := strings.Join(doc.lines, "\n")
	lower := strings.ToLower(text)
	if strings.Contains(lower, "tls:") && (strings.Contains(lower, "enabled: false") || strings.Contains(lower, "enabled:false")) {
		line := 1
		for i, l := range doc.lines {
			if strings.Contains(strings.ToLower(l), "enabled: false") || strings.Contains(strings.ToLower(l), "enabled:false") {
				line = doc.start + i + 1
				break
			}
		}
		out = append(out, finding(rel, line, SeverityHigh, "CIGATE-K8S-001",
			"Helm values disable TLS. Enable TLS 1.3 and enable hybrid ML-KEM (X25519MLKEM768 or SecP384r1MLKEM1024).", "tls.enabled: false"))
	}
	if strings.Contains(lower, "ingress:") && !strings.Contains(lower, "tls:") {
		out = append(out, finding(rel, doc.start+1, SeverityHigh, "CIGATE-K8S-001",
			"Helm ingress values omit TLS. Add a TLS 1.3 listener and a hybrid ML-KEM group.", "ingress:"))
	}
	for i, line := range doc.lines {
		if reTLS10.MatchString(line) || reTLS11.MatchString(line) || (reTLS12.MatchString(line) && !reTLS13.MatchString(line) && strings.Contains(strings.ToLower(line), "tls")) {
			sev := SeverityHigh
			rule := "CIGATE-K8S-002"
			if reTLS10.MatchString(line) || reTLS11.MatchString(line) {
				sev = SeverityCritical
			}
			out = append(out, finding(rel, doc.start+i+1, sev, rule,
				"Helm values name a legacy TLS version. Require TLS 1.3.", line))
		}
	}
	return out
}

func looksLikeTLSConfig(text string) bool {
	l := strings.ToLower(text)
	return strings.Contains(l, "tls") || strings.Contains(l, "ssl")
}

func firstNonEmpty(lines []string) string {
	for _, line := range lines {
		if strings.TrimSpace(line) != "" {
			return line
		}
	}
	return ""
}
