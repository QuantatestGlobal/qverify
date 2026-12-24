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
	reTLS10 = regexp.MustCompile(`(?i)(?:^|[^0-9A-Za-z])(?:TLS\s*v?1\.0|TLSv1(?:\.0)?|SSLv3|SSLv2|VersionTLS10|VersionSSL30|PROTOCOL_TLSv1(?:_0)?|TLSv1_method|min(?:imum)?[_-]?protocol[_-]?version\s*[:=]\s*['"]?TLSv1(?:\.0)?|ssl-min-ver\s+TLSv1(?:\.0)?)(?:$|[^0-9A-Za-z.])`)
	reTLS11 = regexp.MustCompile(`(?i)(?:TLS\s*v?1\.1|TLSv1\.1|VersionTLS11|PROTOCOL_TLSv1_1|TLSv1_1_method|min(?:imum)?[_-]?protocol[_-]?version\s*[:=]\s*['"]?TLSv1\.1)`)
	reTLS12 = regexp.MustCompile(`(?i)(?:TLS\s*v?1\.2|TLSv1\.2|VersionTLS12|PROTOCOL_TLSv1_2|min(?:imum)?[_-]?protocol[_-]?version\s*[:=]\s*['"]?TLSv1\.2|ssl-min-ver\s+TLSv1\.2)`)
	reTLS13 = regexp.MustCompile(`(?i)(?:TLS\s*v?1\.3|TLSv1\.3|VersionTLS13|PROTOCOL_TLS(?:v1_3)?|min(?:imum)?[_-]?protocol[_-]?version\s*[:=]\s*['"]?TLSv1\.3|ssl-min-ver\s+TLSv1\.3)`)
	reRC4   = regexp.MustCompile(`(?i)\bRC4\b`)
	re3DES  = regexp.MustCompile(`(?i)\b(?:3DES|DES-CBC3|TLS_RSA_WITH_3DES)`)
	reCBC   = regexp.MustCompile(`(?i)(?:_CBC_|\bCBC\b|AES128-SHA\b|AES256-SHA\b|DES-CBC)`)
	reSHA1  = regexp.MustCompile(`(?i)(?:\bSHA-?1\b|_SHA\b|WITH_SHA\b)`)
	reSHA2  = regexp.MustCompile(`(?i)SHA-?(?:256|384|512)`)
)

func scanTLS(rel string, lines []string, text string) []Finding {
	var out []Finding
	sawTLS := false
	sawTLS13 := reTLS13.MatchString(text)
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
			continue
		}
		n := i + 1
		if isTLSDirective(line) {
			sawTLS = true
		}
		if reTLS10.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-TLS-001",
				"TLS 1.0 or SSL is enabled. Restrict the listener to TLS 1.3 and enable hybrid ML-KEM (X25519MLKEM768 or SecP384r1MLKEM1024).", line))
		}
		if reTLS11.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-TLS-002",
				"TLS 1.1 is enabled. Restrict the listener to TLS 1.3 and enable hybrid ML-KEM (X25519MLKEM768 or SecP384r1MLKEM1024).", line))
		}
		if reTLS12.MatchString(line) && !reTLS13.MatchString(line) && !fileAllowsTLS13(text) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-TLS-003",
				"TLS 1.2-only configuration. Require TLS 1.3 and offer X25519MLKEM768.", line))
		}
		if reRC4.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-TLS-004",
				"RC4 cipher is configured. Replace the cipher list with TLS 1.3 AEAD suites.", line))
		}
		if re3DES.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-TLS-005",
				"3DES cipher is configured. Replace the cipher list with TLS 1.3 AEAD suites.", line))
		}
		if reCBC.MatchString(line) && looksLikeCipherLine(line) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-TLS-006",
				"CBC cipher is configured. TLS 1.3 AEAD suites replace CBC.", line))
		}
		if reSHA1.MatchString(line) && !reSHA2.MatchString(line) && looksLikeCipherLine(line) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-TLS-007",
				"SHA-1 is configured on a TLS cipher or MAC. Use TLS 1.3 AEAD suites.", line))
		}
		if isTLS12OnlyMinVersion(line) && !sawTLS13 && !fileAllowsTLS13(text) {
			// already covered by CIGATE-TLS-003 when the token is present
		}
	}
	if sawTLS && !hasHybrid(text) {
		line := firstTLSLine(lines)
		out = append(out, finding(rel, line, SeverityMedium, "CIGATE-TLS-008",
			"TLS listener does not name a hybrid ML-KEM group. Offer X25519MLKEM768 or SecP384r1MLKEM1024.", lines[max(line-1, 0)]))
	}
	if sawTLS && !sawTLS13 && !fileAllowsTLS13(text) && !hasRule(out, "CIGATE-TLS-003") && !hasRule(out, "CIGATE-TLS-001") && !hasRule(out, "CIGATE-TLS-002") {
		line := firstTLSLine(lines)
		out = append(out, finding(rel, line, SeverityHigh, "CIGATE-TLS-003",
			"TLS configuration does not require TLS 1.3. Restrict protocols to TLS 1.3.", lines[max(line-1, 0)]))
	}
	return out
}

func isTLSDirective(line string) bool {
	l := strings.ToLower(line)
	return strings.Contains(l, "ssl_protocol") || strings.Contains(l, "sslprotocol") ||
		strings.Contains(l, "ssl_cipher") || strings.Contains(l, "sslciphersuite") ||
		strings.Contains(l, "tls") || strings.Contains(l, "minversion") ||
		strings.Contains(l, "cipher") || strings.Contains(l, "listen") && strings.Contains(l, "ssl")
}

func looksLikeCipherLine(line string) bool {
	l := strings.ToLower(line)
	return strings.Contains(l, "cipher") || strings.Contains(l, "ssl_") ||
		strings.Contains(l, "ciphersuite") || strings.Contains(l, "tls_")
}

func fileAllowsTLS13(text string) bool {
	if reTLS13.MatchString(text) {
		return true
	}
	// Go TLS 1.3 is the default when MinVersion is unset or TLS 1.2 and MaxVersion is unset.
	if strings.Contains(text, "tls.Config") && !strings.Contains(text, "MaxVersion") &&
		!reTLS10.MatchString(text) && !reTLS11.MatchString(text) {
		if strings.Contains(text, "VersionTLS13") || !strings.Contains(text, "MinVersion") {
			return strings.Contains(text, "VersionTLS13")
		}
	}
	return false
}

func isTLS12OnlyMinVersion(line string) bool {
	return reTLS12.MatchString(line) && !reTLS13.MatchString(line)
}

func firstTLSLine(lines []string) int {
	for i, line := range lines {
		if isTLSDirective(line) {
			return i + 1
		}
	}
	if len(lines) == 0 {
		return 1
	}
	return 1
}

func hasRule(findings []Finding, rule string) bool {
	for _, f := range findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
