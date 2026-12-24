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
	reLegacyELB2016 = regexp.MustCompile(`(?i)ELBSecurityPolicy-2016-08|ELBSecurityPolicy-2015-05|ELBSecurityPolicy-TLS-1-0-2015-04`)
	reLegacyTLS12   = regexp.MustCompile(`(?i)ELBSecurityPolicy-TLS-1-2-2017-01|ELBSecurityPolicy-FS-1-2-2019-08|ELBSecurityPolicy-TLS-1-2-Ext-2018-06|TLSv1\.2_2019|TLSv1\.2_2018|TLSv1\.1_2016|TLSv1_2016|TLSv1\.2_2019`)
	reUnencrypted   = regexp.MustCompile(`(?i)(?:encrypted\s*=\s*false|storage_encrypted\s*=\s*false|encryption\s*=\s*false|transit_encryption\s*=\s*"?disabled"?|at_rest_encryption_enabled\s*=\s*false)`)
	reHTTPOnlyLB    = regexp.MustCompile(`(?i)protocol\s*=\s*"HTTP"`)
)

func scanTerraform(rel string, lines []string, text string) []Finding {
	var out []Finding
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		n := i + 1
		if reLegacyELB2016.MatchString(line) {
			out = append(out, finding(rel, n, SeverityCritical, "CIGATE-TF-001",
				"Legacy AWS load balancer TLS policy. Move to a TLS 1.3 policy and enable hybrid ML-KEM (X25519MLKEM768 or SecP384r1MLKEM1024).", line))
		} else if reLegacyTLS12.MatchString(line) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-TF-002",
				"TLS 1.2-era AWS security policy. Require TLS 1.3 (for example ELBSecurityPolicy-TLS13-1-2-2021-06) and offer X25519MLKEM768.", line))
		}
		if reUnencrypted.MatchString(line) {
			out = append(out, finding(rel, n, SeverityHigh, "CIGATE-TF-003",
				"Data-plane resource disables encryption. Enable encryption at rest or in transit.", line))
		}
		if reHTTPOnlyLB.MatchString(line) && strings.Contains(strings.ToLower(text), "aws_lb_listener") {
			out = append(out, finding(rel, n, SeverityMedium, "CIGATE-TF-004",
				"Load balancer listener uses HTTP. Terminate TLS 1.3 with hybrid ML-KEM.", line))
		}
	}
	if (strings.Contains(text, "aws_lb") || strings.Contains(text, "aws_alb") || strings.Contains(text, "aws_cloudfront")) &&
		!hasHybrid(text) && (strings.Contains(strings.ToLower(text), "ssl_policy") || strings.Contains(strings.ToLower(text), "tls")) {
		out = append(out, finding(rel, 1, SeverityMedium, "CIGATE-TF-005",
			"Terraform TLS edge does not name a hybrid ML-KEM group. Offer X25519MLKEM768.", firstNonEmpty(lines)))
	}
	return out
}
