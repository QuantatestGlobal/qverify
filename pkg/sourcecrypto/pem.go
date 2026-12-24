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

import "strings"

func pemPrivateHeader(line string) (kind, header string) {
	switch {
	case strings.Contains(line, "BEGIN RSA PRIVATE KEY"):
		return "RSA-PRIVATE-KEY", "BEGIN RSA PRIVATE KEY"
	case strings.Contains(line, "BEGIN EC PRIVATE KEY"):
		return "EC-PRIVATE-KEY", "BEGIN EC PRIVATE KEY"
	case strings.Contains(line, "BEGIN PRIVATE KEY"):
		return "PKCS8-PRIVATE-KEY", "BEGIN PRIVATE KEY"
	default:
		return "", ""
	}
}

func redactPEMLine(header string) string {
	return "-----" + header + "----- " + redactedMarker
}

func looksLikePEMBody(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" {
		return true
	}
	if strings.Contains(s, "END ") && strings.Contains(s, "PRIVATE KEY") {
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			continue
		}
		return false
	}
	return len(s) >= 8
}

func redactIfKeyMaterial(snippet string) string {
	if strings.Contains(snippet, "PRIVATE KEY") || strings.Contains(snippet, "BEGIN ") {
		if kind, header := pemPrivateHeader(snippet); kind != "" {
			return redactPEMLine(header)
		}
		return redactedMarker
	}
	return snippet
}
