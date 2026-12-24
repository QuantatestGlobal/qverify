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
	"strings"
	"time"
)

func hybridGroup(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" {
		return false
	}
	upper := strings.ToUpper(n)
	return strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM") ||
		n == groupCNSA || n == groupCompat || n == groupP256
}

func classicalGroup(name string) bool {
	n := strings.TrimSpace(name)
	if n == "" || hybridGroup(n) {
		return false
	}
	lower := strings.ToLower(n)
	switch lower {
	case "x25519", "secp256r1", "secp384r1", "secp521r1", "p-256", "p-384", "p-521",
		"curve25519", "prime256v1", "x448":
		return true
	}
	return strings.Contains(lower, "secp") || strings.Contains(lower, "x25519") || strings.Contains(lower, "ffdhe")
}

func groupRank(name string) int {
	switch strings.TrimSpace(name) {
	case groupCNSA:
		return 3
	case groupCompat, groupP256:
		return 2
	}
	if hybridGroup(name) {
		return 2
	}
	if classicalGroup(name) {
		return 1
	}
	if strings.TrimSpace(name) == "" {
		return 0
	}
	return 1
}

func weakCipher(cipher, version string) bool {
	blob := strings.ToUpper(cipher + " " + version)
	needles := []string{
		"RC4", "3DES", "DES-CBC", "NULL", "EXPORT", "MD5", "TLS_RSA_WITH",
		"TLSV1.0", "TLSV1.1", "TLS 1.0", "TLS 1.1", "SSLV3", "SSL 3",
	}
	for _, n := range needles {
		if strings.Contains(blob, n) {
			return true
		}
	}
	return false
}

func certExpiring(notAfter string, now time.Time) bool {
	notAfter = strings.TrimSpace(notAfter)
	if notAfter == "" {
		return false
	}
	layouts := []string{time.RFC3339, time.RFC3339Nano, "2006-01-02", "2006-01-02 15:04:05"}
	var ts time.Time
	var err error
	for _, layout := range layouts {
		ts, err = time.Parse(layout, notAfter)
		if err == nil {
			break
		}
	}
	if err != nil {
		return false
	}
	return !ts.After(now.Add(certExpiryWindow))
}

func parseTime(raw string) (time.Time, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if ts, err := time.Parse(layout, raw); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

func uniqueSorted(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	if out == nil {
		return []string{}
	}
	return out
}
