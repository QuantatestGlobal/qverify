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

package scanner

import "strings"

func classifyKEX(names []string) string {
	for _, n := range names {
		if isHybridKEX(n) {
			return ClassHybrid
		}
	}
	if len(names) == 0 {
		return ClassUnknown
	}
	return ClassClassical
}

func isHybridKEX(name string) bool {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "sntrup"):
		return true
	case strings.Contains(n, "mlkem"):
		return true
	case strings.Contains(n, "ml-kem"):
		return true
	case strings.Contains(n, "kyber"):
		return true
	case strings.Contains(n, "x25519mlkem"):
		return true
	case strings.Contains(n, "secp256r1mlkem"):
		return true
	case strings.Contains(n, "secp384r1mlkem"):
		return true
	default:
		return false
	}
}

func isPQGroup(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "ml-kem") || strings.Contains(n, "mlkem") || strings.Contains(n, "kyber")
}

func classifyIKE(groups, addke []string, ppk, intermediate bool) string {
	for _, g := range groups {
		if isPQGroup(g) {
			return ClassHybrid
		}
	}
	for _, g := range addke {
		if isPQGroup(g) {
			return ClassHybrid
		}
	}
	if ppk || intermediate {
		return ClassHybrid
	}
	if len(groups) == 0 && len(addke) == 0 {
		return ClassUnknown
	}
	return ClassClassical
}

func classifyTLSGroup(group string) string {
	if isHybridKEX(group) {
		return ClassHybrid
	}
	if group == "" {
		return ClassUnknown
	}
	return ClassClassical
}
