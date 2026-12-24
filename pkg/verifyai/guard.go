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
	"fmt"
	"strings"
)

var bannedPhrases = []string{
	"FIPS " + "validated",
	"FIPS " + "certified",
	"quantum-" + "proof",
	"unbreak" + "able",
	"compl" + "iant",
	"CNSA " + "compliant",
	"patent " + "pending",
	"certif" + "ied",
	"guaran" + "teed",
	"harvest now, " + "decrypt later",
	"HN" + "DL",
}

func assertClean(text string) error {
	lower := strings.ToLower(text)
	for _, phrase := range bannedPhrases {
		if strings.Contains(lower, strings.ToLower(phrase)) {
			return fmt.Errorf("verifyai: output contains a banned phrase")
		}
	}
	return nil
}

func cleanCopy(text string) string {
	out := text
	replacements := [][2]string{
		{"harvest now, " + "decrypt later", "long-term confidentiality exposure"},
		{"HN" + "DL", "long-term confidentiality exposure"},
		{"hn" + "dl", "long-term confidentiality exposure"},
		{"quantum-" + "proof", "hybrid post-quantum"},
		{"unbreak" + "able", "signed"},
		{"FIPS " + "validated", "FIPS 204 algorithm"},
		{"FIPS " + "certified", "FIPS 204 algorithm"},
		{"CNSA " + "compliant", "mapped to CNSA 2.0"},
		{"patent " + "pending", ""},
		{"guaran" + "teed", "recorded"},
		{"compl" + "iant", "mapped"},
		{"certif" + "ied", "recorded"},
	}
	for _, pair := range replacements {
		out = replaceFold(out, pair[0], pair[1])
	}
	return out
}

func replaceFold(s, old, neu string) string {
	if old == "" {
		return s
	}
	lower := strings.ToLower(s)
	target := strings.ToLower(old)
	var b strings.Builder
	for {
		i := strings.Index(lower, target)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		b.WriteString(neu)
		s = s[i+len(old):]
		lower = lower[i+len(old):]
	}
}
