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

import (
	"bufio"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

type depClass struct {
	Name      string
	Readiness string
	Severity  string
	Fix       string
}

// Known third-party crypto libraries. Readiness is classical, hybrid-capable,
// or unknown. The table is an inventory aid, not a product endorsement.
var knownDeps = map[string]depClass{
	"golang.org/x/crypto":             {Name: "golang.org/x/crypto", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"github.com/cloudflare/circl":     {Name: "github.com/cloudflare/circl", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"filippo.io/mlkem768":             {Name: "filippo.io/mlkem768", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"github.com/cloudflare/circl/kem": {Name: "github.com/cloudflare/circl/kem", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"crypto-js":                       {Name: "crypto-js", Readiness: "classical", Severity: SeverityHigh, Fix: fixCipher},
	"node-forge":                      {Name: "node-forge", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"sjcl":                            {Name: "sjcl", Readiness: "classical", Severity: SeverityMedium, Fix: fixCipher},
	"jsonwebtoken":                    {Name: "jsonwebtoken", Readiness: "classical", Severity: SeverityMedium, Fix: fixDSA},
	"elliptic":                        {Name: "elliptic", Readiness: "classical", Severity: SeverityHigh, Fix: fixDSA},
	"tweetnacl":                       {Name: "tweetnacl", Readiness: "classical", Severity: SeverityHigh, Fix: fixDSA},
	"libsodium-wrappers":              {Name: "libsodium-wrappers", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"@noble/curves":                   {Name: "@noble/curves", Readiness: "classical", Severity: SeverityHigh, Fix: fixDSA},
	"@noble/post-quantum":             {Name: "@noble/post-quantum", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"cryptography":                    {Name: "cryptography", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"pycryptodome":                    {Name: "pycryptodome", Readiness: "classical", Severity: SeverityMedium, Fix: fixCipher},
	"pycrypto":                        {Name: "pycrypto", Readiness: "classical", Severity: SeverityHigh, Fix: fixCipher},
	"rsa":                             {Name: "rsa", Readiness: "classical", Severity: SeverityHigh, Fix: fixDSA},
	"ecdsa":                           {Name: "ecdsa", Readiness: "classical", Severity: SeverityHigh, Fix: fixDSA},
	"pqcrypto":                        {Name: "pqcrypto", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"liboqs-python":                   {Name: "liboqs-python", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"org.bouncycastle:bcprov-jdk15on": {Name: "org.bouncycastle:bcprov-jdk15on", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"org.bouncycastle:bcprov-jdk18on": {Name: "org.bouncycastle:bcprov-jdk18on", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"org.bouncycastle:bcpkix-jdk18on": {Name: "org.bouncycastle:bcpkix-jdk18on", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
	"bcprov-jdk15on":                  {Name: "bcprov-jdk15on", Readiness: "classical", Severity: SeverityMedium, Fix: fixKEM},
	"bcprov-jdk18on":                  {Name: "bcprov-jdk18on", Readiness: "hybrid-capable", Severity: SeverityMedium, Fix: fixKEM},
}

var (
	reGoRequire = regexp.MustCompile(`^\s*([^\s]+)\s+v`)
	rePomGA     = regexp.MustCompile(`(?s)<groupId>\s*([^<]+)\s*</groupId>\s*<artifactId>\s*([^<]+)\s*</artifactId>`)
	rePomArt    = regexp.MustCompile(`<artifactId>\s*([^<]+)\s*</artifactId>`)
)

func scanManifest(rel, path, text string) []Finding {
	base := filepath.Base(path)
	switch base {
	case "go.mod":
		return scanGoMod(rel, text)
	case "package.json":
		return scanPackageJSON(rel, text)
	case "requirements.txt":
		return scanRequirements(rel, text)
	case "pom.xml":
		return scanPOM(rel, text)
	default:
		return nil
	}
}

func scanGoMod(rel, text string) []Finding {
	var out []Finding
	sc := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	inBlock := false
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "require (") {
			inBlock = true
			continue
		}
		if inBlock && line == ")" {
			inBlock = false
			continue
		}
		mod := ""
		if strings.HasPrefix(line, "require ") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				mod = fields[1]
			}
		} else if inBlock {
			if m := reGoRequire.FindStringSubmatch(line); len(m) == 2 {
				mod = m[1]
			}
		}
		if f, ok := depFinding(rel, "go", lineNo, mod, line); ok {
			out = append(out, f)
		}
	}
	return out
}

func scanPackageJSON(rel, text string) []Finding {
	var doc struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return nil
	}
	var out []Finding
	check := func(name string) {
		lineNo, snippet := findLine(text, `"`+name+`"`)
		if f, ok := depFinding(rel, "javascript", lineNo, name, snippet); ok {
			out = append(out, f)
		}
	}
	for name := range doc.Dependencies {
		check(name)
	}
	for name := range doc.DevDependencies {
		check(name)
	}
	return out
}

func scanRequirements(rel, text string) []Finding {
	var out []Finding
	sc := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		name := line
		for _, sep := range []string{"==", ">=", "<=", "~=", "!=", ">", "<", "["} {
			if i := strings.Index(name, sep); i >= 0 {
				name = name[:i]
			}
		}
		name = strings.TrimSpace(name)
		if f, ok := depFinding(rel, "python", lineNo, name, line); ok {
			out = append(out, f)
		}
	}
	return out
}

func scanPOM(rel, text string) []Finding {
	var out []Finding
	seen := map[string]bool{}
	for _, m := range rePomGA.FindAllStringSubmatch(text, -1) {
		coord := strings.TrimSpace(m[1]) + ":" + strings.TrimSpace(m[2])
		if seen[coord] {
			continue
		}
		seen[coord] = true
		lineNo, snippet := findLine(text, strings.TrimSpace(m[2]))
		if f, ok := depFinding(rel, "java", lineNo, coord, snippet); ok {
			out = append(out, f)
			continue
		}
		if f, ok := depFinding(rel, "java", lineNo, strings.TrimSpace(m[2]), snippet); ok {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		for _, m := range rePomArt.FindAllStringSubmatch(text, -1) {
			art := strings.TrimSpace(m[1])
			if seen[art] {
				continue
			}
			seen[art] = true
			lineNo, snippet := findLine(text, art)
			if f, ok := depFinding(rel, "java", lineNo, art, snippet); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func depFinding(rel, lang string, lineNo int, name, snippet string) (Finding, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return Finding{}, false
	}
	cls, ok := knownDeps[name]
	if !ok {
		cls, ok = knownDeps[strings.ToLower(name)]
	}
	if !ok {
		return Finding{}, false
	}
	if lineNo <= 0 {
		lineNo = 1
	}
	if snippet == "" {
		snippet = name
	}
	return Finding{
		ID:             findingID(rel, lineNo, "dependency", name),
		Path:           rel,
		Line:           lineNo,
		Language:       lang,
		Rule:           "crypto-dependency",
		Primitive:      cls.Name,
		Snippet:        clipSnippet(snippet + " quantum-readiness=" + cls.Readiness),
		Severity:       cls.Severity,
		Recommendation: cls.Fix + " Library quantum-readiness classification: " + cls.Readiness + ".",
	}, true
}

func findLine(text, needle string) (int, string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		if strings.Contains(sc.Text(), needle) {
			return lineNo, strings.TrimSpace(sc.Text())
		}
	}
	return 1, needle
}
