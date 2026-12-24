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
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

func TestSARIFAndJSONOutput(t *testing.T) {
	res, err := Scan(filepath.Join("testdata", "nginx"), SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	sarif, err := Format(res, "sarif")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(sarif, &doc); err != nil {
		t.Fatal(err)
	}
	if doc["version"] != "2.1.0" {
		t.Fatalf("sarif version %v", doc["version"])
	}
	if !strings.Contains(string(sarif), "CIGATE-TLS-001") || !strings.Contains(string(sarif), "startLine") {
		t.Fatalf("sarif missing rule or line:\n%s", sarif)
	}
	js, err := Format(res, "json")
	if err != nil {
		t.Fatal(err)
	}
	var parsed Result
	if err := json.Unmarshal(js, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.Schema != SchemaResult || len(parsed.Findings) == 0 {
		t.Fatalf("json result %+v", parsed)
	}
	text, err := Format(res, "text")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(text), "CIGATE-TLS-001") || !strings.Contains(string(text), "unified patch") {
		t.Fatalf("text output:\n%s", text)
	}
}

func TestUnifiedDiffAppliesShape(t *testing.T) {
	old := []byte("ssl_protocols TLSv1.2;\n")
	new := []byte("ssl_protocols TLSv1.3;\n")
	diff := UnifiedDiff("nginx.conf", old, new)
	if !strings.Contains(diff, "--- a/nginx.conf") || !strings.Contains(diff, "+ssl_protocols TLSv1.3;") {
		t.Fatalf("diff:\n%s", diff)
	}
	if !strings.Contains(diff, "-ssl_protocols TLSv1.2;") {
		t.Fatalf("diff missing removal:\n%s", diff)
	}
}
