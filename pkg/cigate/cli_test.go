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
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestCLIExitCodesAndArtifacts(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := CLI([]string{"--path", filepath.Join("testdata", "nginx"), "--fail-on", "high", "--format", "json"}, &stdout, &stderr)
	if code != ExitViolation {
		t.Fatalf("legacy exit = %d stderr=%s", code, stderr.String())
	}
	var res Result
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Passed || len(res.Findings) == 0 {
		t.Fatalf("result %+v", res)
	}

	clean := t.TempDir()
	raw, err := os.ReadFile(filepath.Join("testdata", "clean", "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clean, "nginx.conf"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	patchPath := filepath.Join(t.TempDir(), "upgrade.diff")
	attPath := filepath.Join(t.TempDir(), "attestation.json")
	stdout.Reset()
	stderr.Reset()
	code = CLI([]string{
		"--path", clean, "--fail-on", "high", "--format", "sarif",
		"--patch-out", patchPath, "--attestation-out", attPath,
	}, &stdout, &stderr)
	if code != ExitPass {
		t.Fatalf("clean exit = %d stderr=%s stdout=%s", code, stderr.String(), stdout.String())
	}
	if _, err := os.Stat(patchPath); err != nil {
		t.Fatal(err)
	}
	attRaw, err := os.ReadFile(attPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestationJSON(attRaw); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	code = CLI([]string{"--path", filepath.Join("testdata", "terraform"), "--fail-on", "critical", "--format", "text"}, &stdout, &stderr)
	if code != ExitViolation {
		t.Fatalf("critical terraform exit = %d", code)
	}
}
