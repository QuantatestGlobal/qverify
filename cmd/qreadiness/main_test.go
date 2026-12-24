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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanRequiresTarget(t *testing.T) {
	if code := run([]string{"scan"}); code != 2 {
		t.Fatalf("exit = %d", code)
	}
}

func TestSourceScanRequiresPath(t *testing.T) {
	if code := run([]string{"source-scan"}); code != 2 {
		t.Fatalf("exit = %d", code)
	}
}

func TestSourceScanReadsFixtureTree(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "legacy.go")
	body := "package p\nimport \"crypto/md5\"\nfunc f() { _ = md5.New() }\n"
	if err := os.WriteFile(src, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cbomPath := filepath.Join(dir, "source-cbom.json")
	if code := run([]string{"source-scan", "--path", dir, "--format", "json", "--cbom-out", cbomPath}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	raw, err := os.ReadFile(cbomPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `"specVersion": "1.6"`) || !strings.Contains(text, `"vulnerabilities"`) {
		t.Fatalf("cbom = %s", text)
	}
	if !strings.Contains(text, "MD5") {
		t.Fatalf("cbom missed live md5 finding: %s", text)
	}
}

func TestScanSourceEnrichesCBOM(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte("import hashlib\nhashlib.sha1(b'x')\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "cbom.json")
	if code := run([]string{"scan", "--source", dir, "--out", out}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "SHA-1") && !strings.Contains(string(raw), "sha1") {
		t.Fatalf("scan --source missed sha1: %s", raw)
	}
}

func TestCIGateExitCodes(t *testing.T) {
	legacy := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacy, "nginx.conf"), []byte("ssl_protocols TLSv1.2;\nssl_ciphers RC4:HIGH;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"ci-gate", "--path", legacy, "--fail-on", "high", "--format", "json"}); code != 2 {
		t.Fatalf("legacy exit = %d", code)
	}
	clean := t.TempDir()
	body := "ssl_protocols TLSv1.3;\nssl_ciphers TLS_AES_256_GCM_SHA384;\nssl_ecdh_curve X25519MLKEM768:X25519;\n# hybrid ML-KEM\n"
	if err := os.WriteFile(filepath.Join(clean, "nginx.conf"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	att := filepath.Join(t.TempDir(), "gate.json")
	if code := run([]string{"ci-gate", "--path", clean, "--fail-on", "high", "--attestation-out", att}); code != 0 {
		t.Fatalf("clean exit = %d", code)
	}
	if code := run([]string{"verify", "--cbom", att}); code != 0 {
		t.Fatalf("verify attestation exit = %d", code)
	}
}

func TestScanPathWritesCBOM(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ciphers HIGH;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "cbom.json")
	if code := run([]string{"scan", "--scan-path", dir, "--out", out}); code != 0 {
		t.Fatalf("exit = %d", code)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		t.Fatal("empty cbom")
	}
}
