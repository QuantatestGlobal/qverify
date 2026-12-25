// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func covSeedFile(t *testing.T, encoding string) string {
	t.Helper()
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	body := seed
	if encoding == "hex" {
		body = []byte(hex.EncodeToString(seed) + "\n")
	}
	path := filepath.Join(t.TempDir(), "seed")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func covFile(t *testing.T, name string, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRunDispatchAndUsage(t *testing.T) {
	if code := run(nil); code != 2 {
		t.Fatalf("no args exit = %d", code)
	}
	if code := run([]string{"bogus"}); code != 2 {
		t.Fatalf("unknown command exit = %d", code)
	}
	for _, v := range []string{"version", "--version", "-version"} {
		if code := run([]string{v}); code != 0 {
			t.Fatalf("%s exit = %d", v, code)
		}
	}
	if productName() == "" || !strings.Contains(commandList(), "scan") {
		t.Fatal("edition strings")
	}
	var m multi
	_ = m.Set("a")
	_ = m.Set("b")
	if m.String() != "a,b" {
		t.Fatalf("multi = %q", m.String())
	}
}

func TestScanSignedAndErrorPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("ssl_protocols TLSv1.3;\nssl_ciphers HIGH;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	seedPath := covSeedFile(t, "hex")
	out := filepath.Join(t.TempDir(), "signed-cbom.json")
	if code := run([]string{"scan", "--scan-path", dir, "--source", dir, "--sign-seed", seedPath, "--out", out, "--timeout", "2s"}); code != 0 {
		t.Fatalf("signed scan exit = %d", code)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var bom cbom.BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		t.Fatal(err)
	}
	if err := cbom.Verify(&bom); err != nil {
		t.Fatalf("signed cbom did not verify: %v", err)
	}
	if code := run([]string{"verify", "--cbom", out}); code != 0 {
		t.Fatalf("verify signed cbom exit = %d", code)
	}
	if code := run([]string{"scan", "--scan-path", dir}); code != 0 {
		t.Fatalf("stdout scan exit = %d", code)
	}
	if code := run([]string{"scan", "--bogus"}); code != 2 {
		t.Fatalf("bad flag exit = %d", code)
	}
	if code := run([]string{"scan", "--scan-path", dir, "--sign-seed", covFile(t, "bad-seed", "short")}); code != 1 {
		t.Fatalf("bad seed exit = %d", code)
	}
	if code := run([]string{"scan", "--scan-path", dir, "--sign-seed", filepath.Join(dir, "missing-seed")}); code != 1 {
		t.Fatalf("missing seed exit = %d", code)
	}
	if code := run([]string{"scan", "--source", filepath.Join(dir, "missing-source")}); code != 1 {
		t.Fatalf("missing source exit = %d", code)
	}
	if code := run([]string{"scan", "--scan-path", dir, "--out", filepath.Join(dir, "no-such-dir", "cbom.json")}); code != 1 {
		t.Fatalf("unwritable out exit = %d", code)
	}
	if code := run([]string{"scan", "--tls", "127.0.0.1:1", "--timeout", "200ms", "--out", filepath.Join(t.TempDir(), "probe.json")}); code != 0 {
		t.Fatalf("unreachable tls probe exit = %d", code)
	}
	if _, err := cbom.LoadSeed(covSeedFile(t, "raw")); err != nil {
		t.Fatal(err)
	}
}

func TestSourceScanFormatsAndErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "legacy.go"), []byte("package p\nimport \"crypto/md5\"\nfunc f() { _ = md5.New() }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"source-scan", "--path", dir}); code != 0 {
		t.Fatalf("text source-scan exit = %d", code)
	}
	if code := run([]string{"source-scan", "--path", dir, "--format", "json"}); code != 0 {
		t.Fatalf("json source-scan exit = %d", code)
	}
	if code := run([]string{"source-scan", "--path", dir, "--format", "xml"}); code != 2 {
		t.Fatalf("bad format exit = %d", code)
	}
	if code := run([]string{"source-scan", "--bogus"}); code != 2 {
		t.Fatalf("bad flag exit = %d", code)
	}
	if code := run([]string{"source-scan", "--path", filepath.Join(dir, "missing")}); code != 1 {
		t.Fatalf("missing path exit = %d", code)
	}
	seedPath := covSeedFile(t, "raw")
	if code := run([]string{"source-scan", "--path", dir, "--sign-seed", seedPath}); code != 2 {
		t.Fatalf("sign without cbom-out exit = %d", code)
	}
	out := filepath.Join(t.TempDir(), "src-cbom.json")
	if code := run([]string{"source-scan", "--path", dir, "--sign-seed", seedPath, "--cbom-out", out}); code != 0 {
		t.Fatalf("signed source-scan exit = %d", code)
	}
	if code := run([]string{"verify", "--cbom", out}); code != 0 {
		t.Fatalf("verify source cbom exit = %d", code)
	}
	if code := run([]string{"source-scan", "--path", dir, "--sign-seed", filepath.Join(dir, "missing"), "--cbom-out", out}); code != 1 {
		t.Fatalf("missing seed exit = %d", code)
	}
	if code := run([]string{"source-scan", "--path", dir, "--cbom-out", filepath.Join(dir, "no-dir", "x.json")}); code != 1 {
		t.Fatalf("unwritable cbom-out exit = %d", code)
	}
}

func TestVerifyErrorPaths(t *testing.T) {
	if code := run([]string{"verify"}); code != 2 {
		t.Fatalf("missing cbom exit = %d", code)
	}
	if code := run([]string{"verify", "--bogus"}); code != 2 {
		t.Fatalf("bad flag exit = %d", code)
	}
	if code := run([]string{"verify", "--cbom", filepath.Join(t.TempDir(), "missing.json")}); code != 1 {
		t.Fatalf("missing file exit = %d", code)
	}
	if code := run([]string{"verify", "--cbom", covFile(t, "broken.json", "{")}); code != 1 {
		t.Fatalf("malformed exit = %d", code)
	}
	if code := run([]string{"verify", "--cbom", covFile(t, "unsigned.json", `{"bomFormat":"CycloneDX","specVersion":"1.6"}`)}); code != 1 {
		t.Fatalf("unsigned cbom exit = %d", code)
	}
	badAtt := covFile(t, "bad-att.json", `{"schema":"`+cigate.SchemaAttestation+`","signature":"AAAA"}`)
	if code := run([]string{"verify", "--cbom", badAtt}); code != 1 {
		t.Fatalf("bad attestation exit = %d", code)
	}
}
