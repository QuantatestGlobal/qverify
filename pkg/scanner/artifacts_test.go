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

import (
	"archive/zip"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanPathCertificatesAndConfig(t *testing.T) {
	dir := t.TempDir()
	_, certPEM, keyPEM := testTLSCert(t)
	if err := os.WriteFile(filepath.Join(dir, "server.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "server.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nginx.conf"), []byte("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers HIGH:!aNULL;\nssl_ecdh_curve X25519MLKEM768:X25519;\nssl_certificate /etc/ssl/server.crt;\nssl_certificate_key /etc/ssl/server.key;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte("FROM debian:stable\nRUN apt-get install -y openssl libssl3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "values.yaml"), []byte("tls:\n  enabled: true\n  cipherSuites: TLS_AES_128_GCM_SHA256\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module example.com/inventory\n\ngo 1.27\n\nrequire golang.org/x/crypto v0.45.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeJAR(t, filepath.Join(dir, "app.jar"), certPEM)
	if err := os.WriteFile(filepath.Join(dir, "image.sig"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	assets, err := ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	var sawCert, sawSkip, sawNginx, sawDocker, sawValues, sawMod, sawJAR, sawCosign bool
	for _, a := range assets {
		switch a.Kind {
		case "certificate":
			if a.Certificate != nil && a.Certificate.KeyAlgorithm != "" && a.Certificate.NotAfter != "" {
				sawCert = true
			}
		case "private-key-skipped":
			sawSkip = true
		case "config":
			switch a.Properties["kind"] {
			case "nginx":
				sawNginx = strings.Contains(a.Properties["refs"], "ssl_ciphers")
			case "dockerfile":
				sawDocker = true
			case "helm-values":
				sawValues = true
			case "gomod":
				sawMod = true
			}
		case "codesign":
			if a.Properties["container"] == "jar" {
				sawJAR = true
			}
			if a.Properties["container"] == "cosign" {
				sawCosign = true
			}
		}
	}
	if !sawCert || !sawSkip || !sawNginx || !sawDocker || !sawValues || !sawMod || !sawJAR || !sawCosign {
		t.Fatalf("missing artifacts cert=%v skip=%v nginx=%v docker=%v values=%v mod=%v jar=%v cosign=%v assets=%s",
			sawCert, sawSkip, sawNginx, sawDocker, sawValues, sawMod, sawJAR, sawCosign, mustJSON(assets))
	}
}

func TestPrivateKeyNeverLeaksIntoCBOM(t *testing.T) {
	dir := t.TempDir()
	_, certPEM, keyPEM := testTLSCert(t)
	bundle := append(append([]byte{}, certPEM...), keyPEM...)
	if err := os.WriteFile(filepath.Join(dir, "bundle.pem"), bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "tls.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	marker := privateBodyMarker(keyPEM)
	if marker == "" {
		t.Fatal("expected private key body")
	}

	assets, err := ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(assets)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, "PRIVATE KEY") {
		t.Fatalf("inventory leaked a private-key PEM header: %s", text)
	}
	if strings.Contains(text, marker) {
		t.Fatalf("inventory leaked private key bytes")
	}
	if strings.Contains(text, string(keyPEM)) {
		t.Fatalf("inventory leaked the private key file")
	}
}

func privateBodyMarker(pemBytes []byte) string {
	lines := strings.Split(string(pemBytes), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "-----") {
			continue
		}
		if len(line) >= 24 {
			return line[:24]
		}
	}
	return ""
}

func writeJAR(t *testing.T, path string, certPEM []byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, err := zw.Create("META-INF/SIGNER.RSA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(certPEM); err != nil {
		t.Fatal(err)
	}
	sf, err := zw.Create("META-INF/SIGNER.SF")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sf.Write([]byte("Signature-Version: 1.0\n")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustJSON(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}
