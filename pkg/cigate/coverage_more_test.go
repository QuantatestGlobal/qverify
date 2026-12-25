// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package cigate

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/pqc"
)

func covTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func covRules(res *Result) map[string]int {
	out := map[string]int{}
	for _, f := range res.Findings {
		out[f.RuleID]++
	}
	return out
}

func TestScanKubernetesAndContainerManifests(t *testing.T) {
	dir := covTree(t, map[string]string{
		"k8s/service.yaml": "apiVersion: v1\nkind: Service\nmetadata:\n  name: web\nspec:\n  type: LoadBalancer\n  ports:\n    - port: 80\n---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: keygen\nspec:\n  template:\n    spec:\n      containers:\n        - name: c\n          command: [\"openssl\", \"genrsa\", \"1024\"]\n        - name: d\n          command: [\"openssl\", \"genrsa\", \"2048\"]\n",
		"k8s/ingress.yaml": "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  name: web\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-protocols: \"TLSv1 TLSv1.1 TLSv1.2\"\nspec:\n  rules: []\n",
		"chart/values.yaml": "ingress:\n  enabled: true\ntls:\n  enabled: false\nsslProtocols: TLSv1.1\nminTLS: TLSv1.2\n",
		"chart/values.yml":  "replicaCount: 1\n",
		"Dockerfile":        "FROM debian\nRUN openssl genrsa -out k.pem 1024\nRUN openssl genrsa -out j.pem 2048\n",
		"empty.yaml":        "---\n",
	})
	res, err := Scan(dir, SeverityMedium)
	if err != nil {
		t.Fatal(err)
	}
	rules := covRules(res)
	for _, want := range []string{"CIGATE-K8S-001", "CIGATE-K8S-002", "CIGATE-K8S-003", "CIGATE-CTR-001", "CIGATE-CTR-002"} {
		if rules[want] == 0 {
			t.Errorf("missing rule %s in %v", want, rules)
		}
	}
	if _, err := Scan(filepath.Join(dir, "missing"), SeverityHigh); err == nil {
		t.Fatal("missing path scanned")
	}
}

func TestAttestationErrorPaths(t *testing.T) {
	dir := covTree(t, map[string]string{"nginx.conf": "ssl_protocols TLSv1.3;\n"})
	res, err := Scan(dir, SeverityHigh)
	if err != nil {
		t.Fatal(err)
	}
	seed, _, err := pqc.Generate(pqc.MLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SignResult(nil, seed, time.Now()); err == nil {
		t.Fatal("nil result signed")
	}
	if _, err := SignResult(res, []byte("short"), time.Now()); err == nil {
		t.Fatal("short seed signed")
	}
	att, err := SignResult(res, seed, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestation(att); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAttestation(nil); err == nil {
		t.Fatal("nil attestation verified")
	}
	badSchema := *att
	badSchema.Schema = "other"
	if err := VerifyAttestation(&badSchema); err == nil {
		t.Fatal("wrong schema verified")
	}
	badAlg := *att
	badAlg.Algorithm = pqc.MLDSA65
	if err := VerifyAttestation(&badAlg); err == nil {
		t.Fatal("wrong algorithm verified")
	}
	badPub := *att
	badPub.PublicKey = "%%%"
	if err := VerifyAttestation(&badPub); err == nil {
		t.Fatal("bad public key verified")
	}
	badSig := *att
	badSig.Signature = "%%%"
	if err := VerifyAttestation(&badSig); err == nil {
		t.Fatal("bad signature encoding verified")
	}
	changed := *att
	changed.Path = changed.Path + "/changed"
	if err := VerifyAttestation(&changed); err == nil {
		t.Fatal("changed result verified")
	}
	flipped := *att
	sig, _ := base64.StdEncoding.DecodeString(att.Signature)
	sig[0] ^= 1
	flipped.Signature = base64.StdEncoding.EncodeToString(sig)
	if err := VerifyAttestation(&flipped); err == nil {
		t.Fatal("flipped signature verified")
	}
	if err := VerifyAttestationJSON([]byte("{")); err == nil {
		t.Fatal("malformed attestation JSON verified")
	}
	if _, err := MarshalAttestation(att); err != nil {
		t.Fatal(err)
	}

	seedDir := t.TempDir()
	for name, body := range map[string][]byte{
		"raw":  seed,
		"hex":  []byte(hex.EncodeToString(seed) + "\n"),
		"b64":  []byte(base64.StdEncoding.EncodeToString(seed)),
		"junk": []byte("nope"),
	} {
		path := filepath.Join(seedDir, name)
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadSeed(path)
		if name == "junk" {
			if err == nil {
				t.Errorf("%s seed accepted", name)
			}
			continue
		}
		if err != nil || len(got) != 32 {
			t.Errorf("%s seed: %v", name, err)
		}
	}
	if _, err := LoadSeed(filepath.Join(seedDir, "missing")); err == nil {
		t.Fatal("missing seed loaded")
	}
}
