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
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/scanner"
)

// tlsAsset has the shape scanner.ProbeTLS returns after a handshake.
func tlsAsset(addr, group string) scanner.Asset {
	return scanner.Asset{
		Kind: "tls", Protocol: "tls", Location: addr, Name: "tls " + addr,
		Version: "TLS1.3", Cipher: "TLS_AES_256_GCM_SHA384", Group: group,
	}
}

// failedTLSAsset has the shape scanner.ProbeTLS returns when it cannot connect.
func failedTLSAsset(addr string) scanner.Asset {
	return scanner.Asset{
		Kind: "tls", Protocol: "tls", Location: addr, Name: addr,
		Error: "dial tcp: i/o timeout",
	}
}

func writeCBOM(t *testing.T, name string, assets ...scanner.Asset) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	writeJSON(t, path, cbom.Build(assets))
	return path
}

func mustDiff(t *testing.T, before, after string) *DiffResult {
	t.Helper()
	diff, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	return diff
}

func wantCoverage(t *testing.T, diff *DiffResult, kind, subject string) {
	t.Helper()
	if len(diff.Coverage) != 1 || diff.Coverage[0].Kind != kind || diff.Coverage[0].Subject != subject {
		t.Fatalf("coverage = %+v, want one %s for %s", diff.Coverage, kind, subject)
	}
	if diff.ExitCode != ExitClean || diff.Outcome != "incomplete" {
		t.Fatalf("exit=%d outcome=%s, want 0 and incomplete", diff.ExitCode, diff.Outcome)
	}
}

func TestDiffReportsTargetThatCouldNotBeScanned(t *testing.T) {
	kept := tlsAsset("b.example:443", groupCompat)
	before := writeCBOM(t, "before.json", tlsAsset("a.example:443", groupCompat), kept)
	after := writeCBOM(t, "after.json", failedTLSAsset("a.example:443"), kept)
	diff := mustDiff(t, before, after)
	wantCoverage(t, diff, "scan-failed", "tls a.example:443")
	for _, format := range []string{FormatText, FormatMarkdown, FormatJSON} {
		out, err := RenderDiff(diff, format)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "a.example:443") || !strings.Contains(out, "i/o timeout") {
			t.Fatalf("%s output does not name the lost target: %s", format, out)
		}
	}
}

func TestDiffReportsTargetLeftOutOfLaterScan(t *testing.T) {
	kept := tlsAsset("b.example:443", groupCompat)
	before := writeCBOM(t, "before.json", tlsAsset("a.example:443", groupCompat), kept)
	after := writeCBOM(t, "after.json", kept)
	wantCoverage(t, mustDiff(t, before, after), "missing", "tls a.example:443")
}

func TestDiffCoverageOfScanReport(t *testing.T) {
	before := writeScan(t, "a.json", "a.example:443", groupCompat, "TLS_AES_128_GCM_SHA256", "TLS1.3")
	after := writeScan(t, "b.json", "b.example:443", groupCompat, "TLS_AES_128_GCM_SHA256", "TLS1.3")
	wantCoverage(t, mustDiff(t, before, after), "missing", "tls a.example:443")
}

func TestDiffCoverageKeepsProtocolsApart(t *testing.T) {
	ssh := scanner.Asset{
		Kind: "ssh", Protocol: "ssh", Location: "a.example:443", Name: "ssh a.example:443",
		Cipher: "aes256-gcm@openssh.com", Group: "mlkem768x25519-sha256",
	}
	before := writeCBOM(t, "before.json", tlsAsset("a.example:443", groupCompat), ssh)
	after := writeCBOM(t, "after.json", tlsAsset("a.example:443", groupCompat))
	wantCoverage(t, mustDiff(t, before, after), "missing", "ssh a.example:443")
}

func TestDiffCoverageStaysEmptyWhenNothingWasLost(t *testing.T) {
	cert := scanner.Asset{Kind: "certificate", Name: "leaf", Location: "certs/old.pem"}
	before := writeCBOM(t, "before.json", tlsAsset("a.example:443", groupCompat), failedTLSAsset("down.example:443"), cert)
	after := writeCBOM(t, "after.json", tlsAsset("a.example:443", groupCompat), tlsAsset("new.example:443", "X25519"))
	diff := mustDiff(t, before, after)
	if len(diff.Coverage) != 0 || diff.Outcome != "clean" {
		t.Fatalf("outcome=%s coverage=%+v", diff.Outcome, diff.Coverage)
	}
	raw, err := RenderDiff(diff, FormatJSON)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(raw, `"coverage": []`) {
		t.Fatalf("coverage must be an empty list, not null: %s", raw)
	}
}

func TestStrictCoverageExitCode(t *testing.T) {
	hybrid := tlsAsset("a.example:443", groupCompat)
	gone := tlsAsset("b.example:443", groupCompat)
	before := writeCBOM(t, "before.json", hybrid, gone)
	missing := writeCBOM(t, "missing.json", hybrid)
	downgraded := writeCBOM(t, "downgraded.json", tlsAsset("a.example:443", "CurveP256"))
	corrupt := writeCBOM(t, "tampered.json", hybrid)
	raw, err := os.ReadFile(corrupt)
	if err != nil {
		t.Fatal(err)
	}
	signed := strings.Replace(string(raw), `"version": 1,`, `"version": 1, "signature": {"algorithm": "ML-DSA-87", "publicKey": "AA==", "value": "AA=="},`, 1)
	if err := os.WriteFile(corrupt, []byte(signed), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, after           string
		plain, strictCoverage int
	}{
		{"nothing lost", before, ExitClean, ExitClean},
		{"lost target", missing, ExitClean, ExitCoverage},
		{"regression wins", downgraded, ExitRegression, ExitRegression},
		{"tamper wins", corrupt, ExitTamper, ExitTamper},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--before", before, "--after", tc.after}
			if got := RunDiff(args); got != tc.plain {
				t.Errorf("default exit = %d, want %d", got, tc.plain)
			}
			if got := RunDiff(append(args, "--strict-coverage")); got != tc.strictCoverage {
				t.Errorf("--strict-coverage exit = %d, want %d", got, tc.strictCoverage)
			}
		})
	}
}

// The real probe names a failed target differently from a scanned one, so
// this test uses scanner.Run instead of hand-written assets.
func TestDiffMatchesRealFailedProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}
	before := writeCBOM(t, "before.json", tlsAsset(addr, groupCompat))
	after := writeCBOM(t, "after.json", scanner.Run(context.Background(), scanner.Request{TLS: []string{addr}, Timeout: 2 * time.Second})...)
	wantCoverage(t, mustDiff(t, before, after), "scan-failed", "tls "+addr)
}
