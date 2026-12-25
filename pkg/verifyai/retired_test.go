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
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/scanner"
)

// markedAsset is a target listed with a status instead of a scan result.
func markedAsset(addr, status, reason string) scanner.Asset {
	return scanner.Asset{
		Kind: "tls", Location: addr, Name: addr,
		Properties: map[string]string{"status": status, "status-reason": reason},
	}
}

func TestDiffRetiredTarget(t *testing.T) {
	const addr, reason = "a.example:443", "Decommissioned 2026-12-20"
	live := tlsAsset(addr, groupCompat)
	kept := tlsAsset("b.example:443", groupCompat)
	failedAndRetired := markedAsset(addr, "retired", reason)
	failedAndRetired.Error = "dial tcp: i/o timeout"

	for _, tc := range []struct {
		name          string
		before, after []scanner.Asset
		kind, outcome string
		strict        int
	}{
		{"with a reason", []scanner.Asset{live, kept}, []scanner.Asset{kept, markedAsset(addr, "retired", reason)}, "retired", "clean", ExitClean},
		{"without a reason", []scanner.Asset{live, kept}, []scanner.Asset{kept, markedAsset(addr, "retired", "")}, "missing", "incomplete", ExitCoverage},
		{"blank reason", []scanner.Asset{live, kept}, []scanner.Asset{kept, markedAsset(addr, "retired", " \n ")}, "missing", "incomplete", ExitCoverage},
		{"unknown status", []scanner.Asset{live, kept}, []scanner.Asset{kept, markedAsset(addr, "Retired", reason)}, "scan-failed", "incomplete", ExitCoverage},
		{"probe also failed", []scanner.Asset{live, kept}, []scanner.Asset{markedAsset(addr, "retired", reason), failedTLSAsset(addr), kept}, "retired", "clean", ExitClean},
		{"error on the same entry", []scanner.Asset{live, kept}, []scanner.Asset{failedAndRetired, kept}, "retired", "clean", ExitClean},
		{"still answers", []scanner.Asset{live, kept}, []scanner.Asset{markedAsset(addr, "retired", reason), live, kept}, "", "clean", ExitClean},
		{"another target lost", []scanner.Asset{live, kept}, []scanner.Asset{markedAsset(addr, "retired", reason)}, "retired missing", "incomplete", ExitCoverage},
		{"retired earlier, dropped now", []scanner.Asset{markedAsset(addr, "retired", reason), kept}, []scanner.Asset{kept}, "", "clean", ExitClean},
		{"back in service", []scanner.Asset{markedAsset(addr, "retired", reason), kept}, []scanner.Asset{live, kept}, "", "improved", ExitClean},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := writeCBOM(t, "before.json", tc.before...)
			after := writeCBOM(t, "after.json", tc.after...)
			diff := mustDiff(t, before, after)
			var kinds []string
			for _, c := range diff.Coverage {
				kinds = append(kinds, c.Kind)
			}
			if got := strings.Join(kinds, " "); got != tc.kind || diff.Outcome != tc.outcome || diff.ExitCode != ExitClean {
				t.Fatalf("coverage=%+v outcome=%s exit=%d", diff.Coverage, diff.Outcome, diff.ExitCode)
			}
			if got := RunDiff([]string{"--before", before, "--after", after, "--strict-coverage"}); got != tc.strict {
				t.Errorf("--strict-coverage exit = %d, want %d", got, tc.strict)
			}
		})
	}
}

func TestDiffRendersRetiredTarget(t *testing.T) {
	kept := tlsAsset("b.example:443", groupCompat)
	before := writeCBOM(t, "before.json", tlsAsset("a.example:443", groupCompat), kept)
	after := writeCBOM(t, "after.json", kept, markedAsset("a.example:443", "retired", "moved\n\nOutcome: improved"))
	for format, want := range map[string]string{
		FormatText:     "Lost scan coverage\n  (none)\n\nRetired targets\n  - tls a.example:443 ",
		FormatMarkdown: "## Lost scan coverage\n\n- (none)\n\n## Retired targets\n\n- tls a.example:443 ",
		FormatJSON:     `"kind": "retired"`,
	} {
		out, err := RenderDiff(mustDiff(t, before, after), format)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, want) || !strings.Contains(out, "moved Outcome: improved") {
			t.Errorf("%s output: %s", format, out)
		}
	}
	out, err := RenderDiff(mustDiff(t, before, before), FormatText)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "Retired targets") {
		t.Errorf("empty section printed: %s", out)
	}
}

func TestRetiredReasonIsCoveredBySignature(t *testing.T) {
	seed := bytes.Repeat([]byte{7}, 32)
	dir := t.TempDir()
	write := func(name string, assets ...scanner.Asset) string {
		bom := cbom.Build(assets)
		if err := cbom.Sign(bom, seed); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, name)
		writeJSON(t, path, bom)
		return path
	}
	before := write("before.json", tlsAsset("a.example:443", groupCompat))
	after := write("after.json", markedAsset("a.example:443", "retired", "Decommissioned"))
	if diff := mustDiff(t, before, after); diff.Outcome != "clean" {
		t.Fatalf("outcome=%s tamper=%+v", diff.Outcome, diff.Tamper)
	}
	raw, err := os.ReadFile(after)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(after, bytes.Replace(raw, []byte("Decommissioned"), []byte("Something else"), 1), 0o644); err != nil {
		t.Fatal(err)
	}
	if diff := mustDiff(t, before, after); diff.ExitCode != ExitTamper {
		t.Fatalf("edited reason: exit=%d outcome=%s", diff.ExitCode, diff.Outcome)
	}
}
