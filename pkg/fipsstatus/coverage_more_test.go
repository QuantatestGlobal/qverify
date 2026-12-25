// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package fipsstatus

import (
	"io"
	"os"
	"testing"
)

func TestPrintAndRequireOnly(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	Print()
	os.Stdout = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if len(out) == 0 {
		t.Fatal("Print wrote nothing")
	}
	st := Current()
	err = RequireOnly()
	if st.Enabled && st.Enforced && err != nil {
		t.Fatalf("RequireOnly failed in strict mode: %v", err)
	}
	if (!st.Enabled || !st.Enforced) && err == nil {
		t.Fatal("RequireOnly passed outside strict mode")
	}
	if err := Startup(); err != nil {
		t.Fatalf("Startup: %v", err)
	}
	t.Setenv("GODEBUG", "http2client=0, fips140=on")
	if got := godebugFIPS(); got != "on" {
		t.Fatalf("godebugFIPS = %q", got)
	}
	if empty("  ", "fallback") != "fallback" || empty("x", "fallback") != "x" {
		t.Fatal("empty")
	}
	if !frozenBuild(Status{BuildValue: ModuleVersion}) || frozenBuild(Status{}) {
		t.Fatal("frozenBuild")
	}
}
