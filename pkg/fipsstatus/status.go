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

// Package fipsstatus reports Go Cryptographic Module state for the pilot
// binaries. It does not implement cryptography.
package fipsstatus

import (
	"crypto/fips140"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
)

// Notice is the required module statement. Use this exact wording.
const Notice = "Uses the Go Cryptographic Module (CMVP certificate #5581)"

// ModuleVersion is the frozen Go Cryptographic Module that maps to CMVP
// certificate #5581. Pilot builds set GOFIPS140 to this value.
const ModuleVersion = "v1.26.0"

// Status is a snapshot of FIPS 140-3 mode for this process.
type Status struct {
	Notice     string
	Enabled    bool
	Enforced   bool
	Version    string
	GODEBUG    string
	BuildValue string
}

// Current reads crypto/fips140 and the process GODEBUG setting.
func Current() Status {
	st := Status{
		Notice:   Notice,
		Enabled:  fips140.Enabled(),
		Enforced: fips140.Enforced(),
		Version:  fips140.Version(),
		GODEBUG:  godebugFIPS(),
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "GOFIPS140" {
				st.BuildValue = s.Value
			}
		}
	}
	return st
}

// Lines returns the --version block, including the required notice.
func Lines() []string {
	st := Current()
	mode := "off"
	if st.Enabled {
		mode = "on"
	}
	enforce := "off"
	if st.Enforced {
		enforce = "on"
	}
	build := st.BuildValue
	if build == "" {
		build = "unset"
	}
	return []string{
		Notice,
		fmt.Sprintf("FIPS 140-3 mode: %s", mode),
		fmt.Sprintf("Go Cryptographic Module version: %s", st.Version),
		fmt.Sprintf("GOFIPS140 build setting: %s", build),
		fmt.Sprintf("GODEBUG fips140: %s", empty(st.GODEBUG, "default")),
		fmt.Sprintf("Strict enforcement (GODEBUG=fips140=only): %s", enforce),
	}
}

// Print writes the version block to stdout.
func Print() {
	for _, line := range Lines() {
		fmt.Println(line)
	}
}

// Startup verifies FIPS 140-3 mode when this binary was built against the
// frozen module. A build without GOFIPS140 still reports status and continues
// so local tests can run. A frozen-module build refuses to start with mode off.
func Startup() error {
	st := Current()
	if !st.Enabled {
		if frozenBuild(st) {
			return fmt.Errorf("FIPS 140-3 mode is off. Rebuild with GOFIPS140=%s and leave GODEBUG=fips140 unset, or set GODEBUG=fips140=on. %s", ModuleVersion, Notice)
		}
		return nil
	}
	if frozenBuild(st) && st.Version != ModuleVersion && st.Version != "latest" {
		return fmt.Errorf("Go Cryptographic Module version is %s; this pilot expects %s. %s", st.Version, ModuleVersion, Notice)
	}
	return nil
}

// RequireOnly fails when GODEBUG=fips140=only is not in force. Tests use it.
func RequireOnly() error {
	st := Current()
	if !st.Enabled {
		return fmt.Errorf("FIPS 140-3 mode is off. %s", Notice)
	}
	if !st.Enforced {
		return fmt.Errorf("strict FIPS 140-3 enforcement is off; set GODEBUG=fips140=only. %s", Notice)
	}
	return nil
}

func frozenBuild(st Status) bool {
	v := strings.TrimSpace(st.BuildValue)
	return v == ModuleVersion || strings.HasPrefix(v, ModuleVersion+"-")
}

func godebugFIPS() string {
	raw := os.Getenv("GODEBUG")
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "fips140=") {
			return strings.TrimPrefix(part, "fips140=")
		}
	}
	return ""
}

func empty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
