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
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// CLI runs qreadiness ci-gate and returns a process exit code.
// 0 is pass, 2 is a policy violation or usage error, 1 is an operational error.
func CLI(args []string, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	fs := flag.NewFlagSet("ci-gate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "directory or git checkout to scan")
	failOn := fs.String("fail-on", SeverityHigh, "critical, high, or medium")
	format := fs.String("format", "text", "text, json, or sarif")
	patchOut := fs.String("patch-out", "", "write a unified patch diff")
	attestOut := fs.String("attestation-out", "", "write an ML-DSA-87 signed attestation")
	if err := fs.Parse(args); err != nil {
		return ExitViolation
	}
	res, err := Scan(*path, *failOn)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitError
	}
	out, err := Format(res, *format)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return ExitViolation
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, err)
		return ExitError
	}
	if *patchOut != "" {
		body := res.Patch
		if body == "" {
			body = "# Quantatest Global CI crypto gate: no patch\n"
		}
		if err := os.WriteFile(*patchOut, []byte(body), 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return ExitError
		}
	}
	if *attestOut != "" {
		var seed []byte
		if seedPath := strings.TrimSpace(os.Getenv("QREADINESS_CIGATE_SEED_FILE")); seedPath != "" {
			seed, err = LoadSeed(seedPath)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return ExitError
			}
		}
		att, err := SignResult(res, seed, time.Now().UTC())
		if err != nil {
			fmt.Fprintln(stderr, err)
			return ExitError
		}
		raw, err := MarshalAttestation(att)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return ExitError
		}
		if err := os.WriteFile(*attestOut, raw, 0o644); err != nil {
			fmt.Fprintln(stderr, err)
			return ExitError
		}
	}
	if !res.Passed {
		return ExitViolation
	}
	return ExitPass
}
