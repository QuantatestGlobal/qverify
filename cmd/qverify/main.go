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

// Command qverify checks signatures offline and explains or diffs proof
// artifacts with real ML-DSA-87 verification.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/fipsstatus"
	"github.com/QuantatestGlobal/qverify/pkg/qaudit"
	"github.com/QuantatestGlobal/qverify/pkg/qsign/format"
	"github.com/QuantatestGlobal/qverify/pkg/verifyai"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	log.SetFlags(0)
	if err := fipsstatus.Startup(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if len(args) > 0 {
		switch args[0] {
		case "explain":
			return verifyai.RunExplain(args[1:])
		case "diff":
			return verifyai.RunDiff(args[1:])
		case "version", "--version", "-version":
			fmt.Println("qverify " + version.Version)
			fipsstatus.Print()
			fmt.Println(verifyai.CompanyLegal)
			return 0
		}
	}
	fs := flag.NewFlagSet("qverify", flag.ContinueOnError)
	path := fs.String("file", "", "signature bundle JSON")
	report := fs.String("report", "", "qreadiness report, CI gate attestation, cutover receipt, or audit-pack manifest JSON")
	showVersion := fs.Bool("version", false, "print build and FIPS module status")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion || (fs.NArg() > 0 && (fs.Arg(0) == "version" || fs.Arg(0) == "--version")) {
		fmt.Println("qverify " + version.Version)
		fipsstatus.Print()
		return 0
	}
	if *path == "" && *report == "" {
		fmt.Fprintf(os.Stderr, "qverify: --file or --report is required\nqverify explain --file ARTIFACT\nqverify diff --before A --after B\nsee docs/SPEC.md\n%s\n", fipsstatus.Notice)
		return 2
	}
	if *report != "" {
		return verifyReport(*report)
	}
	return verifyBundle(*path)
}

func verifyBundle(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify: cannot read %s: %v\n", path, err)
		return 1
	}
	var bundle format.Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		fmt.Fprintf(os.Stderr, "qverify: %s is not a signature bundle this tool can read\n", path)
		return 1
	}
	if err := format.Verify(bundle); err != nil {
		alg := bundle.Algorithm
		if alg == "" {
			alg = "unknown"
		}
		if strings.Contains(err.Error(), "invalid signature") {
			fmt.Fprintf(os.Stderr, "qverify: REJECTED signature invalid algorithm=%s\n", alg)
		} else {
			fmt.Fprintf(os.Stderr, "qverify: REJECTED %s\n", err)
		}
		return 1
	}
	log.Printf("qverify: signature verified algorithm=%s", bundle.Algorithm)
	return 0
}

func verifyReport(path string) int {
	raw, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify: cannot read %s: %v\n", path, err)
		return 1
	}
	var peek struct {
		Schema string `json:"schema"`
	}
	if code, handled := verifyExtendedReport(raw); handled {
		return code
	}
	if err := json.Unmarshal(raw, &peek); err == nil && peek.Schema == cigate.SchemaAttestation {
		if err := cigate.VerifyAttestationJSON(raw); err != nil {
			fmt.Fprintf(os.Stderr, "qverify: REJECTED ci-gate attestation: %s\n", err)
			return 1
		}
		log.Printf("qverify: ci-gate attestation verified algorithm=ML-DSA-87")
		return 0
	}
	kind, err := qaudit.VerifyDocument(raw)
	if err != nil {
		if kind == "" {
			fmt.Fprintf(os.Stderr, "qverify: %s is not a signed report this tool can read\n", path)
			return 1
		}
		fmt.Fprintf(os.Stderr, "qverify: REJECTED %s signature: %s\n", kind, plainVerifyError(err))
		return 1
	}
	switch kind {
	case "cutover-receipts":
		log.Printf("qverify: cutover receipts verified algorithm=ML-DSA-87")
	case "cutover":
		log.Printf("qverify: cutover receipt verified algorithm=ML-DSA-87")
	case "audit-pack":
		log.Printf("qverify: audit-pack manifest verified algorithm=ML-DSA-87")
	default:
		log.Printf("qverify: report verified algorithm=ML-DSA-87")
	}
	return 0
}

func plainVerifyError(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "payload hash"):
		return "the report body does not match the signed hash"
	case strings.Contains(msg, "public key"):
		return "the report public key could not be read"
	case strings.Contains(msg, "signature"):
		return "the ML-DSA-87 signature is missing or invalid"
	default:
		return msg
	}
}
