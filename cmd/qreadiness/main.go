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

// Command qreadiness inventories TLS, SSH, IKEv2, database TLS, and local
// cryptographic artifacts, then writes a CycloneDX 1.6 CBOM. The ci-gate
// subcommand scans a repository for TLS, Kubernetes, and Terraform policy
// violations before merge.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/QuantatestGlobal/qverify/pkg/cbom"
	"github.com/QuantatestGlobal/qverify/pkg/cigate"
	"github.com/QuantatestGlobal/qverify/pkg/scanner"
	"github.com/QuantatestGlobal/qverify/pkg/sourcecrypto"
	"github.com/QuantatestGlobal/qverify/pkg/version"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		usage()
		return 2
	}
	switch args[0] {
	case "scan":
		return runScan(args[1:])
	case "source-scan":
		return runSourceScan(args[1:])
	case "ci-gate":
		return cigate.CLI(args[1:], os.Stdout, os.Stderr)
	case "verify":
		return runVerify(args[1:])
	case "version", "--version", "-version":
		fmt.Println(productName())
		fmt.Println("version " + version.Version)
		fmt.Println("Quantatest Global")
		return 0
	default:
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `%s

qreadiness scan inventories live protocol algorithms and local certificate
metadata, then writes a CycloneDX 1.6 CBOM. Private key bytes are never
copied into the output.

Commands: %s

ci-gate flags:
  --path DIR                  repository or directory to scan
  --fail-on LEVEL             critical, high, or medium (default high)
  --format FMT                text, json, or sarif
  --patch-out FILE            unified TLS 1.3 / hybrid ML-KEM patch
  --attestation-out FILE      ML-DSA-87 signed gate result for qverify

scan flags:
  --tls host[:port]           TLS handshake (repeatable)
  --ssh host[:port]           SSH banner and KEXINIT (repeatable)
  --ikev2 host[:port]         IKEv2 IKE_SA_INIT on UDP (repeatable)
  --db-tls URL                postgres:// or mysql:// TLS upgrade (repeatable)
  --scan-path DIR             certificates, code-signing, and config files
  --source DIR                walk application source and enrich the CBOM
  --out FILE                  CBOM JSON path; default stdout
  --sign-seed FILE            ML-DSA-87 seed used to sign the CBOM
  --timeout DURATION          per-probe timeout (default 8s)

source-scan flags:
  --path DIR                  source tree to read from disk
  --cbom-out FILE             CycloneDX 1.6 CBOM path
  --format text|json          finding output; default text
  --sign-seed FILE            ML-DSA-87 seed used to sign the CBOM

Quantatest Global
`, productName(), commandList())
}

type multi []string

func (m *multi) String() string { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error {
	*m = append(*m, v)
	return nil
}

func runScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	var tlsTargets, sshTargets, ikeTargets, dbTargets multi
	fs.Var(&tlsTargets, "tls", "TLS endpoint host[:port]")
	fs.Var(&sshTargets, "ssh", "SSH endpoint host[:port]")
	fs.Var(&ikeTargets, "ikev2", "IKEv2 endpoint host[:port]")
	fs.Var(&dbTargets, "db-tls", "postgres:// or mysql:// URL")
	scanPath := fs.String("scan-path", "", "directory of certificates and config")
	sourcePath := fs.String("source", "", "application source tree")
	outPath := fs.String("out", "", "CBOM output file")
	seedPath := fs.String("sign-seed", "", "ML-DSA-87 seed file")
	timeout := fs.Duration("timeout", 8*time.Second, "per-probe timeout")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(tlsTargets)+len(sshTargets)+len(ikeTargets)+len(dbTargets) == 0 && strings.TrimSpace(*scanPath) == "" && strings.TrimSpace(*sourcePath) == "" {
		fmt.Fprintln(os.Stderr, "qreadiness: scan needs --tls, --ssh, --ikev2, --db-tls, --scan-path, or --source")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	assets := scanner.Run(ctx, scanner.Request{
		TLS:      tlsTargets,
		SSH:      sshTargets,
		IKEv2:    ikeTargets,
		DBTLS:    dbTargets,
		ScanPath: *scanPath,
		Timeout:  *timeout,
	})
	bom := cbom.Build(assets)
	if strings.TrimSpace(*sourcePath) != "" {
		rep, err := sourcecrypto.Scan(sourcecrypto.Options{Root: *sourcePath})
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		sourcecrypto.EnrichBOM(bom, rep)
	}
	if *seedPath != "" {
		seed, err := cbom.LoadSeed(*seedPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		if err := cbom.Sign(bom, seed); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	raw, err := cbom.Marshal(bom)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	raw = append(raw, '\n')
	if *outPath == "" {
		if _, err := os.Stdout.Write(raw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if err := os.WriteFile(*outPath, raw, 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "qreadiness: wrote %s components=%d\n", *outPath, len(bom.Components))
	fmt.Fprintln(os.Stderr, "Quantatest Global")
	return 0
}

func runSourceScan(args []string) int {
	fs := flag.NewFlagSet("source-scan", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	path := fs.String("path", "", "source tree")
	cbomOut := fs.String("cbom-out", "", "CycloneDX 1.6 CBOM output file")
	format := fs.String("format", "text", "text or json")
	seedPath := fs.String("sign-seed", "", "ML-DSA-87 seed file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*path) == "" {
		fmt.Fprintln(os.Stderr, "qreadiness: source-scan needs --path")
		return 2
	}
	if *format != "text" && *format != "json" {
		fmt.Fprintln(os.Stderr, "qreadiness: --format must be text or json")
		return 2
	}
	rep, err := sourcecrypto.Scan(sourcecrypto.Options{Root: *path})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	switch *format {
	case "json":
		raw, err := sourcecrypto.FormatJSON(rep)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Println(string(raw))
	default:
		fmt.Print(sourcecrypto.FormatText(rep))
	}
	if *cbomOut != "" || *seedPath != "" {
		doc := sourcecrypto.BuildCBOM(rep)
		bom := sourcecrypto.AsBOM(doc)
		if *seedPath != "" {
			seed, err := cbom.LoadSeed(*seedPath)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			if err := cbom.Sign(bom, seed); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
		}
		raw, err := cbom.Marshal(bom)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		raw = append(raw, '\n')
		if *cbomOut == "" {
			fmt.Fprintln(os.Stderr, "qreadiness: --sign-seed requires --cbom-out for source-scan")
			return 2
		}
		if err := os.WriteFile(*cbomOut, raw, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "qreadiness: wrote %s components=%d vulnerabilities=%d\n", *cbomOut, len(bom.Components), len(bom.Vulnerabilities))
	}
	fmt.Fprintln(os.Stderr, "Quantatest Global")
	return 0
}

func runVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	path := fs.String("cbom", "", "signed CBOM JSON or CI gate attestation")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		fmt.Fprintln(os.Stderr, "qreadiness: verify needs --cbom")
		return 2
	}
	raw, err := os.ReadFile(*path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	var peek struct {
		Schema string `json:"schema"`
	}
	if err := json.Unmarshal(raw, &peek); err == nil && peek.Schema == cigate.SchemaAttestation {
		if err := cigate.VerifyAttestationJSON(raw); err != nil {
			fmt.Fprintln(os.Stderr, "verify: failed:", err)
			return 1
		}
		fmt.Println("verify: ok ML-DSA-87 ci-gate attestation")
		fmt.Println("Quantatest Global")
		return 0
	}
	var bom cbom.BOM
	if err := json.Unmarshal(raw, &bom); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := cbom.Verify(&bom); err != nil {
		fmt.Fprintln(os.Stderr, "verify: failed:", err)
		return 1
	}
	fmt.Println("verify: ok ML-DSA-87")
	fmt.Println("Quantatest Global")
	return 0
}
