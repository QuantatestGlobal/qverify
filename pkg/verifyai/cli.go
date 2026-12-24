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
	"flag"
	"fmt"
	"os"
)

// RunExplain implements qverify explain.
func RunExplain(args []string) int {
	fs := flag.NewFlagSet("qverify explain", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	file := fs.String("file", "", "receipt, CBOM, scan report, or auditor pack")
	format := fs.String("format", FormatText, "text, markdown, or json")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	path := *file
	if path == "" && fs.NArg() > 0 {
		path = fs.Arg(0)
	}
	if path == "" {
		fmt.Fprintln(os.Stderr, "qverify explain: --file or a path is required")
		return ExitUsage
	}
	brief, snap, err := Explain(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify explain: %v\n", err)
		return 1
	}
	text, err := RenderBrief(brief, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify explain: %v\n", err)
		return 1
	}
	fmt.Print(text)
	if snap != nil && snap.Tamper {
		return ExitTamper
	}
	return ExitClean
}

// RunDiff implements qverify diff.
func RunDiff(args []string) int {
	fs := flag.NewFlagSet("qverify diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	before := fs.String("before", "", "earlier snapshot")
	after := fs.String("after", "", "later snapshot")
	strict := fs.Bool("strict-coverage", false, "exit 4 when a target scanned before is missing or failed in the later snapshot")
	format := fs.String("format", FormatText, "text, markdown, or json")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if *before == "" || *after == "" {
		fmt.Fprintln(os.Stderr, "qverify diff: --before and --after are required")
		return ExitUsage
	}
	diff, err := Diff(*before, *after)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify diff: %v\n", err)
		return 1
	}
	if *strict {
		diff.RequireCoverage()
	}
	text, err := RenderDiff(diff, *format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "qverify diff: %v\n", err)
		return 1
	}
	fmt.Print(text)
	return diff.ExitCode
}
