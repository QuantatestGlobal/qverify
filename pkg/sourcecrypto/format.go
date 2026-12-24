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

package sourcecrypto

import (
	"encoding/json"
	"fmt"
	"strings"
)

// FormatText renders a human-readable inventory. Private key bodies stay redacted.
func FormatText(rep *Report) string {
	if rep == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Quantatest Global source-code cryptographic inventory\n")
	fmt.Fprintf(&b, "target: %s\n", rep.Target)
	fmt.Fprintf(&b, "files_read: %d findings: %d critical: %d high: %d medium: %d\n",
		rep.FilesRead, rep.Summary.Findings, rep.Summary.Critical, rep.Summary.High, rep.Summary.Medium)
	fmt.Fprintf(&b, "%s\n", rep.Note)
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "%s:%d [%s] %s %s\n  snippet: %s\n  fix: %s\n",
			f.Path, f.Line, f.Severity, f.Rule, f.Primitive, f.Snippet, f.Recommendation)
	}
	fmt.Fprintf(&b, "Quantatest Global\n")
	return b.String()
}

// FormatJSON renders the report as indented JSON.
func FormatJSON(rep *Report) ([]byte, error) {
	return json.MarshalIndent(rep, "", "  ")
}
