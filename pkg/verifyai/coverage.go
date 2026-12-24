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
	"fmt"
	"sort"
)

// target is one live endpoint a scan tried to reach. A target can be present
// without an Endpoint, because a failed probe records no group or cipher.
type target struct {
	protocol string
	location string
	err      string
}

func (t target) key() string { return t.protocol + " " + t.location }

// scanTarget reads the target from one inventory object. CBOM components name
// the protocol in quantatest:kind. Scan reports list TLS endpoints directly.
func scanTarget(obj map[string]any, location, hint string) (target, bool) {
	switch kind := propertyValue(obj, "quantatest:kind"); kind {
	case "tls", "ssh", "ikev2", "db-tls":
		loc := propertyValue(obj, "quantatest:location")
		return target{protocol: kind, location: loc, err: propertyValue(obj, "quantatest:error")}, loc != ""
	case "":
	default:
		return target{}, false
	}
	if location == "" || !looksLikeEndpoint(obj, hint) {
		return target{}, false
	}
	t := target{protocol: "tls", location: location, err: firstString(obj, "error")}
	if reachable, ok := obj["reachable"].(bool); ok && !reachable && t.err == "" {
		t.err = "target not reachable"
	}
	return t, true
}

// indexTargets keeps one entry per target. A successful record wins over a
// failed one for the same target.
func indexTargets(list []target) map[string]target {
	out := map[string]target{}
	for _, t := range list {
		if have, ok := out[t.key()]; !ok || have.err != "" {
			out[t.key()] = t
		}
	}
	return out
}

// coverageChanges lists targets the before snapshot scanned and the after
// snapshot did not. A target that already failed before is not lost.
func coverageChanges(before, after *Snapshot) []Change {
	var out []Change
	afterTargets := indexTargets(after.targets)
	for key, prev := range indexTargets(before.targets) {
		if prev.err != "" {
			continue
		}
		next, ok := afterTargets[key]
		switch {
		case !ok:
			out = append(out, Change{
				Kind:    "missing",
				Subject: key,
				Detail:  key + " was scanned in the before snapshot and is not in the after snapshot.",
			})
		case next.err != "":
			out = append(out, Change{
				Kind:    "scan-failed",
				Subject: key,
				Detail:  fmt.Sprintf("%s was scanned in the before snapshot and could not be scanned in the after snapshot: %s", key, next.err),
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Subject < out[j].Subject })
	return out
}

// RequireCoverage makes lost coverage fail a diff that is otherwise clean.
// Tamper and regression keep their own exit codes.
func (d *DiffResult) RequireCoverage() {
	if d.ExitCode == ExitClean && len(d.Coverage) > 0 {
		d.ExitCode = ExitCoverage
	}
}
