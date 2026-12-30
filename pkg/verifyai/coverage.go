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
	"strings"
)

// coverageRetired is the quantatest:status value of a target the operator
// retired on purpose, and the kind of its coverage entry. It is reported and
// does not count as lost coverage.
const coverageRetired = "retired"

// target is one live endpoint a scan tried to reach. A target can be present
// without an Endpoint, because a failed probe records no group or cipher.
type target struct {
	protocol string
	location string
	err      string
	retired  bool
	reason   string
}

// rank orders records of the same target. A successful scan shows the target
// is still live, so it wins over a retired entry. A retired entry wins over a
// failed probe, because a probe of a retired target is expected to fail.
func (t target) rank() int {
	switch {
	case t.retired:
		return 1
	case t.err != "":
		return 0
	}
	return 2
}

func (t target) key() string { return t.protocol + " " + t.location }

// scanTarget reads the target from one inventory object. CBOM components name
// the protocol in quantatest:kind. Scan reports list TLS endpoints directly.
func scanTarget(obj map[string]any, location, hint string) (target, bool) {
	switch kind := propertyValue(obj, "quantatest:kind"); kind {
	case "tls", "ssh", "ikev2", "db-tls":
		t := target{
			protocol: kind,
			location: propertyValue(obj, "quantatest:location"),
			err:      propertyValue(obj, "quantatest:error"),
		}
		switch status := propertyValue(obj, "quantatest:status"); status {
		case "":
		case coverageRetired:
			t.retired = true
			// One line, so a reason cannot add lines to the report.
			t.reason = strings.Join(strings.Fields(propertyValue(obj, "quantatest:status-reason")), " ")
		default:
			// Without this, a misspelled status would read as a successful scan.
			if t.err == "" {
				t.err = fmt.Sprintf("unknown quantatest:status %q", status)
			}
		}
		return t, t.location != ""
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

// indexTargets keeps one entry per target, the one with the highest rank. Of
// two retired entries, one with a reason wins.
func indexTargets(list []target) map[string]target {
	out := map[string]target{}
	for _, t := range list {
		have, ok := out[t.key()]
		if !ok || t.rank() > have.rank() || (t.rank() == have.rank() && have.reason == "") {
			out[t.key()] = t
		}
	}
	return out
}

// coverageChanges lists targets the before snapshot scanned and the after
// snapshot did not. A target that already failed or was already retired before
// is not lost. A target retired since then is listed with its reason.
func coverageChanges(before, after *Snapshot) []Change {
	var out []Change
	afterTargets := indexTargets(after.targets)
	for key, prev := range indexTargets(before.targets) {
		if prev.err != "" || prev.retired {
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
		case next.retired && next.reason == "":
			out = append(out, Change{
				Kind:    "missing",
				Subject: key,
				Detail:  key + " was scanned in the before snapshot and is marked retired in the after snapshot without a reason.",
			})
		case next.retired:
			out = append(out, Change{
				Kind:    coverageRetired,
				Subject: key,
				Detail:  fmt.Sprintf("%s was scanned in the before snapshot and is marked retired in the after snapshot: %s", key, next.reason),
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

// splitCoverage separates lost targets from targets retired on purpose.
func splitCoverage(list []Change) (lost, retired []Change) {
	for _, c := range list {
		if c.Kind == coverageRetired {
			retired = append(retired, c)
		} else {
			lost = append(lost, c)
		}
	}
	return lost, retired
}

// RequireCoverage makes lost coverage fail a diff that is otherwise clean.
// Tamper and regression keep their own exit codes.
func (d *DiffResult) RequireCoverage() {
	if lost, _ := splitCoverage(d.Coverage); d.ExitCode == ExitClean && len(lost) > 0 {
		d.ExitCode = ExitCoverage
	}
}
