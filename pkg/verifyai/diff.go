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
	"time"
)

// Diff compares two local snapshots offline.
func Diff(beforePath, afterPath string) (*DiffResult, error) {
	before, err := Load(beforePath)
	if err != nil {
		return nil, err
	}
	after, err := Load(afterPath)
	if err != nil {
		return nil, err
	}
	return DiffSnapshots(before, after), nil
}

// DiffSnapshots compares two already loaded snapshots.
func DiffSnapshots(before, after *Snapshot) *DiffResult {
	res := &DiffResult{
		Title:        CompanyHeading + " offline snapshot diff",
		Company:      CompanyHeading,
		Legal:        CompanyLegal,
		Regressions:  []Change{},
		Tamper:       []Change{},
		Improvements: []Change{},
		Coverage:     []Change{},
		Limitations:  limitationsText,
	}
	if before != nil {
		res.Before = before.Path
	}
	if after != nil {
		res.After = after.Path
	}
	if before == nil || after == nil {
		res.Tamper = append(res.Tamper, Change{Kind: "missing-snapshot", Detail: "One of the snapshots could not be loaded."})
		res.ExitCode = ExitTamper
		res.Outcome = "tamper"
		return res
	}

	res.Tamper = append(res.Tamper, tamperChanges(before, "before")...)
	res.Tamper = append(res.Tamper, tamperChanges(after, "after")...)
	if before.Verified && after.Signed && before.SignerFingerprint != "" && after.SignerFingerprint != "" &&
		before.SignerFingerprint != after.SignerFingerprint {
		res.Tamper = append(res.Tamper, Change{
			Kind:   "signer-mismatch",
			Detail: "The after snapshot ML-DSA-87 signer fingerprint does not match the before snapshot.",
		})
	}
	if before.Verified && !after.Signed {
		res.Tamper = append(res.Tamper, Change{
			Kind:   "signature-removed",
			Detail: "The before snapshot was signed and the after snapshot is unsigned.",
		})
	}
	res.Tamper = append(res.Tamper, chainChanges(before, after)...)

	res.Regressions = append(res.Regressions, regressionChanges(before, after)...)
	res.Improvements = append(res.Improvements, improvementChanges(before, after)...)
	res.Coverage = append(res.Coverage, coverageChanges(before, after)...)
	lost, _ := splitCoverage(res.Coverage)

	switch {
	case len(res.Tamper) > 0:
		res.ExitCode = ExitTamper
		res.Outcome = "tamper"
	case len(res.Regressions) > 0:
		res.ExitCode = ExitRegression
		res.Outcome = "regression"
	default:
		res.ExitCode = ExitClean
		switch {
		case len(lost) > 0:
			res.Outcome = "incomplete"
		case len(res.Improvements) > 0:
			res.Outcome = "improved"
		default:
			res.Outcome = "clean"
		}
	}
	return res
}

func tamperChanges(snap *Snapshot, side string) []Change {
	var out []Change
	if snap.Tamper {
		for _, reason := range snap.TamperReasons {
			out = append(out, Change{Kind: "tamper", Subject: side, Detail: reason})
		}
		if len(snap.TamperReasons) == 0 {
			out = append(out, Change{Kind: "tamper", Subject: side, Detail: "Signature or chain integrity failed."})
		}
	}
	return out
}

func chainChanges(before, after *Snapshot) []Change {
	var out []Change
	if tsBefore, ok1 := parseTime(before.Timestamp); ok1 {
		if tsAfter, ok2 := parseTime(after.Timestamp); ok2 && tsAfter.Before(tsBefore) {
			out = append(out, Change{Kind: "non-monotonic-timestamp", Detail: "The after snapshot timestamp is earlier than the before snapshot."})
		}
	}
	have := map[string]bool{}
	for _, rec := range after.Receipts {
		if rec.ID != "" {
			have[rec.ID] = true
		}
	}
	for _, rec := range before.Receipts {
		if rec.ID != "" && !have[rec.ID] {
			out = append(out, Change{
				Kind:    "missing-receipt",
				Subject: rec.ID,
				Detail:  "Receipt chain entry " + rec.ID + " is present in the before snapshot and missing from the after snapshot.",
			})
		}
	}
	if before.Kind == KindAuditPackZip || before.Kind == KindAuditPack {
		afterMembers := map[string]bool{}
		for _, name := range after.Members {
			afterMembers[name] = true
		}
		for _, name := range before.Members {
			if !afterMembers[name] {
				out = append(out, Change{
					Kind:    "missing-receipt",
					Subject: name,
					Detail:  "Auditor pack member " + name + " is missing from the after snapshot.",
				})
			}
		}
	}
	return out
}

func regressionChanges(before, after *Snapshot) []Change {
	var out []Change
	beforeEP := indexEndpoints(before.Endpoints)
	afterEP := indexEndpoints(after.Endpoints)
	for id, prev := range beforeEP {
		next, ok := afterEP[id]
		if !ok {
			continue
		}
		if groupRank(prev.Group) >= 2 && groupRank(next.Group) < groupRank(prev.Group) {
			out = append(out, Change{
				Kind:    "downgrade",
				Subject: id,
				Detail:  fmt.Sprintf("%s moved from %s to %s.", id, emptyGroup(prev.Group), emptyGroup(next.Group)),
			})
		}
		if !weakCipher(prev.Cipher, prev.TLSVersion) && weakCipher(next.Cipher, next.TLSVersion) {
			out = append(out, Change{
				Kind:    "weak-cipher",
				Subject: id,
				Detail:  fmt.Sprintf("%s introduced weak cipher or protocol %s %s.", id, next.TLSVersion, next.Cipher),
			})
		}
	}
	now := time.Now().UTC()
	beforeCerts := indexCerts(before.Certs)
	for _, cert := range after.Certs {
		key := cert.Name + "|" + cert.Location
		if _, existed := beforeCerts[key]; existed && certExpiring(cert.NotAfter, now) && !certExpiring(beforeCerts[key].NotAfter, now) {
			out = append(out, Change{
				Kind:    "expiring-cert",
				Subject: cert.Name,
				Detail:  fmt.Sprintf("Certificate %s is newly inside the 30-day expiry window (notAfter %s).", cert.Name, cert.NotAfter),
			})
		} else if _, existed := beforeCerts[key]; !existed && certExpiring(cert.NotAfter, now) {
			out = append(out, Change{
				Kind:    "expiring-cert",
				Subject: cert.Name,
				Detail:  fmt.Sprintf("Certificate %s is new and expires soon (notAfter %s).", cert.Name, cert.NotAfter),
			})
		}
	}
	beforeWeak := weakSet(before.Endpoints)
	for _, ep := range after.Endpoints {
		id := endpointKey(ep)
		if weakCipher(ep.Cipher, ep.TLSVersion) && !beforeWeak[id] {
			already := false
			for _, c := range out {
				if c.Kind == "weak-cipher" && c.Subject == id {
					already = true
				}
			}
			if !already {
				out = append(out, Change{
					Kind:    "weak-cipher",
					Subject: id,
					Detail:  fmt.Sprintf("%s introduced weak cipher or protocol %s %s.", id, ep.TLSVersion, ep.Cipher),
				})
			}
		}
	}
	return out
}

func improvementChanges(before, after *Snapshot) []Change {
	var out []Change
	beforeEP := indexEndpoints(before.Endpoints)
	afterEP := indexEndpoints(after.Endpoints)
	for id, next := range afterEP {
		prev, ok := beforeEP[id]
		if !ok {
			if hybridGroup(next.Group) {
				out = append(out, Change{Kind: "hybrid-added", Subject: id, Detail: id + " now records hybrid group " + next.Group + "."})
			}
			continue
		}
		if groupRank(next.Group) > groupRank(prev.Group) {
			out = append(out, Change{
				Kind:    "upgrade",
				Subject: id,
				Detail:  fmt.Sprintf("%s moved from %s to %s.", id, emptyGroup(prev.Group), emptyGroup(next.Group)),
			})
		}
	}
	return out
}

func indexEndpoints(list []Endpoint) map[string]Endpoint {
	out := map[string]Endpoint{}
	for _, ep := range list {
		out[endpointKey(ep)] = ep
	}
	return out
}

func endpointKey(ep Endpoint) string {
	if ep.ID != "" {
		return ep.ID
	}
	if ep.Location != "" {
		return ep.Location
	}
	return ep.Group + "|" + ep.Cipher
}

func indexCerts(list []Cert) map[string]Cert {
	out := map[string]Cert{}
	for _, c := range list {
		out[c.Name+"|"+c.Location] = c
	}
	return out
}

func weakSet(list []Endpoint) map[string]bool {
	out := map[string]bool{}
	for _, ep := range list {
		if weakCipher(ep.Cipher, ep.TLSVersion) {
			out[endpointKey(ep)] = true
		}
	}
	return out
}

func emptyGroup(g string) string {
	if g == "" {
		return "an unrecorded group"
	}
	return g
}
