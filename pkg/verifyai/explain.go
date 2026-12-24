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
	"strings"
)

const limitationsText = "This brief reports what the offline verifier checked. It is not a third-party assessment, and it does not say that any regime is met. Quantatest Global"

// Explain verifies path first, then writes a plain-English brief.
func Explain(path string) (*Brief, *Snapshot, error) {
	snap, err := Load(path)
	if err != nil {
		return nil, snap, err
	}
	return ExplainSnapshot(snap), snap, nil
}

// ExplainSnapshot builds a brief from an already verified snapshot.
func ExplainSnapshot(snap *Snapshot) *Brief {
	if snap == nil {
		return &Brief{Title: CompanyHeading + " offline proof brief", Company: CompanyHeading, Legal: CompanyLegal}
	}
	alg := snap.Algorithm
	if snap.Verified {
		alg = "ML-DSA-87"
	}
	brief := &Brief{
		Title:             CompanyHeading + " offline proof brief",
		Company:           CompanyHeading,
		Legal:             CompanyLegal,
		Offline:           true,
		NetworkCalls:      0,
		VerifiedFirst:     true,
		Kind:              snap.Kind,
		Algorithm:         alg,
		SignerFingerprint: snap.SignerFingerprint,
		Timestamp:         snap.Timestamp,
		HostCount:         snap.HostCount,
		HybridGroups:      snap.HybridGroups,
		SignatureHolds:    snap.Verified,
		Guarantees:        append([]string{}, snap.Guarantees...),
		Failures:          append([]string{}, snap.Failures...),
		Unsigned:          append([]string{}, snap.Unsigned...),
		Controls:          mapControls(snap),
		Limitations:       limitationsText,
		Tamper:            snap.Tamper,
	}
	if brief.HybridGroups == nil {
		brief.HybridGroups = []string{}
	}
	if snap.Verified {
		brief.Guarantees = append(brief.Guarantees,
			"Verification used the real ML-DSA-87 implementation in the Go standard library.",
			"The check ran offline and made zero network calls.",
		)
	} else if snap.Signed {
		brief.Failures = append(brief.Failures, "Signature or chain integrity did not hold. Treat this artifact as untrusted.")
	}
	if snap.Verified && snap.HostCount > 0 {
		noun := "hosts or listeners"
		if snap.HostCount == 1 {
			noun = "host or listener"
		}
		brief.Guarantees = append(brief.Guarantees, fmt.Sprintf("The artifact names %d %s.", snap.HostCount, noun))
	}
	if snap.Verified && len(snap.HybridGroups) > 0 {
		brief.Guarantees = append(brief.Guarantees, "Hybrid groups recorded: "+strings.Join(snap.HybridGroups, ", ")+".")
	} else if len(snap.HybridGroups) == 0 {
		brief.Unsigned = append(brief.Unsigned, "No hybrid ML-KEM group was recorded in this artifact.")
	}
	brief.Guarantees = cleanList(brief.Guarantees)
	brief.Failures = cleanList(brief.Failures)
	brief.Unsigned = cleanList(brief.Unsigned)
	return brief
}

func mapControls(snap *Snapshot) []Control {
	hybrid := len(snap.HybridGroups) > 0
	cnsa := false
	for _, g := range snap.HybridGroups {
		if g == groupCNSA {
			cnsa = true
		}
	}
	inventory := snap.Kind == KindCBOM || snap.Kind == KindScan || snap.Kind == KindReport || snap.Kind == KindAuditPack || snap.Kind == KindAuditPackZip
	signedOK := snap.Verified
	trusted := signedOK || (!snap.Signed && !snap.Tamper)

	cnsaStatus, cnsaSummary := "gap", "No SecP384r1MLKEM1024 or X25519MLKEM768 group was recorded."
	switch {
	case snap.Tamper:
		cnsaStatus, cnsaSummary = "gap", "Signature verification failed, so CNSA 2.0 mapping is not trusted."
	case cnsa && signedOK:
		cnsaStatus, cnsaSummary = "mapped", "SecP384r1MLKEM1024 is present on a verified artifact. Operators still choose where that suite is required."
	case hybrid && signedOK:
		cnsaStatus, cnsaSummary = "partial", "A hybrid ML-KEM group is present. CNSA 2.0 mapping prefers SecP384r1MLKEM1024 with ML-DSA-87 for high-value sessions."
	case hybrid && trusted:
		cnsaStatus, cnsaSummary = "partial", "A hybrid ML-KEM group is present on an unsigned artifact."
	}

	ombStatus, ombSummary := "gap", "No cryptographic inventory was present."
	if snap.Tamper && inventory {
		ombStatus, ombSummary = "gap", "The inventory signature failed, so OMB M-23-02 mapping is not trusted."
	} else if inventory && signedOK {
		ombStatus, ombSummary = "mapped", "A signed inventory is present, which supports the OMB M-23-02 ask to keep a cryptographic inventory."
	} else if inventory {
		ombStatus, ombSummary = "partial", "An inventory is present. Sign it with ML-DSA-87 before relying on it as evidence."
	}

	nistStatus, nistSummary := "gap", "No inventory of classical public-key use or hybrid transport was recorded."
	if snap.Tamper && inventory {
		nistStatus, nistSummary = "gap", "The inventory signature failed, so NIST IR 8547 mapping is not trusted."
	} else if inventory && hybrid && trusted {
		nistStatus, nistSummary = "mapped", "The inventory records algorithms and at least one hybrid ML-KEM group, which supports NIST IR 8547 transition tracking."
	} else if inventory {
		nistStatus, nistSummary = "partial", "An inventory is present. Hybrid transport was not recorded."
	}

	cmmcStatus, cmmcSummary := "gap", "CMMC SC.L2-3.13.11 asks for cryptographic protection of CUI. This snapshot does not yet show hybrid ML-KEM protection."
	if snap.Tamper {
		cmmcStatus, cmmcSummary = "gap", "Signature verification failed, so SC.L2-3.13.11 mapping is not trusted."
	} else if hybrid && signedOK {
		cmmcStatus, cmmcSummary = "partial", "Hybrid ML-KEM groups and an ML-DSA-87 signature were observed. SC.L2-3.13.11 still depends on the operator's module evidence and CUI boundary."
	} else if hybrid && trusted {
		cmmcStatus, cmmcSummary = "partial", "Hybrid ML-KEM groups were observed on an unsigned artifact."
	}

	return []Control{
		{ID: "cnsa-2.0", Name: "CNSA 2.0", Status: cnsaStatus, Summary: cnsaSummary},
		{ID: "omb-m-23-02", Name: "OMB M-23-02", Status: ombStatus, Summary: ombSummary},
		{ID: "nist-ir-8547", Name: "NIST IR 8547", Status: nistStatus, Summary: nistSummary},
		{ID: "cmmc-sc-l2-3.13.11", Name: "CMMC SC.L2-3.13.11", Status: cmmcStatus, Summary: cmmcSummary},
	}
}

func cleanList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(cleanCopy(s))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
