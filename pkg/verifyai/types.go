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

import "time"

const (
	CompanyHeading = "Quantatest Global"
	CompanyLegal   = "Quantatest Global"

	FormatText     = "text"
	FormatMarkdown = "markdown"
	FormatJSON     = "json"

	ExitClean      = 0
	ExitUsage      = 2
	ExitRegression = 2
	ExitTamper     = 3
	ExitCoverage   = 4

	KindReport         = "signed-report"
	KindCutover        = "cutover-receipt"
	KindCutoverList    = "cutover-receipts"
	KindAuditPack      = "audit-pack"
	KindAuditPackZip   = "audit-pack-zip"
	KindCBOM           = "cyclonedx-cbom"
	KindScan           = "scan-report"
	KindQSign          = "qsign-bundle"
	KindProbe          = "probe-incident"
	KindProtection     = "protection-receipt"
	KindProtectionList = "protection-receipts"
	KindCIGate         = "ci-gate-attestation"
	KindUnknown        = "unknown"

	groupCNSA   = "SecP384r1MLKEM1024"
	groupCompat = "X25519MLKEM768"
	groupP256   = "SecP256r1MLKEM768"

	certExpiryWindow = 30 * 24 * time.Hour
)

// Endpoint is one observed cryptographic listener or node.
type Endpoint struct {
	ID             string `json:"id"`
	Location       string `json:"location,omitempty"`
	Group          string `json:"group,omitempty"`
	Cipher         string `json:"cipher,omitempty"`
	TLSVersion     string `json:"tls_version,omitempty"`
	Classification string `json:"classification,omitempty"`
}

// Cert is public X.509 metadata used for expiry checks.
type Cert struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"`
	NotAfter string `json:"not_after,omitempty"`
}

// ReceiptMeta is one signed chain entry.
type ReceiptMeta struct {
	ID          string `json:"id"`
	Timestamp   string `json:"timestamp,omitempty"`
	Fingerprint string `json:"signer_fingerprint,omitempty"`
	Verified    bool   `json:"verified"`
}

// Snapshot is the verified view of one offline artifact.
type Snapshot struct {
	Path              string        `json:"path"`
	Kind              string        `json:"kind"`
	Signed            bool          `json:"signed"`
	Verified          bool          `json:"verified"`
	Algorithm         string        `json:"algorithm,omitempty"`
	SignerFingerprint string        `json:"signer_fingerprint,omitempty"`
	Timestamp         string        `json:"timestamp,omitempty"`
	PayloadSHA256     string        `json:"payload_sha256,omitempty"`
	HostCount         int           `json:"host_count"`
	HybridGroups      []string      `json:"hybrid_groups"`
	Endpoints         []Endpoint    `json:"endpoints"`
	Certs             []Cert        `json:"certs"`
	Receipts          []ReceiptMeta `json:"receipts"`
	Members           []string      `json:"members,omitempty"`
	Guarantees        []string      `json:"guarantees"`
	Failures          []string      `json:"failures"`
	Unsigned          []string      `json:"unsigned"`
	Tamper            bool          `json:"tamper"`
	TamperReasons     []string      `json:"tamper_reasons,omitempty"`
	VerifyError       string        `json:"verify_error,omitempty"`

	targets []target
}

// Control is one mapped readiness line. It is not a determination that a
// regime is met.
type Control struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
}

// Brief is the executive and auditor explanation of one snapshot.
type Brief struct {
	Title             string    `json:"title"`
	Company           string    `json:"company"`
	Legal             string    `json:"legal"`
	Offline           bool      `json:"offline"`
	NetworkCalls      int       `json:"network_calls"`
	VerifiedFirst     bool      `json:"verified_first"`
	Kind              string    `json:"kind"`
	Algorithm         string    `json:"algorithm,omitempty"`
	SignerFingerprint string    `json:"signer_fingerprint,omitempty"`
	Timestamp         string    `json:"timestamp,omitempty"`
	HostCount         int       `json:"host_count"`
	HybridGroups      []string  `json:"hybrid_groups"`
	SignatureHolds    bool      `json:"signature_holds"`
	Guarantees        []string  `json:"guarantees"`
	Failures          []string  `json:"failures"`
	Unsigned          []string  `json:"unsigned"`
	Controls          []Control `json:"controls"`
	Limitations       string    `json:"limitations"`
	Tamper            bool      `json:"tamper"`
}

// Change is one forensic difference between two snapshots.
type Change struct {
	Kind    string `json:"kind"`
	Subject string `json:"subject,omitempty"`
	Detail  string `json:"detail"`
}

// DiffResult is the offline comparison of two snapshots.
type DiffResult struct {
	Title        string   `json:"title"`
	Company      string   `json:"company"`
	Legal        string   `json:"legal"`
	Before       string   `json:"before"`
	After        string   `json:"after"`
	ExitCode     int      `json:"exit_code"`
	Outcome      string   `json:"outcome"`
	Regressions  []Change `json:"regressions"`
	Tamper       []Change `json:"tamper"`
	Improvements []Change `json:"improvements"`
	Coverage     []Change `json:"coverage"`
	Unchanged    []string `json:"unchanged,omitempty"`
	Limitations  string   `json:"limitations"`
}
