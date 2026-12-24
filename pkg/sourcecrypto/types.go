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

import "time"

const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"

	redactedMarker = "[REDACTED]"
)

// Options selects the source tree and the clock used on the report.
type Options struct {
	Root string
	Now  time.Time
}

// Finding is one match in a real file. Snippet never contains private key bytes.
type Finding struct {
	ID             string `json:"id"`
	Path           string `json:"path"`
	Line           int    `json:"line"`
	Language       string `json:"language"`
	Rule           string `json:"rule"`
	Primitive      string `json:"primitive"`
	Snippet        string `json:"snippet"`
	Severity       string `json:"severity"`
	Recommendation string `json:"recommendation"`
	Redacted       bool   `json:"redacted,omitempty"`
}

// Report is the inventory produced by one source-tree walk.
type Report struct {
	Schema      string    `json:"schema"`
	Generator   string    `json:"generator"`
	Vendor      string    `json:"vendor"`
	Target      string    `json:"target"`
	GeneratedAt string    `json:"generated_at"`
	Note        string    `json:"note"`
	Findings    []Finding `json:"findings"`
	FilesRead   int       `json:"files_read"`
	Summary     Summary   `json:"summary"`
}

// Summary counts findings by severity.
type Summary struct {
	Findings int `json:"findings"`
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
}

const (
	reportSchema = "quantatest.sourcecrypto.v1"
	reportNote   = "Quantatest Global source-code cryptographic inventory. First-pass automated inventory of files read from disk."
	fixKEM       = "Migrate key establishment to ML-KEM-1024, or hybrid TLS such as X25519MLKEM768 or SecP384r1MLKEM1024."
	fixDSA       = "Migrate signatures to ML-DSA-87."
	fixHybridTLS = "Require TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768 or SecP384r1MLKEM1024) and ML-DSA-87 certificates where the peer supports them."
	fixHash      = "Replace MD5 and SHA-1 with SHA-256 or SHA-384."
	fixCipher    = "Replace DES, 3DES, RC4, and ECB mode with AES-GCM or ChaCha20-Poly1305."
	fixKey       = "Remove the hardcoded private key, rotate the credential, and store the replacement in a managed key store. Use ML-DSA-87 for new signatures."
)
