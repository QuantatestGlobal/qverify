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

package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

const (
	ClassHybrid    = "quantum-ready-hybrid"
	ClassClassical = "classical-only"
	ClassUnknown   = "unknown"

	defaultTimeout = 8 * time.Second
)

// Asset is one discovered cryptographic object. Fields hold algorithm names
// and public metadata only.
type Asset struct {
	Kind           string            `json:"kind"`
	Name           string            `json:"name"`
	Location       string            `json:"location"`
	Protocol       string            `json:"protocol,omitempty"`
	Version        string            `json:"version,omitempty"`
	Cipher         string            `json:"cipher,omitempty"`
	Group          string            `json:"group,omitempty"`
	Algorithms     []string          `json:"algorithms,omitempty"`
	Classification string            `json:"classification,omitempty"`
	Certificate    *CertMeta         `json:"certificate,omitempty"`
	Properties     map[string]string `json:"properties,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// CertMeta is public X.509 metadata. It never includes private key bytes.
type CertMeta struct {
	Subject            string `json:"subject"`
	Issuer             string `json:"issuer"`
	NotBefore          string `json:"notBefore,omitempty"`
	NotAfter           string `json:"notAfter"`
	KeyAlgorithm       string `json:"keyAlgorithm"`
	KeySize            int    `json:"keySize,omitempty"`
	SignatureAlgorithm string `json:"signatureAlgorithm"`
	Serial             string `json:"serial,omitempty"`
	DNSNames           string `json:"dnsNames,omitempty"`
}

// Request lists the targets for one discovery run.
type Request struct {
	TLS      []string
	SSH      []string
	IKEv2    []string
	DBTLS    []string
	ScanPath string
	Timeout  time.Duration
}

func (r Request) timeout() time.Duration {
	if r.Timeout > 0 {
		return r.Timeout
	}
	return defaultTimeout
}

// Run executes every requested probe and file scan. A probe error is stored
// on the asset so the CBOM still records that the target was attempted.
func Run(ctx context.Context, req Request) []Asset {
	var out []Asset
	for _, ep := range req.TLS {
		out = append(out, ProbeTLS(ctx, ep, req.timeout()))
	}
	for _, ep := range req.SSH {
		out = append(out, ProbeSSH(ctx, ep, req.timeout()))
	}
	for _, ep := range req.IKEv2 {
		out = append(out, ProbeIKEv2(ctx, ep, req.timeout()))
	}
	for _, ep := range req.DBTLS {
		out = append(out, ProbeDBTLS(ctx, ep, req.timeout()))
	}
	if strings.TrimSpace(req.ScanPath) != "" {
		assets, err := ScanPath(req.ScanPath)
		if err != nil {
			out = append(out, Asset{
				Kind:     "artifact",
				Name:     "scan-path",
				Location: req.ScanPath,
				Error:    err.Error(),
			})
		} else {
			out = append(out, assets...)
		}
	}
	return out
}

func splitHostPort(endpoint, defaultPort string) (host, addr string, err error) {
	ep := strings.TrimSpace(endpoint)
	ep = strings.TrimPrefix(ep, "tls://")
	ep = strings.TrimPrefix(ep, "ssh://")
	ep = strings.TrimPrefix(ep, "ike://")
	ep = strings.TrimPrefix(ep, "ikev2://")
	if ep == "" {
		return "", "", fmt.Errorf("empty endpoint")
	}
	if i := strings.Index(ep, "/"); i >= 0 {
		ep = ep[:i]
	}
	host, port, splitErr := net.SplitHostPort(ep)
	if splitErr != nil {
		host = strings.Trim(ep, "[]")
		if host == "" || strings.Contains(host, " ") {
			return "", "", fmt.Errorf("invalid endpoint %q", endpoint)
		}
		return host, net.JoinHostPort(host, defaultPort), nil
	}
	if host == "" {
		return "", "", fmt.Errorf("empty host in %q", endpoint)
	}
	if port == "" {
		port = defaultPort
	}
	return host, net.JoinHostPort(host, port), nil
}

func withTimeout(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	if d <= 0 {
		d = defaultTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remain := time.Until(deadline)
		if remain < d {
			d = remain
		}
	}
	return context.WithTimeout(ctx, d)
}

func prop(m map[string]string, k, v string) map[string]string {
	if v == "" {
		return m
	}
	if m == nil {
		m = map[string]string{}
	}
	m[k] = v
	return m
}

func join(ss []string) string {
	return strings.Join(ss, ",")
}
