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
	"crypto/tls"
	"fmt"
	"net"
	"time"
)

// ProbeTLS completes a TLS handshake and records the negotiated version,
// cipher suite, key-exchange group, and peer certificate metadata.
// Certificate verification is skipped so an inventory probe can record
// algorithm choice on a name that does not match the certificate.
func ProbeTLS(ctx context.Context, endpoint string, timeout time.Duration) Asset {
	asset := Asset{Kind: "tls", Protocol: "tls", Location: unparsedEndpoint, Name: unparsedEndpoint}
	host, addr, err := splitHostPort(endpoint, "443")
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	asset.Location = addr
	asset.Name = endpointName(endpoint)
	ctx, cancel := withTimeout(ctx, timeout)
	defer cancel()
	state, err := handshakeTLS(ctx, addr, host, timeout)
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	fillTLS(&asset, state)
	return asset
}

// HandshakeOptions selects versions, groups, and cipher suites for one live handshake.
type HandshakeOptions struct {
	Timeout          time.Duration
	MinVersion       uint16
	MaxVersion       uint16
	CurvePreferences []tls.CurveID
	CipherSuites     []uint16
}

// HandshakeTLS dials endpoint and completes one TLS handshake with opt.
// Certificate verification is skipped so the probe can record algorithm
// choice on a name that does not match the certificate. No application data
// is sent.
func HandshakeTLS(ctx context.Context, endpoint string, opt HandshakeOptions) (tls.ConnectionState, error) {
	host, addr, err := splitHostPort(endpoint, "443")
	if err != nil {
		return tls.ConnectionState{}, err
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := withTimeout(ctx, timeout)
	defer cancel()
	return handshakeTLSConfig(ctx, addr, host, timeout, opt)
}

func handshakeTLS(ctx context.Context, addr, serverName string, timeout time.Duration) (tls.ConnectionState, error) {
	return handshakeTLSConfig(ctx, addr, serverName, timeout, HandshakeOptions{})
}

func handshakeTLSConfig(ctx context.Context, addr, serverName string, timeout time.Duration, opt HandshakeOptions) (tls.ConnectionState, error) {
	minVersion := opt.MinVersion
	if minVersion == 0 {
		minVersion = tls.VersionTLS12
	}
	d := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			MinVersion:         minVersion,
			MaxVersion:         opt.MaxVersion,
			ServerName:         serverName,
			InsecureSkipVerify: true,
			CurvePreferences:   opt.CurvePreferences,
			CipherSuites:       opt.CipherSuites,
		},
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return tls.ConnectionState{}, err
	}
	defer conn.Close()
	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return tls.ConnectionState{}, fmt.Errorf("not a TLS connection")
	}
	return tlsConn.ConnectionState(), nil
}

func fillTLS(asset *Asset, state tls.ConnectionState) {
	asset.Version = tlsVersionName(state.Version)
	asset.Cipher = tls.CipherSuiteName(state.CipherSuite)
	asset.Group = state.CurveID.String()
	asset.Classification = classifyTLSGroup(asset.Group)
	asset.Name = asset.Protocol + " " + asset.Location
	asset.Algorithms = []string{asset.Version, asset.Cipher, asset.Group}
	if len(state.PeerCertificates) > 0 {
		meta := certMeta(state.PeerCertificates[0])
		asset.Certificate = &meta
		asset.Properties = prop(asset.Properties, "peerSignatureAlgorithm", meta.SignatureAlgorithm)
		asset.Properties = prop(asset.Properties, "peerKeyAlgorithm", meta.KeyAlgorithm)
	}
	asset.Properties = prop(asset.Properties, "negotiatedGroup", asset.Group)
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS1.3"
	case tls.VersionTLS12:
		return "TLS1.2"
	case tls.VersionTLS11:
		return "TLS1.1"
	case tls.VersionTLS10:
		return "TLS1.0"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
