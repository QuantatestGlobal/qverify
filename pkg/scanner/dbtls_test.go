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
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbePostgresTLS(t *testing.T) {
	cert, _, _ := testTLSCert(t)
	ln := listenTCP(t)
	go servePostgresTLS(ln, cert)
	asset := ProbeDBTLS(context.Background(), "postgres://"+ln.Addr().String()+"/inventory", 4*time.Second)
	if asset.Error != "" {
		t.Fatalf("postgres tls: %s", asset.Error)
	}
	assertDBTLS(t, asset, "postgres")
}

func TestProbeMySQLTLS(t *testing.T) {
	cert, _, _ := testTLSCert(t)
	ln := listenTCP(t)
	go serveMySQLTLS(ln, cert)
	asset := ProbeDBTLS(context.Background(), "mysql://"+ln.Addr().String()+"/inventory", 4*time.Second)
	if asset.Error != "" {
		t.Fatalf("mysql tls: %s", asset.Error)
	}
	assertDBTLS(t, asset, "mysql")
}

func TestProbeTLSLoopback(t *testing.T) {
	cert, _, _ := testTLSCert(t)
	ln := listenTCP(t)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		_ = tlsConn.Handshake()
	}()
	asset := ProbeTLS(context.Background(), ln.Addr().String(), 4*time.Second)
	if asset.Error != "" {
		t.Fatalf("tls: %s", asset.Error)
	}
	if asset.Version == "" || asset.Cipher == "" || asset.Certificate == nil {
		t.Fatalf("incomplete tls asset: %+v", asset)
	}
}

func assertDBTLS(t *testing.T, asset Asset, engine string) {
	t.Helper()
	if asset.Kind != "db-tls" {
		t.Fatalf("kind = %s", asset.Kind)
	}
	if asset.Properties["engine"] != engine {
		t.Fatalf("engine = %s", asset.Properties["engine"])
	}
	if asset.Version == "" || asset.Cipher == "" {
		t.Fatalf("missing tls fields: %+v", asset)
	}
	if asset.Certificate == nil || asset.Certificate.Issuer == "" || asset.Certificate.NotAfter == "" {
		t.Fatalf("missing cert metadata: %+v", asset.Certificate)
	}
	if asset.Certificate.KeyAlgorithm == "" || asset.Certificate.SignatureAlgorithm == "" {
		t.Fatalf("missing key metadata: %+v", asset.Certificate)
	}
	if asset.Group == "" {
		t.Fatal("missing negotiated group")
	}
	if !strings.Contains(asset.Certificate.Subject, "quantatest-loopback") {
		t.Fatalf("subject = %s", asset.Certificate.Subject)
	}
}

func servePostgresTLS(ln net.Listener, cert tls.Certificate) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := ReadPostgresSSLRequest(conn); err != nil {
		return
	}
	if err := WritePostgresSSLAccept(conn); err != nil {
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	_ = tlsConn.Handshake()
}

func serveMySQLTLS(ln net.Listener, cert tls.Certificate) {
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(4 * time.Second))
	if err := WriteMySQLGreeting(conn); err != nil {
		return
	}
	if err := ReadMySQLSSLRequest(conn); err != nil {
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	_ = tlsConn.Handshake()
}
