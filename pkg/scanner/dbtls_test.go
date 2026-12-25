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
	"encoding/json"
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

func TestProbeDBTLSKeepsPasswordOutOfAsset(t *testing.T) {
	cases := map[string]string{
		"unsupported scheme":        "postgresql+psycopg2://app:S3cretPw@db.example/app",
		"invalid escape":            "postgres://app:S3cretPw%zz@db.example/app",
		"missing scheme":            "app:S3cretPw@db.example/app",
		"invalid port":              "postgres://app:S3cret/Pw@db.example/app",
		"slash in password":         "postgres://app:4321/S3cretPw@db.example/app",
		"question mark in password": "postgres://app:4321?S3cretPw@db.example/app",
		"hash in password":          "postgres://app:4321#S3cretPw@db.example/app",
		"missing host":              "postgres://app:S3cretPw@/app",
		"control character":         "mysql://app:S3cretPw\x7f@db.example/app",
		"leading space and typo":    " postgress://app:S3cretPw@db.example/app",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			asset := ProbeDBTLS(context.Background(), raw, time.Second)
			if asset.Error == "" {
				t.Fatal("expected an error")
			}
			if asset.Name != unparsedDBTarget || asset.Location != unparsedDBTarget {
				t.Fatalf("name %q, location %q", asset.Name, asset.Location)
			}
			out, err := json.Marshal(asset)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"S3cret", "4321"} {
				if strings.Contains(string(out), secret) {
					t.Fatalf("asset contains part of the password: %s", out)
				}
			}
		})
	}
}

func TestParseDBURLAcceptsEncodedPasswordAndQuery(t *testing.T) {
	for _, raw := range []string{
		"postgres://app:S3cret%2FPw%40x@db.example/app",
		"postgresql://db.example/app?user=app@corp&sslmode=require",
		"postgres://db.example",
	} {
		engine, host, addr, err := parseDBURL(raw)
		if err != nil || engine != "postgres" || host != "db.example" || addr != "db.example:5432" {
			t.Fatalf("%s: engine %q, host %q, addr %q, err %v", raw, engine, host, addr, err)
		}
	}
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
