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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

const (
	pgSSLRequestCode      = 80877103
	mysqlClientSSL        = 0x00000800
	mysqlClientProto      = 0x00000200
	mysqlClientSecure     = 0x00008000
	mysqlClientPluginAuth = 0x00080000

	// unparsedDBTarget stands in for a database URL that was not accepted.
	unparsedDBTarget = "database URL not accepted"
)

// ProbeDBTLS upgrades a PostgreSQL or MySQL connection to TLS and records
// the negotiated version, cipher suite, key-exchange group, and certificate
// metadata. The URL scheme selects the engine: postgres:// or mysql://.
func ProbeDBTLS(ctx context.Context, rawURL string, timeout time.Duration) Asset {
	// The URL can hold a password, so it is never copied into the asset.
	asset := Asset{Kind: "db-tls", Location: unparsedDBTarget, Name: unparsedDBTarget}
	engine, host, addr, err := parseDBURL(rawURL)
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	asset.Protocol = engine + "-tls"
	asset.Location = addr
	asset.Name = engine + " " + addr
	ctx, cancel := withTimeout(ctx, timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	switch engine {
	case "postgres":
		err = postgresSSLRequest(conn)
	case "mysql":
		err = mysqlSSLRequest(conn)
	default:
		err = fmt.Errorf("unsupported database engine %q", engine)
	}
	if err != nil {
		asset.Error = err.Error()
		return asset
	}

	tlsConn := tls.Client(conn, &tls.Config{
		MinVersion:         tls.VersionTLS12,
		ServerName:         host,
		InsecureSkipVerify: true,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		asset.Error = err.Error()
		return asset
	}
	fillTLS(&asset, tlsConn.ConnectionState())
	asset.Kind = "db-tls"
	asset.Protocol = engine + "-tls"
	asset.Name = engine + " " + addr
	asset.Properties = prop(asset.Properties, "engine", engine)
	return asset
}

func parseDBURL(raw string) (engine, host, addr string, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", errors.New("empty database URL")
	}
	if !strings.Contains(s, "://") {
		return "", "", "", fmt.Errorf("database URL must use postgres:// or mysql://")
	}
	u, err := url.Parse(s)
	if err != nil {
		// The parser's error text can quote the URL, including the password.
		return "", "", "", errors.New("database URL could not be parsed; percent-encode special characters in the password")
	}
	firstKey, _, _ := strings.Cut(u.RawQuery, "=")
	if u.User == nil && strings.Contains(u.Path+u.Fragment+firstKey, "@") {
		// An unescaped "/", "?" or "#" in the password ends the authority early,
		// so the user name and part of the password would be read as host and port.
		return "", "", "", errors.New("database URL has an unescaped character before the host; percent-encode special characters in the password")
	}
	switch strings.ToLower(u.Scheme) {
	case "postgres", "postgresql":
		engine = "postgres"
	case "mysql":
		engine = "mysql"
	default:
		return "", "", "", fmt.Errorf("unsupported database scheme %q", u.Scheme)
	}
	host = u.Hostname()
	if host == "" {
		return "", "", "", errors.New("database URL missing host")
	}
	port := u.Port()
	if port == "" {
		if engine == "postgres" {
			port = "5432"
		} else {
			port = "3306"
		}
	}
	return engine, host, net.JoinHostPort(host, port), nil
}

func postgresSSLRequest(conn net.Conn) error {
	var req [8]byte
	binary.BigEndian.PutUint32(req[0:4], 8)
	binary.BigEndian.PutUint32(req[4:8], pgSSLRequestCode)
	if _, err := conn.Write(req[:]); err != nil {
		return err
	}
	var resp [1]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	switch resp[0] {
	case 'S':
		return nil
	case 'N':
		return errors.New("postgresql refused TLS")
	default:
		return fmt.Errorf("postgresql SSLRequest reply %q", resp[0])
	}
}

func mysqlSSLRequest(conn net.Conn) error {
	greeting, seq, caps, err := readMySQLGreeting(conn)
	if err != nil {
		return err
	}
	_ = greeting
	if caps&mysqlClientSSL == 0 {
		return errors.New("mysql greeting did not advertise CLIENT_SSL")
	}
	payload := make([]byte, 32)
	flags := uint32(mysqlClientSSL | mysqlClientProto | mysqlClientSecure | mysqlClientPluginAuth)
	binary.LittleEndian.PutUint32(payload[0:4], flags)
	binary.LittleEndian.PutUint32(payload[4:8], 16<<20)
	payload[8] = 45 // utf8mb4
	pkt := make([]byte, 4+len(payload))
	pkt[0] = byte(len(payload))
	pkt[1] = byte(len(payload) >> 8)
	pkt[2] = byte(len(payload) >> 16)
	pkt[3] = seq + 1
	copy(pkt[4:], payload)
	_, err = conn.Write(pkt)
	return err
}

func readMySQLGreeting(conn net.Conn) (payload []byte, seq byte, caps uint32, err error) {
	var hdr [4]byte
	if _, err = io.ReadFull(conn, hdr[:]); err != nil {
		return nil, 0, 0, err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	seq = hdr[3]
	if n < 1 || n > 1<<20 {
		return nil, 0, 0, errors.New("mysql greeting length")
	}
	payload = make([]byte, n)
	if _, err = io.ReadFull(conn, payload); err != nil {
		return nil, 0, 0, err
	}
	if payload[0] == 0xff {
		return nil, 0, 0, errors.New("mysql greeting error packet")
	}
	if payload[0] != 10 {
		return nil, 0, 0, fmt.Errorf("mysql protocol version %d", payload[0])
	}
	rest := payload[1:]
	// server version
	i := indexByte(rest, 0)
	if i < 0 || len(rest) < i+1+4+8+1+2 {
		return nil, 0, 0, errors.New("mysql greeting truncated")
	}
	rest = rest[i+1:]
	rest = rest[4:] // connection id
	rest = rest[8:] // auth-plugin-data-part-1
	rest = rest[1:] // filler
	caps = uint32(binary.LittleEndian.Uint16(rest[:2]))
	rest = rest[2:]
	if len(rest) >= 1+2+2 {
		caps |= uint32(binary.LittleEndian.Uint16(rest[3:5])) << 16
	}
	return payload, seq, caps, nil
}

func indexByte(b []byte, c byte) int {
	for i, v := range b {
		if v == c {
			return i
		}
	}
	return -1
}

// WritePostgresSSLAccept writes the PostgreSQL 'S' reply used by tests.
func WritePostgresSSLAccept(w io.Writer) error {
	_, err := w.Write([]byte{'S'})
	return err
}

// ReadPostgresSSLRequest reads the 8-byte PostgreSQL SSLRequest.
func ReadPostgresSSLRequest(r io.Reader) error {
	var req [8]byte
	if _, err := io.ReadFull(r, req[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(req[0:4]) != 8 || binary.BigEndian.Uint32(req[4:8]) != pgSSLRequestCode {
		return errors.New("not a postgresql SSLRequest")
	}
	return nil
}

// WriteMySQLGreeting writes a protocol-10 greeting that advertises CLIENT_SSL.
func WriteMySQLGreeting(w io.Writer) error {
	payload := make([]byte, 0, 64)
	payload = append(payload, 10)
	payload = append(payload, []byte("5.7.0-quantatest")...)
	payload = append(payload, 0)
	payload = append(payload, 1, 0, 0, 0)            // connection id
	payload = append(payload, []byte("12345678")...) // auth data part 1
	payload = append(payload, 0)                     // filler
	caps := uint32(mysqlClientSSL | mysqlClientProto | mysqlClientSecure | mysqlClientPluginAuth | 0x00000200)
	var lo [2]byte
	binary.LittleEndian.PutUint16(lo[:], uint16(caps))
	payload = append(payload, lo[:]...)
	payload = append(payload, 45) // charset
	payload = append(payload, 2, 0)
	var hi [2]byte
	binary.LittleEndian.PutUint16(hi[:], uint16(caps>>16))
	payload = append(payload, hi[:]...)
	payload = append(payload, 21) // auth plugin data length
	payload = append(payload, make([]byte, 10)...)
	payload = append(payload, []byte("123456789012")...)
	payload = append(payload, 0)
	payload = append(payload, []byte("mysql_native_password")...)
	payload = append(payload, 0)
	hdr := []byte{byte(len(payload)), byte(len(payload) >> 8), byte(len(payload) >> 16), 0}
	_, err := w.Write(append(hdr, payload...))
	return err
}

// ReadMySQLSSLRequest reads the client's SSL request packet.
func ReadMySQLSSLRequest(r io.Reader) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(hdr[0]) | int(hdr[1])<<8 | int(hdr[2])<<16
	if n < 32 || n > 1024 {
		return errors.New("mysql SSL request length")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return err
	}
	flags := binary.LittleEndian.Uint32(payload[0:4])
	if flags&mysqlClientSSL == 0 {
		return errors.New("mysql SSL request missing CLIENT_SSL")
	}
	return nil
}
