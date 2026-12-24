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
	"bufio"
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestProbeSSHHybridKexInit(t *testing.T) {
	ln := listenTCP(t)
	go serveSSH(t, ln, []string{
		"mlkem768x25519-sha256",
		"sntrup761x25519-sha512",
		"curve25519-sha256",
		"diffie-hellman-group14-sha256",
	}, []string{"ssh-ed25519", "rsa-sha2-256", "ssh-rsa"})

	asset := ProbeSSH(context.Background(), ln.Addr().String(), 3*time.Second)
	if asset.Error != "" {
		t.Fatalf("ssh probe: %s", asset.Error)
	}
	if !strings.HasPrefix(asset.Version, "SSH-2.0-") {
		t.Fatalf("banner = %q", asset.Version)
	}
	if asset.Classification != ClassHybrid {
		t.Fatalf("classification = %s kex=%s", asset.Classification, asset.Properties["kex"])
	}
	if !strings.Contains(asset.Properties["kex"], "mlkem768x25519-sha256") {
		t.Fatalf("kex = %s", asset.Properties["kex"])
	}
	if !strings.Contains(asset.Properties["hostKey"], "ssh-ed25519") {
		t.Fatalf("hostKey = %s", asset.Properties["hostKey"])
	}
	if asset.Properties["ciphers"] == "" {
		t.Fatal("missing ciphers")
	}
}

func TestProbeSSHClassicalOnly(t *testing.T) {
	ln := listenTCP(t)
	go serveSSH(t, ln, []string{"curve25519-sha256", "diffie-hellman-group14-sha256"}, []string{"ssh-ed25519"})
	asset := ProbeSSH(context.Background(), ln.Addr().String(), 3*time.Second)
	if asset.Error != "" {
		t.Fatalf("ssh probe: %s", asset.Error)
	}
	if asset.Classification != ClassClassical {
		t.Fatalf("classification = %s", asset.Classification)
	}
}

func serveSSH(t *testing.T, ln net.Listener, kex, host []string) {
	t.Helper()
	conn, err := ln.Accept()
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)
	if _, err := sshReadIdent(br); err != nil {
		return
	}
	if _, err := conn.Write([]byte("SSH-2.0-QuantatestLoopback\r\n")); err != nil {
		return
	}
	payload, err := sshServerKexInit(kex, host)
	if err != nil {
		return
	}
	_ = sshWritePacket(conn, payload)
	_, _ = sshReadPacket(br)
}

func sshServerKexInit(kex, host []string) ([]byte, error) {
	var b []byte
	b = append(b, sshMsgKexInit)
	b = append(b, make([]byte, 16)...)
	lists := [][]string{
		kex,
		host,
		{"aes256-ctr", "aes128-ctr"},
		{"aes256-ctr", "aes128-ctr"},
		{"hmac-sha2-256"},
		{"hmac-sha2-256"},
		{"none"},
		{"none"},
		nil,
		nil,
	}
	for _, list := range lists {
		b = sshAppendNameList(b, list)
	}
	b = append(b, 0)
	b = append(b, 0, 0, 0, 0)
	return b, nil
}
