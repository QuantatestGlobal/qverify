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
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

const (
	sshClientBanner = "SSH-2.0-QuantatestDiscovery"
	sshMaxPacket    = 256 << 10
	sshMsgKexInit   = 20
)

// ProbeSSH connects to an SSH endpoint, reads the server identification
// string, and parses SSH_MSG_KEXINIT. The probe does not authenticate and
// does not finish key exchange.
func ProbeSSH(ctx context.Context, endpoint string, timeout time.Duration) Asset {
	asset := Asset{Kind: "ssh", Protocol: "ssh", Location: unparsedEndpoint, Name: unparsedEndpoint}
	_, addr, err := splitHostPort(endpoint, "22")
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	asset.Location = addr
	asset.Name = endpointName(endpoint)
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

	if _, err := fmt.Fprintf(conn, "%s\r\n", sshClientBanner); err != nil {
		asset.Error = err.Error()
		return asset
	}
	br := bufio.NewReader(conn)
	banner, err := sshReadIdent(br)
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	kexInit, err := sshBuildKexInit()
	if err != nil {
		asset.Error = err.Error()
		return asset
	}
	if err := sshWritePacket(conn, kexInit); err != nil {
		asset.Error = err.Error()
		return asset
	}

	var payload []byte
	for i := 0; i < 8; i++ {
		pkt, err := sshReadPacket(br)
		if err != nil {
			asset.Error = err.Error()
			return asset
		}
		if len(pkt) > 0 && pkt[0] == sshMsgKexInit {
			payload = pkt
			break
		}
	}
	if payload == nil {
		asset.Error = "ssh key-exchange init not received"
		return asset
	}
	kex, hostKey, ciphers, macs, err := sshParseKexInit(payload)
	if err != nil {
		asset.Error = err.Error()
		return asset
	}

	asset.Name = "ssh " + addr
	asset.Version = banner
	asset.Algorithms = append(append([]string{}, kex...), hostKey...)
	asset.Algorithms = append(asset.Algorithms, ciphers...)
	asset.Classification = classifyKEX(kex)
	asset.Group = firstHybridOrFirst(kex)
	asset.Cipher = firstOrEmpty(ciphers)
	asset.Properties = prop(asset.Properties, "banner", banner)
	asset.Properties = prop(asset.Properties, "kex", join(kex))
	asset.Properties = prop(asset.Properties, "hostKey", join(hostKey))
	asset.Properties = prop(asset.Properties, "ciphers", join(ciphers))
	asset.Properties = prop(asset.Properties, "macs", join(macs))
	return asset
}

func firstHybridOrFirst(names []string) string {
	for _, n := range names {
		if isHybridKEX(n) {
			return n
		}
	}
	return firstOrEmpty(names)
}

func firstOrEmpty(names []string) string {
	if len(names) == 0 {
		return ""
	}
	return names[0]
}

func sshReadIdent(r *bufio.Reader) (string, error) {
	for i := 0; i < 32; i++ {
		line, err := r.ReadString('\n')
		if len(line) > 4096 {
			return "", errors.New("ssh identification line is too long")
		}
		if strings.IndexByte(line, 0) >= 0 {
			return "", errors.New("ssh identification is not text")
		}
		trim := strings.TrimRight(line, "\r\n")
		if strings.HasPrefix(trim, "SSH-") {
			return trim, nil
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("ssh identification string not found")
}

func sshWritePacket(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > sshMaxPacket {
		return errors.New("ssh payload length")
	}
	pad := 8 - ((len(payload) + 1) % 8)
	if pad < 4 {
		pad += 8
	}
	pktLen := 1 + len(payload) + pad
	buf := make([]byte, 4+pktLen)
	binary.BigEndian.PutUint32(buf[:4], uint32(pktLen))
	buf[4] = byte(pad)
	copy(buf[5:], payload)
	_, err := w.Write(buf)
	return err
}

func sshReadPacket(r io.Reader) ([]byte, error) {
	var lenb [4]byte
	if _, err := io.ReadFull(r, lenb[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(lenb[:])
	if n < 8 || n > sshMaxPacket {
		return nil, errors.New("ssh packet length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	pad := int(buf[0])
	if pad < 4 || pad > len(buf)-1 {
		return nil, errors.New("ssh padding")
	}
	return buf[1 : len(buf)-pad], nil
}

func sshBuildKexInit() ([]byte, error) {
	var b []byte
	b = append(b, sshMsgKexInit)
	cookie := make([]byte, 16)
	if _, err := rand.Read(cookie); err != nil {
		return nil, err
	}
	b = append(b, cookie...)
	lists := [][]string{
		{
			"mlkem768x25519-sha256",
			"sntrup761x25519-sha512",
			"sntrup761x25519-sha512@openssh.com",
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"diffie-hellman-group16-sha512",
			"diffie-hellman-group14-sha256",
		},
		{"ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-rsa"},
		{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes128-ctr"},
		{"aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "aes256-ctr", "aes128-ctr"},
		{"hmac-sha2-256", "hmac-sha2-512"},
		{"hmac-sha2-256", "hmac-sha2-512"},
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

func sshParseKexInit(payload []byte) (kex, hostKey, ciphers, macs []string, err error) {
	if len(payload) < 17 || payload[0] != sshMsgKexInit {
		return nil, nil, nil, nil, errors.New("not an ssh key-exchange init")
	}
	rest := payload[17:]
	var lists [10][]string
	for i := 0; i < 10; i++ {
		lists[i], rest, err = sshReadNameList(rest)
		if err != nil {
			return nil, nil, nil, nil, err
		}
	}
	return lists[0], lists[1], lists[2], lists[4], nil
}

func sshAppendNameList(dst []byte, names []string) []byte {
	s := strings.Join(names, ",")
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(s)))
	dst = append(dst, n[:]...)
	return append(dst, s...)
}

func sshReadNameList(b []byte) ([]string, []byte, error) {
	s, rest, err := sshReadString(b)
	if err != nil {
		return nil, nil, err
	}
	if len(s) == 0 {
		return nil, rest, nil
	}
	return strings.Split(string(s), ","), rest, nil
}

func sshReadString(b []byte) (s, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, io.ErrUnexpectedEOF
	}
	n32 := binary.BigEndian.Uint32(b[:4])
	if n32 > 1<<20 {
		return nil, nil, fmt.Errorf("ssh string length %d", n32)
	}
	n := int(n32)
	if len(b) < 4+n {
		return nil, nil, io.ErrUnexpectedEOF
	}
	return b[4 : 4+n], b[4+n:], nil
}
