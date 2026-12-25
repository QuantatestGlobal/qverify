// Copyright (c) 2026 Quantatest Global Inc.
// SPDX-License-Identifier: Apache-2.0

package scanner

import (
	"archive/zip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"debug/pe"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func covWrite(t *testing.T, dir, name string, raw []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func covCert(t *testing.T, pub any, sign any, cn string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, sign)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestScanPathArtifactVariants(t *testing.T) {
	dir := t.TempDir()
	_, certPEM, keyPEM := testTLSCert(t)
	block, _ := pem.Decode(certPEM)
	der := block.Bytes

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaDER := covCert(t, &rsaKey.PublicKey, rsaKey, "rsa-cert")
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER := covCert(t, edPub, edPriv, "ed25519-cert")

	covWrite(t, dir, "rsa.der", rsaDER)
	covWrite(t, dir, "ed.cer", edDER)
	covWrite(t, dir, "single.crt", der)
	covWrite(t, dir, "empty.pem", []byte("nothing here"))
	covWrite(t, dir, "pkcs7.p7b", append([]byte{0x30, 0x82}, der...))
	covWrite(t, dir, "pkcs7-empty.p7c", []byte("no certs"))
	covWrite(t, dir, "pkcs7-key.p7s", keyPEM)
	covWrite(t, dir, "private.pem", keyPEM)
	covWrite(t, dir, "only-key.key", keyPEM)
	covWrite(t, dir, "bundle-private.pem", append(append([]byte{}, certPEM...), keyPEM...))
	covWrite(t, dir, "pkcs7-blob.pem", pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}))
	covWrite(t, dir, "ignored.txt", []byte("plain"))
	covWrite(t, dir, ".git/hidden.crt", certPEM)
	covWrite(t, dir, "node_modules/dep.crt", certPEM)
	covWrite(t, dir, "vendor/v.crt", certPEM)

	// Cosign bundles: PEM cert, JSON with PEM, JSON with base64 DER, JSON with private key, and no cert.
	covWrite(t, dir, "pem.sig", certPEM)
	doc := map[string]any{
		"cert":    string(certPEM),
		"list":    []any{base64.StdEncoding.EncodeToString(rsaDER), 42, map[string]any{"nested": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: edDER}))}},
		"private": string(keyPEM),
		"short":   "abc",
	}
	rawDoc, _ := json.Marshal(doc)
	covWrite(t, dir, "bundle.sigstore", rawDoc)
	covWrite(t, dir, "cosign.bundle", []byte("signature metadata only"))
	covWrite(t, dir, "key.sig", keyPEM)

	// JAR variants.
	writeJAR(t, filepath.Join(dir, "signed.jar"), certPEM)
	unsigned := filepath.Join(dir, "unsigned.war")
	f, err := os.Create(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	w, _ := zw.Create("WEB-INF/web.xml")
	_, _ = w.Write([]byte("<web-app/>"))
	_ = zw.Close()
	_ = f.Close()
	covWrite(t, dir, "broken.jar", []byte("not a zip"))

	// Authenticode containers.
	covWrite(t, dir, "notpe.exe", []byte("MZ not really a pe"))
	covWrite(t, dir, "plain.dll", covPE(t, false, nil, false))
	covWrite(t, dir, "signed.exe", covPE(t, true, der, false))
	covWrite(t, dir, "signed64.dll", covPE(t, true, der, true))

	// Configs.
	covWrite(t, dir, "secret.nginx.conf", keyPEM)
	covWrite(t, dir, "plain.nginx.conf", []byte("# comment\nserver { listen 80; }\n"))
	covWrite(t, dir, "Dockerfile.prod", []byte("FROM alpine\nRUN apk add openssl\n"))

	assets, err := ScanPath(dir)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, a := range assets {
		kinds[a.Kind]++
		if a.Location == "" {
			t.Errorf("asset without location: %+v", a)
		}
	}
	if kinds["certificate"] == 0 || kinds["codesign"] == 0 || kinds["private-key-skipped"] == 0 {
		t.Fatalf("kinds = %v", kinds)
	}
	for _, a := range assets {
		if filepath.Base(filepath.Dir(a.Location)) == ".git" {
			t.Fatalf("scanned .git: %+v", a)
		}
	}

	single, err := ScanPath(filepath.Join(dir, "rsa.der"))
	if err != nil || len(single) != 1 || single[0].Certificate == nil || single[0].Certificate.KeyAlgorithm != "RSA" {
		t.Fatalf("single file scan = %+v err=%v", single, err)
	}
	if _, err := ScanPath(filepath.Join(dir, "does-not-exist")); err == nil {
		t.Fatal("missing path scanned")
	}
	if _, err := scanFile(filepath.Join(dir, "missing.crt")); err == nil {
		t.Fatal("missing cert file scanned")
	}
}

// covPE builds a minimal PE32 or PE32+ image, optionally with a certificate table.
func covPE(t *testing.T, signed bool, certDER []byte, plus bool) []byte {
	t.Helper()
	const peOff = 0x80
	optSize := 224
	magic := uint16(0x10b)
	ddOff := 96
	if plus {
		optSize = 240
		magic = 0x20b
		ddOff = 112
	}
	hdrEnd := peOff + 24 + optSize
	certOff := hdrEnd
	var certTable []byte
	if signed {
		length := 8 + len(certDER)
		certTable = make([]byte, length)
		binary.LittleEndian.PutUint32(certTable[0:4], uint32(length))
		binary.LittleEndian.PutUint16(certTable[4:6], 0x0200)
		binary.LittleEndian.PutUint16(certTable[6:8], 0x0002)
		copy(certTable[8:], certDER)
	}
	buf := make([]byte, certOff+len(certTable))
	buf[0], buf[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(buf[0x3c:], peOff)
	copy(buf[peOff:], "PE\x00\x00")
	fh := buf[peOff+4:]
	binary.LittleEndian.PutUint16(fh[0:], 0x014c)
	binary.LittleEndian.PutUint16(fh[2:], 0)
	binary.LittleEndian.PutUint16(fh[16:], uint16(optSize))
	binary.LittleEndian.PutUint16(fh[18:], 0x0102)
	opt := buf[peOff+24:]
	binary.LittleEndian.PutUint16(opt[0:], magic)
	binary.LittleEndian.PutUint32(opt[ddOff-4:], 16)
	if signed {
		binary.LittleEndian.PutUint32(opt[ddOff+4*8:], uint32(certOff))
		binary.LittleEndian.PutUint32(opt[ddOff+4*8+4:], uint32(len(certTable)))
		copy(buf[certOff:], certTable)
	}
	if _, err := pe.NewFile(newBytesReaderAt(buf)); err != nil {
		t.Fatalf("generated PE is invalid: %v", err)
	}
	return buf
}

type bytesReaderAt []byte

func newBytesReaderAt(b []byte) bytesReaderAt { return bytesReaderAt(b) }

func (b bytesReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(b)) {
		return 0, os.ErrClosed
	}
	n := copy(p, b[off:])
	return n, nil
}

func TestCertParsingHelpers(t *testing.T) {
	_, certPEM, keyPEM := testTLSCert(t)
	block, _ := pem.Decode(certPEM)
	if got := parsePublicCerts(certPEM); len(got) != 1 {
		t.Fatalf("pem certs = %d", len(got))
	}
	if got := parsePublicCerts(block.Bytes); len(got) != 1 {
		t.Fatalf("der certs = %d", len(got))
	}
	if got := parsePublicCerts(append(append([]byte{}, certPEM...), keyPEM...)); len(got) != 1 {
		t.Fatalf("bundle certs = %d", len(got))
	}
	pkcs7 := pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: block.Bytes})
	if got := parsePublicCerts(pkcs7); len(got) != 1 {
		t.Fatalf("pkcs7 pem certs = %d", len(got))
	}
	if got := parsePublicCerts([]byte("garbage")); len(got) != 0 {
		t.Fatalf("garbage certs = %d", len(got))
	}
	bad := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("bad")})
	if got := parsePublicCerts(bad); len(got) != 0 {
		t.Fatalf("bad pem certs = %d", len(got))
	}
	if got := extractCertsFromDER(append(append([]byte{}, block.Bytes...), block.Bytes...)); len(got) != 1 {
		t.Fatalf("dedupe certs = %d", len(got))
	}
	if meta := certMeta(nil); meta.Subject != "" {
		t.Fatalf("nil cert meta = %+v", meta)
	}
	if min(1, 2) != 1 || min(3, 2) != 2 {
		t.Fatal("min")
	}
	if itoa(0) != "0" || itoa(42) != "42" || itoa(-7) != "-7" {
		t.Fatal("itoa")
	}
	if publicKeyAlgorithm(&x509.Certificate{PublicKeyAlgorithm: x509.DSA}) == "" {
		t.Fatal("algorithm name")
	}
	if publicKeySize(&x509.Certificate{}) != 0 {
		t.Fatal("unknown key size")
	}
}

func TestRunCollectsProbeErrors(t *testing.T) {
	ctx := context.Background()
	assets := Run(ctx, Request{
		TLS:      []string{""},
		SSH:      []string{"bad host"},
		IKEv2:    []string{""},
		DBTLS:    []string{"ftp://example"},
		ScanPath: filepath.Join(t.TempDir(), "missing"),
	})
	if len(assets) != 5 {
		t.Fatalf("assets = %d: %+v", len(assets), assets)
	}
	for _, a := range assets {
		if a.Error == "" {
			t.Errorf("expected error asset: %+v", a)
		}
	}
	dir := t.TempDir()
	_, certPEM, _ := testTLSCert(t)
	covWrite(t, dir, "a.crt", certPEM)
	if got := Run(ctx, Request{ScanPath: dir, Timeout: time.Second}); len(got) == 0 {
		t.Fatal("scan path produced no assets")
	}
	if (Request{}).timeout() <= 0 || (Request{Timeout: time.Second}).timeout() != time.Second {
		t.Fatal("timeout default")
	}

	for _, ep := range []string{"", "a b", ":443", "tls://example.com", "ssh://[::1]:22/x"} {
		_, _, _ = splitHostPort(ep, "443")
	}
	if _, addr, err := splitHostPort("example.com", "443"); err != nil || addr != "example.com:443" {
		t.Fatalf("split = %s %v", addr, err)
	}
	dctx, cancel := context.WithDeadline(ctx, time.Now().Add(10*time.Millisecond))
	defer cancel()
	_, c2 := withTimeout(dctx, time.Hour)
	c2()
	_, c3 := withTimeout(ctx, 0)
	c3()
	if m := prop(nil, "k", ""); m != nil {
		t.Fatal("empty prop stored")
	}
}

func TestHandshakeTLSOptions(t *testing.T) {
	tlsCert, _, _ := testTLSCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{tlsCert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	ctx := context.Background()
	state, err := HandshakeTLS(ctx, ln.Addr().String(), HandshakeOptions{Timeout: 2 * time.Second, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatal(err)
	}
	if state.Version == 0 {
		t.Fatal("no version")
	}
	if _, err := HandshakeTLS(ctx, "", HandshakeOptions{}); err == nil {
		t.Fatal("empty endpoint accepted")
	}
	if _, err := HandshakeTLS(ctx, "127.0.0.1:1", HandshakeOptions{Timeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("closed port handshook")
	}
	for v, want := range map[uint16]string{tls.VersionTLS13: "TLS1.3", tls.VersionTLS12: "TLS1.2", tls.VersionTLS11: "TLS1.1", tls.VersionTLS10: "TLS1.0"} {
		if got := tlsVersionName(v); got != want {
			t.Errorf("tlsVersionName(%x) = %s", v, got)
		}
	}
	if got := tlsVersionName(0x0300); got != "0x0300" {
		t.Errorf("unknown version = %s", got)
	}
	_ = net.IPv4len
}

func TestIKENamesAndKeys(t *testing.T) {
	for _, g := range []uint16{ikeKE_ECP256, ikeKE_ECP384, ikeKE_CURVE25519, ikeKE_MODP2048} {
		pub, err := ikePublicKey(g)
		if err != nil || len(pub) == 0 {
			t.Fatalf("ikePublicKey(%d) = %d bytes, %v", g, len(pub), err)
		}
	}
	if _, err := ikePublicKey(9999); err == nil {
		t.Fatal("unsupported group accepted")
	}
	for _, typ := range []byte{ikeTransformENCR, ikeTransformPRF, ikeTransformINTEG, ikeTransformKE} {
		for _, id := range []uint16{0, 1, 2, 5, 6, 7, 12, 13, 14, 15, 16, 19, 20, 21, 28, 31, 32, 35, 36, 37, 999} {
			if ikeTransformName(typ, id) == "" {
				t.Errorf("empty name for type %d id %d", typ, id)
			}
		}
	}
}

func TestClassifyHelpers(t *testing.T) {
	for _, g := range []string{"X25519MLKEM768", "ml-kem-768", "x25519", "secp256r1", "ffdhe2048", "", "unknown"} {
		_ = classifyKEX([]string{g})
		_ = classifyKEX(nil)
		_ = classifyIKE([]string{g}, nil, false, false)
		_ = classifyIKE(nil, []string{g}, false, false)
		_ = classifyIKE(nil, nil, true, false)
		_ = classifyIKE(nil, nil, false, false)
		_ = isHybridKEX(g)
		_ = classifyTLSGroup(g)
	}
}
