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
	"archive/zip"
	"crypto/x509"
	"debug/pe"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const maxArtifactBytes = 8 << 20

// ScanPath walks dir and records certificate, code-signing, and crypto
// configuration metadata. Private key material is detected by PEM type or
// file role and is never copied into an asset.
func ScanPath(dir string) ([]Asset, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return scanFile(dir)
	}
	var out []Asset
	err = filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		assets, err := scanFile(path)
		if err != nil {
			out = append(out, Asset{Kind: "artifact", Name: filepath.Base(path), Location: path, Error: err.Error()})
			return nil
		}
		out = append(out, assets...)
		return nil
	})
	return out, err
}

func scanFile(path string) ([]Asset, error) {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(path))

	switch {
	case isPrivateKeyName(base, ext):
		return skipPrivateKeyFile(path)
	case ext == ".pem" || ext == ".crt" || ext == ".cer" || ext == ".der" || ext == ".cert":
		return scanCertFile(path)
	case ext == ".p7b" || ext == ".p7c" || ext == ".p7s" || ext == ".spc":
		return scanPKCS7File(path, "pkcs7")
	case ext == ".jar" || ext == ".war":
		return scanJAR(path)
	case ext == ".exe" || ext == ".dll" || ext == ".sys":
		return scanAuthenticode(path)
	case ext == ".sig" || strings.HasSuffix(base, ".sigstore") || base == "cosign.bundle" || strings.HasSuffix(base, ".bundle"):
		return scanCosign(path)
	case base == "nginx.conf" || strings.HasSuffix(base, ".nginx.conf"):
		return scanConfig(path, "nginx")
	case base == "dockerfile" || strings.HasPrefix(base, "dockerfile."):
		return scanConfig(path, "dockerfile")
	case base == "values.yaml" || base == "values.yml":
		return scanConfig(path, "helm-values")
	case base == "go.mod":
		return scanConfig(path, "gomod")
	default:
		return nil, nil
	}
}

func isPrivateKeyName(base, ext string) bool {
	if ext == ".key" {
		return true
	}
	return strings.Contains(base, "private") && (ext == ".pem" || ext == ".key")
}

func skipPrivateKeyFile(path string) ([]Asset, error) {
	raw, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	certs, sawPrivate := publicCertsSkippingKeys(raw)
	assets := certAssets(path, certs)
	if sawPrivate || len(certs) == 0 {
		assets = append(assets, Asset{
			Kind:     "private-key-skipped",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"note": "private key file skipped; key bytes were not copied into the inventory",
			},
		})
	}
	return assets, nil
}

func scanCertFile(path string) ([]Asset, error) {
	raw, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	certs, sawPrivate := publicCertsSkippingKeys(raw)
	assets := certAssets(path, certs)
	if sawPrivate {
		assets = append(assets, Asset{
			Kind:     "private-key-skipped",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"note": "private key PEM block skipped; key bytes were not copied into the inventory",
			},
		})
	}
	if len(assets) == 0 {
		return []Asset{{
			Kind:     "certificate",
			Name:     filepath.Base(path),
			Location: path,
			Error:    "no public certificate found",
		}}, nil
	}
	return assets, nil
}

func publicCertsSkippingKeys(raw []byte) ([]*x509.Certificate, bool) {
	rest := raw
	sawPEM := false
	sawPrivate := false
	var out []*x509.Certificate
	for {
		block, next := pem.Decode(rest)
		if block == nil {
			break
		}
		sawPEM = true
		if isPrivatePEMType(block.Type) {
			sawPrivate = true
			wipe(block.Bytes)
			rest = next
			continue
		}
		if block.Type == "CERTIFICATE" || block.Type == "TRUSTED CERTIFICATE" {
			if cert, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, cert)
			}
		} else {
			out = append(out, extractCertsFromDER(block.Bytes)...)
		}
		rest = next
	}
	if sawPEM {
		return out, sawPrivate
	}
	if cert, err := x509.ParseCertificate(raw); err == nil {
		return []*x509.Certificate{cert}, false
	}
	return extractCertsFromDER(raw), false
}

func scanPKCS7File(path, kind string) ([]Asset, error) {
	raw, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	certs, sawPrivate := publicCertsSkippingKeys(raw)
	if sawPrivate {
		return skipPrivateKeyFile(path)
	}
	assets := certAssets(path, certs)
	for i := range assets {
		assets[i].Kind = "codesign"
		assets[i].Properties = prop(assets[i].Properties, "container", kind)
	}
	if len(assets) == 0 {
		assets = append(assets, Asset{
			Kind:     "codesign",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"container": kind,
				"note":      "no public certificate extracted",
			},
		})
	}
	return assets, nil
}

func scanJAR(path string) ([]Asset, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	var out []Asset
	for _, f := range zr.File {
		name := strings.ToUpper(f.Name)
		if !strings.HasPrefix(name, "META-INF/") {
			continue
		}
		if !(strings.HasSuffix(name, ".RSA") || strings.HasSuffix(name, ".DSA") || strings.HasSuffix(name, ".EC") || strings.HasSuffix(name, ".SF")) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		raw, err := io.ReadAll(io.LimitReader(rc, maxArtifactBytes))
		rc.Close()
		if err != nil {
			continue
		}
		if strings.HasSuffix(name, ".SF") {
			out = append(out, Asset{
				Kind:     "codesign",
				Name:     f.Name,
				Location: path + "!" + f.Name,
				Properties: map[string]string{
					"container": "jar",
					"manifest":  "signature-file",
				},
			})
			continue
		}
		certs, _ := publicCertsSkippingKeys(raw)
		assets := certAssets(path+"!"+f.Name, certs)
		for i := range assets {
			assets[i].Kind = "codesign"
			assets[i].Properties = prop(assets[i].Properties, "container", "jar")
		}
		out = append(out, assets...)
		wipe(raw)
	}
	if len(out) == 0 {
		out = append(out, Asset{
			Kind:     "codesign",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"container": "jar",
				"note":      "no JAR signature metadata found",
			},
		})
	}
	return out, nil
}

func scanAuthenticode(path string) ([]Asset, error) {
	f, err := pe.Open(path)
	if err != nil {
		return nil, nil
	}
	defer f.Close()
	var certTable pe.DataDirectory
	switch opt := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		if len(opt.DataDirectory) > 4 {
			certTable = opt.DataDirectory[4]
		}
	case *pe.OptionalHeader64:
		if len(opt.DataDirectory) > 4 {
			certTable = opt.DataDirectory[4]
		}
	}
	if certTable.VirtualAddress == 0 || certTable.Size < 8 {
		return nil, nil
	}
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	if _, err := fh.Seek(int64(certTable.VirtualAddress), io.SeekStart); err != nil {
		return nil, err
	}
	blob := make([]byte, certTable.Size)
	if _, err := io.ReadFull(fh, blob); err != nil {
		return nil, err
	}
	defer wipe(blob)
	certs := extractCertsFromDER(blob[8:])
	assets := certAssets(path, certs)
	for i := range assets {
		assets[i].Kind = "codesign"
		assets[i].Properties = prop(assets[i].Properties, "container", "authenticode")
	}
	return assets, nil
}

func scanCosign(path string) ([]Asset, error) {
	raw, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	certs, sawPrivate := publicCertsSkippingKeys(raw)
	if sawPrivate {
		return skipPrivateKeyFile(path)
	}
	if len(certs) == 0 {
		certs = certsFromJSON(raw)
	}
	if len(certs) == 0 {
		return []Asset{{
			Kind:     "codesign",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"container": "cosign",
				"note":      "signature metadata present; no public certificate extracted",
			},
		}}, nil
	}
	assets := certAssets(path, certs)
	for i := range assets {
		assets[i].Kind = "codesign"
		assets[i].Properties = prop(assets[i].Properties, "container", "cosign")
	}
	return assets, nil
}

func certsFromJSON(raw []byte) []*x509.Certificate {
	var doc any
	if json.Unmarshal(raw, &doc) != nil {
		return nil
	}
	var out []*x509.Certificate
	walkJSONStrings(doc, func(s string) {
		if strings.Contains(strings.ToUpper(s), "PRIVATE KEY") {
			return
		}
		if strings.Contains(s, "BEGIN CERTIFICATE") {
			certs, _ := publicCertsSkippingKeys([]byte(s))
			out = append(out, certs...)
			return
		}
		if der, err := base64.StdEncoding.DecodeString(s); err == nil && len(der) > 32 {
			if cert, err := x509.ParseCertificate(der); err == nil {
				out = append(out, cert)
			}
		}
	})
	return out
}

func walkJSONStrings(v any, fn func(string)) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "private") {
				continue
			}
			walkJSONStrings(child, fn)
		}
	case []any:
		for _, child := range t {
			walkJSONStrings(child, fn)
		}
	case string:
		fn(t)
	}
}

func scanConfig(path, kind string) ([]Asset, error) {
	raw, err := readCapped(path)
	if err != nil {
		return nil, err
	}
	defer wipe(raw)
	if _, sawPrivate := publicCertsSkippingKeys(raw); sawPrivate {
		return []Asset{{
			Kind:     "config",
			Name:     filepath.Base(path),
			Location: path,
			Properties: map[string]string{
				"kind": kind,
				"note": "file contains a private-key PEM header; key bytes were not inventoried",
			},
		}}, nil
	}
	refs := cryptoConfigRefs(kind, string(raw))
	if len(refs) == 0 {
		return nil, nil
	}
	return []Asset{{
		Kind:       "config",
		Name:       filepath.Base(path),
		Location:   path,
		Algorithms: refs,
		Properties: map[string]string{
			"kind": kind,
			"refs": join(refs),
		},
	}}, nil
}

func cryptoConfigRefs(kind, text string) []string {
	var keys []string
	switch kind {
	case "nginx":
		keys = []string{"ssl_protocols", "ssl_ciphers", "ssl_ecdh_curve", "ssl_prefer_server_ciphers", "ssl_certificate", "ssl_conf_command", "ssl_certificate_key"}
	case "dockerfile":
		keys = []string{"openssl", "libssl", "tls", "ssl_ciphers", "ml-kem", "mlkem", "x25519"}
	case "helm-values":
		keys = []string{"tls", "cipher", "certificate", "secretname", "ssl", "curve", "mlkem", "kem"}
	case "gomod":
		keys = []string{"golang.org/x/crypto", "filippo.io/", "github.com/cloudflare/circl"}
	}
	var refs []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		ll := strings.ToLower(trim)
		if strings.Contains(ll, "private key") || strings.Contains(ll, "begin private") {
			continue
		}
		for _, k := range keys {
			if strings.Contains(ll, k) {
				token := configToken(trim)
				if token == "" || seen[token] {
					continue
				}
				seen[token] = true
				refs = append(refs, token)
			}
		}
	}
	return refs
}

func configToken(line string) string {
	line = strings.TrimSpace(line)
	if len(line) > 200 {
		line = line[:200]
	}
	if strings.Contains(strings.ToUpper(line), "BEGIN ") {
		return ""
	}
	return line
}

func certAssets(path string, certs []*x509.Certificate) []Asset {
	var out []Asset
	for i, c := range certs {
		meta := certMeta(c)
		name := meta.Subject
		if name == "" {
			name = filepath.Base(path)
		}
		class := ClassClassical
		sig := strings.ToUpper(meta.SignatureAlgorithm + " " + meta.KeyAlgorithm)
		if strings.Contains(sig, "ML-DSA") || strings.Contains(sig, "SLH-DSA") {
			class = ClassHybrid
		}
		out = append(out, Asset{
			Kind:           "certificate",
			Name:           name,
			Location:       path,
			Certificate:    &meta,
			Classification: class,
			Algorithms:     []string{meta.KeyAlgorithm, meta.SignatureAlgorithm},
			Properties: map[string]string{
				"index":              itoa(i),
				"issuer":             meta.Issuer,
				"notAfter":           meta.NotAfter,
				"keyAlgorithm":       meta.KeyAlgorithm,
				"keySize":            itoa(meta.KeySize),
				"signatureAlgorithm": meta.SignatureAlgorithm,
			},
		})
	}
	return out
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, maxArtifactBytes))
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
