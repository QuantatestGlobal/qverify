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

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	reMD5  = regexp.MustCompile(`(?i)\bMD5\b|MD5_|hashlib\.md5|md5\.New|MessageDigest\.getInstance\(\s*"MD5"|MD5\.Create|EVP_md5`)
	reSHA1 = regexp.MustCompile(`(?i)\bSHA-?1\b|SHA1_|hashlib\.sha1|sha1\.New|MessageDigest\.getInstance\(\s*"SHA-?1"|SHA1\.Create|EVP_sha1`)
	reDES  = regexp.MustCompile(`(?i)\b(?:3DES|TripleDES|DESede|DES)\b|des-ede|des\.NewCipher|DES\.Create|DES_|EVP_des`)
	reRC4  = regexp.MustCompile(`(?i)\b(?:RC4|ARC4|ARCFOUR)\b|rc4\.NewCipher|EVP_rc4`)
	reECB  = regexp.MustCompile(`(?i)\bECB\b|ECB_|/ECB/|CipherMode\.ECB|AES/ECB|MODE_ECB`)

	reRSA   = regexp.MustCompile(`(?i)\bRSA\b|crypto/rsa|RSACryptoServiceProvider|KeyPairGenerator\.getInstance\(\s*"RSA"|EVP_PKEY_RSA|RSA_generate_key`)
	reECDSA = regexp.MustCompile(`(?i)\bECDSA\b|crypto/ecdsa|\bECDsa\b|SHA256withECDSA|EVP_PKEY_EC`)
	reECDH  = regexp.MustCompile(`(?i)ECDH|crypto/ecdh|KeyAgreement\.getInstance\(\s*"ECDH"`)
	reDSA   = regexp.MustCompile(`(?i)(?:^|[^A-Za-z])DSA(?:[^A-Za-z]|$)|crypto/dsa|SHA256withDSA|DSACryptoServiceProvider`)
	reDH    = regexp.MustCompile(`(?i)Diffie-?Hellman|DiffieHellman|\bDH\b|DH_|dhparam|DH\.Create|EVP_PKEY_DH`)

	reTLS10 = regexp.MustCompile(`TLSVersion10|VersionTLS10|TLSv1\.0|TLS1_0|SslProtocols\.Tls\b|ssl_protocols[^;]*TLSv1(?:\s|;|$)|MinProtocol\s*=\s*TLSv1(?:\.0)?\b`)
	reTLS11 = regexp.MustCompile(`TLSVersion11|VersionTLS11|TLSv1\.1|TLS1_1|SslProtocols\.Tls11|\bTls11\b`)
	reTLS12 = regexp.MustCompile(`TLSVersion12|VersionTLS12|TLSv1\.2|TLS1_2|SslProtocols\.Tls12|\bTls12\b`)

	reRSABits = regexp.MustCompile(`(?i)(?:GenerateKey|generate_key|initialize|Create|KeySize|bits|modulus)\s*[\(,:=]?\s*(\d{3,4})|\b(512|768|1024|2048|3072|4096)\b`)
	reHybrid  = regexp.MustCompile(`X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|ML-KEM-\d+|MLKEM`)
)

func fileHasHybridMLKEM(text string) bool {
	return reHybrid.MatchString(text)
}

func matchLine(rel, lang string, lineNo int, line, next string, hybrid bool) []Finding {
	var out []Finding
	add := func(rule, primitive, severity, rec, snippet string) {
		out = append(out, Finding{
			ID:             findingID(rel, lineNo, rule, primitive),
			Path:           rel,
			Line:           lineNo,
			Language:       lang,
			Rule:           rule,
			Primitive:      primitive,
			Snippet:        clipSnippet(redactIfKeyMaterial(snippet)),
			Severity:       severity,
			Recommendation: rec,
		})
	}

	if m := reMD5.FindString(line); m != "" {
		add("legacy-md5", "MD5", SeverityHigh, fixHash, m)
	}
	if m := reSHA1.FindString(line); m != "" && !strings.Contains(strings.ToUpper(line), "SHA-256") && !strings.Contains(strings.ToUpper(line), "SHA256") && !strings.Contains(strings.ToUpper(line), "SHA-384") {
		add("legacy-sha1", "SHA-1", SeverityHigh, fixHash, m)
	}
	if m := reDES.FindString(line); m != "" {
		prim := "DES"
		if strings.Contains(strings.ToUpper(m), "3DES") || strings.Contains(strings.ToUpper(line), "TRIPLEDES") || strings.Contains(strings.ToUpper(line), "DESEDE") {
			prim = "3DES"
		}
		add("legacy-des", prim, SeverityHigh, fixCipher, m)
	}
	if m := reRC4.FindString(line); m != "" {
		add("legacy-rc4", "RC4", SeverityHigh, fixCipher, m)
	}
	if m := reECB.FindString(line); m != "" {
		add("legacy-ecb", "ECB", SeverityHigh, fixCipher, m)
	}

	if m := reRSA.FindString(line); m != "" {
		bits := rsaBits(line)
		if bits == 0 {
			bits = rsaBits(next)
		}
		switch {
		case bits > 0 && bits < 3072:
			add("rsa-below-3072", "RSA-"+strconv.Itoa(bits), SeverityHigh, fixDSA, m+" bits="+strconv.Itoa(bits))
		case bits >= 3072:
			add("rsa-classical", "RSA-"+strconv.Itoa(bits), SeverityMedium, fixDSA, m+" bits="+strconv.Itoa(bits))
		default:
			add("rsa-classical-keygen", "RSA", SeverityHigh, fixDSA, m)
		}
	}
	if m := reECDSA.FindString(line); m != "" {
		add("ecdsa", "ECDSA", SeverityHigh, fixDSA, m)
	}
	if m := reECDH.FindString(line); m != "" {
		add("ecdh", "ECDH", SeverityHigh, fixKEM, m)
	}
	if m := reDSA.FindString(line); m != "" && !reECDSA.MatchString(line) {
		add("dsa", "DSA", SeverityHigh, fixDSA, strings.TrimSpace(m))
	}
	if m := reDH.FindString(line); m != "" && !reECDH.MatchString(line) {
		add("diffie-hellman", "DH", SeverityHigh, fixKEM, m)
	}

	if m := reTLS10.FindString(line); m != "" {
		add("tls-1.0", "TLS1.0", SeverityHigh, fixHybridTLS, m)
	}
	if m := reTLS11.FindString(line); m != "" {
		add("tls-1.1", "TLS1.1", SeverityHigh, fixHybridTLS, m)
	}
	if m := reTLS12.FindString(line); m != "" && !hybrid {
		add("tls-1.2-without-hybrid-mlkem", "TLS1.2", SeverityMedium, fixHybridTLS, m)
	}
	return out
}

func rsaBits(line string) int {
	best := 0
	for _, m := range reRSABits.FindAllStringSubmatch(line, -1) {
		raw := m[1]
		if raw == "" {
			raw = m[2]
		}
		n, err := strconv.Atoi(raw)
		if err != nil {
			continue
		}
		if n == 512 || n == 768 || n == 1024 || n == 2048 || n == 3072 || n == 4096 {
			best = n
		}
	}
	return best
}
