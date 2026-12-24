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

package legacy

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

const hardcoded = `-----BEGIN RSA PRIVATE KEY-----
UNIQUE_GO_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR
-----END RSA PRIVATE KEY-----`

func Keys() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = md5.New()
	_ = sha1.New()
	_ = tls.Config{MinVersion: tls.VersionTLS12}
	_ = tls.Config{MinVersion: tls.VersionTLS10}
}
