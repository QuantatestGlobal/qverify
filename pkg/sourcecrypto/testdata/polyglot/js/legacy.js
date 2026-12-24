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


const crypto = require("crypto");

const key = `-----BEGIN RSA PRIVATE KEY-----
UNIQUE_JS_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR
-----END RSA PRIVATE KEY-----`;

function weak() {
  crypto.createHash("md5");
  crypto.createHash("sha1");
  crypto.createCipheriv("des-ede3-cbc", Buffer.alloc(24), Buffer.alloc(8));
  crypto.createECDH("secp256k1");
  return { minVersion: "TLSv1.1", key };
}
