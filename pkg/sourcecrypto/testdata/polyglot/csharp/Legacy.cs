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


using System.Security.Cryptography;

public class Legacy {
    public const string Key = "-----BEGIN EC PRIVATE KEY-----";

    public void Run() {
        var rsa = RSA.Create(2048);
        var md5 = MD5.Create();
        var sha1 = SHA1.Create();
        var des = TripleDES.Create();
        var ecdsa = ECDsa.Create();
        var tls = SslProtocols.Tls12;
        var weak = SslProtocols.Tls11;
    }
}
