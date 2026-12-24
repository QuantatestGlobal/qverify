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


import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

public class Legacy {
    public static final String KEY = "-----BEGIN PRIVATE KEY-----\nUNIQUE_JAVA_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR\n-----END PRIVATE KEY-----";

    public void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(1024);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        MessageDigest.getInstance("MD5");
        MessageDigest.getInstance("SHA-1");
        Cipher.getInstance("AES/ECB/PKCS5Padding");
        Cipher.getInstance("DESede/CBC/PKCS5Padding");
        KeyAgreement.getInstance("ECDH");
        KeyAgreement.getInstance("DiffieHellman");
        java.security.Signature.getInstance("SHA256withECDSA");
        java.security.Signature.getInstance("SHA256withDSA");
    }
}
