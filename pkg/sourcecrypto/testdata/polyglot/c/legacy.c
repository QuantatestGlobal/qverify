/* Copyright (c) 2026 Quantatest Global Inc. SPDX-License-Identifier: Apache-2.0 */

#include <openssl/rsa.h>
#include <openssl/md5.h>
#include <openssl/des.h>
#include <openssl/rc4.h>

static const char *pem = "-----BEGIN RSA PRIVATE KEY-----";

void weak(void) {
    RSA_generate_key(1024, 65537, 0, 0);
    MD5_Init(0);
    DES_ecb_encrypt(0, 0, 0, 0);
    RC4(0, 0, 0, 0);
    DH_generate_parameters_ex(0, 1024, 2, 0);
}
