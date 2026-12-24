# Copyright (c) 2026 Quantatest Global Inc.
# SPDX-License-Identifier: Apache-2.0


import hashlib
from Crypto.Cipher import DES, ARC4, AES

KEY = """-----BEGIN EC PRIVATE KEY-----
UNIQUE_PY_PRIVATE_KEY_BODY_SHOULD_NEVER_APPEAR
-----END EC PRIVATE KEY-----"""

def weak():
    hashlib.md5(b"x")
    hashlib.sha1(b"x")
    DES.new(b"12345678", DES.MODE_ECB)
    ARC4.new(b"key")
    AES.new(b"0123456789abcdef", AES.MODE_ECB)
