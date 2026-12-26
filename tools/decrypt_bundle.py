#!/usr/bin/env python3
"""Decrypt bundle.enc produced by staler.exe. Requires: pip install cryptography"""
import json
import sys

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# FILL: same 64-hex key as cfg::kBundleKeyHex in src/main.cpp
KEY = bytes.fromhex("00" * 32)


def main(path: str) -> int:
    blob = open(path, "rb").read()
    if len(blob) < 32 or blob[:4] != b"STL1":
        print("not an STL1 bundle", file=sys.stderr)
        return 1
    nonce = blob[4:16]
    tag = blob[16:32]
    ct = blob[32:]
    pt = AESGCM(KEY).decrypt(nonce, ct + tag, None)
    print(json.dumps(json.loads(pt), indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "bundle.enc"))
