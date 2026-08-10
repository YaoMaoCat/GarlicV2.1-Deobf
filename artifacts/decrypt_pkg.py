#!/usr/bin/env python3
"""GNP2PKG! decryptor — works for both V2 and V2.1.

The package format is identical between V2 and V2.1, but the
hard-coded PBKDF2 password is different. This script auto-detects
the version by trying both passwords, or accepts an explicit one
via --password.
"""
import argparse
import hashlib
import sys
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# PBKDF2 passwords recovered from the Themida-stripped binaries:
V2_PW  = bytes.fromhex("4d8a16c35791e22f6bd4097ea538f164b20c73de419f2588fa561bc93467ad02")
V21_PW = bytes.fromhex("7f919265684cbba1cbd596a39068ef94b599743e4a21f606138bc7de28989c14")

DEFAULT_PKG = Path(r"D:\Minecraft\Dev\GarlicNELauncherV2\data\GarlicProxy.pkg")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", "-i", type=Path, default=DEFAULT_PKG,
                    help="path to GarlicProxy.pkg (default: V2 path)")
    ap.add_argument("--output", "-o", type=Path,
                    default=Path(r"D:\Minecraft\Dev\GarlicNELauncherV2\decrypted_GarlicProxy.dll"),
                    help="output .dll path")
    ap.add_argument("--password", "-p", default="auto",
                    choices=["auto", "v2", "v21"],
                    help="which PBKDF2 password to use (default: auto)")
    args = ap.parse_args()

    data = args.input.read_bytes()
    if data[:8] != b"GNP2PKG!":
        sys.exit(f"error: not a GNP2PKG! file (got {data[:8]!r})")
    payload_size = int.from_bytes(data[0x10:0x18], "little")
    if len(data) != 100 + payload_size:
        sys.exit(f"error: size mismatch {len(data)} vs {100+payload_size}")

    salt  = data[0x18:0x28]
    nonce = data[0x28:0x34]
    aad   = data[0x00:0x54]
    tag   = data[0x54:0x64]
    ct    = data[0x64:0x64 + payload_size]

    print(f"File:    {args.input}  ({len(data)} bytes)")
    print(f"  magic:  {data[:8]}")
    print(f"  salt:   {salt.hex()}")
    print(f"  nonce:  {nonce.hex()}")
    print(f"  tag:    {tag.hex()}")
    print(f"  ct len: {payload_size}")
    print()

    candidates = []
    if args.password in ("auto", "v2"):  candidates.append(("v2 ",  V2_PW))
    if args.password in ("auto", "v21"): candidates.append(("v21", V21_PW))

    for label, pw in candidates:
        key = hashlib.pbkdf2_hmac("sha256", pw, salt, 75000, dklen=32)
        try:
            pt = AESGCM(key).decrypt(nonce, ct + tag, aad)
        except InvalidTag:
            print(f"  [{label}] InvalidTag — wrong password for this pkg")
            continue
        if pt[:2] != b"MZ":
            print(f"  [{label}] decrypted but not a PE (first 2 bytes: {pt[:2]!r})")
            continue
        print(f"  [{label}] SUCCESS — plaintext is a PE (MZ). SHA-256: {hashlib.sha256(pt).hexdigest()}")
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_bytes(pt)
        print(f"  Saved to: {args.output}")
        return
    sys.exit("error: no password worked for this pkg")


if __name__ == "__main__":
    main()
