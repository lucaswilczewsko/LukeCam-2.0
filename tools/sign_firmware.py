#!/usr/bin/env python3
"""Append an ECDSA-P256 signature trailer to a firmware image for LukeCam OTA.

usage: sign_firmware.py [build/lukecam.bin] [out.bin] [--key keys/fw_sign_priv.pem]

Trailer (128 bytes): "LCSIGv1\\0" | u32 image_len | sha256(image) | u8 siglen | DER sig | zero pad
"""
import argparse, hashlib, os, struct, sys
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ap = argparse.ArgumentParser()
ap.add_argument("image", nargs="?", default=os.path.join(root, "build", "lukecam.bin"))
ap.add_argument("out", nargs="?")
ap.add_argument("--key", default=os.path.join(root, "keys", "fw_sign_priv.pem"))
a = ap.parse_args()
out = a.out or a.image.replace(".bin", "") + "-signed.bin"

img = open(a.image, "rb").read()
if img[:1] != b"\xe9":
    sys.exit("not an ESP32 app image")
digest = hashlib.sha256(img).digest()
key = serialization.load_pem_private_key(open(a.key, "rb").read(), password=None)
sig = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
key.public_key().verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
trailer = b"LCSIGv1\0" + struct.pack("<I", len(img)) + digest + bytes([len(sig)]) + sig
trailer += b"\0" * (128 - len(trailer))
assert len(trailer) == 128
open(out, "wb").write(img + trailer)
print(f"signed {a.image} -> {out}  ({len(img)} bytes, sha256 {digest.hex()[:16]}...)")
