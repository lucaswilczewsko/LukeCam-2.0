#!/usr/bin/env python3
"""Generate the firmware-signing key pair.

  keys/fw_sign_priv.pem  - PRIVATE key. Keep it secret and backed up offline.
                            Anyone holding it can push firmware to your cameras.
  main/fw_sign_pub.pem   - public key compiled into the firmware.
"""
import os, sys
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
priv_path = os.path.join(root, "keys", "fw_sign_priv.pem")
pub_path = os.path.join(root, "main", "fw_sign_pub.pem")

if os.path.exists(priv_path) and "--force" not in sys.argv:
    sys.exit(f"{priv_path} already exists (use --force to replace; devices in the field will then reject new firmware)")

key = ec.generate_private_key(ec.SECP256R1())
os.makedirs(os.path.dirname(priv_path), exist_ok=True)
fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "wb") as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))
with open(pub_path, "wb") as f:
    f.write(key.public_key().public_bytes(serialization.Encoding.PEM,
                                          serialization.PublicFormat.SubjectPublicKeyInfo))
print("wrote", priv_path, "(chmod 600)")
print("wrote", pub_path)
