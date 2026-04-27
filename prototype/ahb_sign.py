#!/usr/bin/env python3
"""
ahb_sign.py

Prototype implementation of Authenticated Header Binding (AHB) signing
for email-like messages.

Usage:
  python ahb_sign.py --key sender_ed25519.key --msg input.eml --out signed.eml

If --out is omitted, only the Base64 signature is printed.
If the key file does not exist, a new Ed25519 keypair is generated.
"""

import argparse
import base64
import hashlib
import os
from typing import Dict, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization


# ------------------------------
# Parsing & canonicalization
# ------------------------------

def parse_email(raw: str) -> Tuple[Dict[str, str], str]:
    """
    Very small RFC-5322-style parser:
      - Split headers and body at the first blank line.
      - Parse "Name: Value" lines.
      - Support folded headers (continuation lines starting with space or tab).
    """
    header_part, sep, body_part = raw.partition("\n\n")
    if sep == "":  # no blank line, treat entire thing as body
        return {}, raw

    headers: Dict[str, str] = {}
    current_name = None

    for line in header_part.splitlines():
        if not line.strip():
            continue
        if line[0].isspace() and current_name is not None:
            # Continuation line
            headers[current_name] += " " + line.strip()
        else:
            name, _, value = line.partition(":")
            name = name.strip().lower()
            value = value.strip()
            headers[name] = value
            current_name = name

    return headers, body_part


def canonicalize_ahb(headers: Dict[str, str], body: str) -> bytes:
    """
    Build the AHB canonical string:

        from:<From>
        to:<To>
        subject:<Subject>
        date:<Date>
        body-sha256:<SHA256(body bytes)>
    """
    def get(h: str) -> str:
        return headers.get(h, "").strip()

    body_bytes = body.encode("utf-8", errors="replace")
    body_hash = hashlib.sha256(body_bytes).hexdigest()

    lines = [
        f"from:{get('from')}",
        f"to:{get('to')}",
        f"subject:{get('subject')}",
        f"date:{get('date')}",
        f"body-sha256:{body_hash}",
    ]
    canon = "\n".join(lines) + "\n"
    return canon.encode("utf-8")


# ------------------------------
# Key handling
# ------------------------------

def load_or_create_private_key(path: str) -> Ed25519PrivateKey:
    """
    Load an Ed25519 private key from a PEM file.
    If the file does not exist, generate a new keypair and save
    both private key (path) and public key (path + ".pub").
    """
    if os.path.exists(path):
        with open(path, "rb") as f:
            priv = serialization.load_pem_private_key(f.read(), password=None)
        if not isinstance(priv, Ed25519PrivateKey):
            raise ValueError("Existing key is not an Ed25519 private key")
        return priv

    # Generate new key
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    with open(path, "wb") as f:
        f.write(priv_pem)

    pub = priv.public_key()
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    with open(path + ".pub", "wb") as f:
        f.write(pub_pem)

    print(f"[+] Generated new Ed25519 keypair:")
    print(f"    Private: {path}")
    print(f"    Public : {path}.pub")

    return priv


# ------------------------------
# Main
# ------------------------------

def main():
    parser = argparse.ArgumentParser(description="AHB signer (Ed25519)")
    parser.add_argument("--key", required=True,
                        help="Path to Ed25519 private key (PEM). Created if missing.")
    parser.add_argument("--msg", required=True,
                        help="Input raw email file (headers + blank line + body).")
    parser.add_argument("--out", default=None,
                        help="Optional output file with X-AHB-Signature header added.")
    args = parser.parse_args()

    # Load / generate key
    priv = load_or_create_private_key(args.key)

    # Read message
    with open(args.msg, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()

    headers, body = parse_email(raw)
    canon = canonicalize_ahb(headers, body)

    # Sign
    signature = priv.sign(canon)
    sig_b64 = base64.b64encode(signature).decode("ascii")

    print("[+] AHB canonical string (for debugging):")
    print("----------------------------------------")
    print(canon.decode("utf-8"), end="")
    print("----------------------------------------")
    print(f"[+] Base64 signature: {sig_b64}")

    # Optionally add header and write message out
    if args.out:
        # Rebuild headers as text, add X-AHB-Signature
        lines = []
        seen_sig = False
        for name, value in headers.items():
            if name.lower() == "x-ahb-signature":
                seen_sig = True
                continue
            lines.append(f"{name}: {value}")
        lines.append(f"X-AHB-Signature: {sig_b64}")
        header_text = "\n".join(lines)

        with open(args.out, "w", encoding="utf-8") as f:
            f.write(header_text)
            f.write("\n\n")
            f.write(body)

        print(f"[+] Wrote signed message with X-AHB-Signature to: {args.out}")


if __name__ == "__main__":
    main()
