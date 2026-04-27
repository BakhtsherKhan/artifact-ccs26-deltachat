#!/usr/bin/env python3
"""
ahb_verify.py

Prototype implementation of Authenticated Header Binding (AHB) verification
for email-like messages.

Usage:
  python ahb_verify.py --pub sender_ed25519.key.pub --msg signed.eml

Optionally override the signature with:
  python ahb_verify.py --pub sender_ed25519.key.pub --msg input.eml --sig BASE64_SIG
"""

import argparse
import base64
import hashlib
from typing import Dict, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives import serialization


# ------------------------------
# Parsing & canonicalization
# ------------------------------

def parse_email(raw: str) -> Tuple[Dict[str, str], str]:
    """
    Same minimal parser as in ahb_sign.py.
    """
    header_part, sep, body_part = raw.partition("\n\n")
    if sep == "":
        return {}, raw

    headers: Dict[str, str] = {}
    current_name = None

    for line in header_part.splitlines():
        if not line.strip():
            continue
        if line[0].isspace() and current_name is not None:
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
    Must be identical to ahb_sign.py.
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

def load_public_key(path: str) -> Ed25519PublicKey:
    with open(path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Provided key is not an Ed25519 public key")
    return pub


# ------------------------------
# Main
# ------------------------------

def main():
    parser = argparse.ArgumentParser(description="AHB verifier (Ed25519)")
    parser.add_argument("--pub", required=True,
                        help="Path to Ed25519 public key (PEM).")
    parser.add_argument("--msg", required=True,
                        help="Input raw email file (possibly with X-AHB-Signature).")
    parser.add_argument("--sig", default=None,
                        help="Optional Base64 signature (overrides X-AHB-Signature header).")
    args = parser.parse_args()

    pub = load_public_key(args.pub)

    with open(args.msg, "r", encoding="utf-8", errors="replace") as f:
        raw = f.read()

    headers, body = parse_email(raw)
    canon = canonicalize_ahb(headers, body)

    # Determine which signature to use
    sig_b64 = args.sig
    if sig_b64 is None:
        sig_b64 = headers.get("x-ahb-signature")
        if sig_b64 is None:
            print("[-] No signature provided and no X-AHB-Signature header found.")
            return

    try:
        sig_bytes = base64.b64decode(sig_b64.strip())
    except Exception as e:
        print(f"[-] Failed to Base64-decode signature: {e}")
        return

    try:
        pub.verify(sig_bytes, canon)
        print("[+] AHB verification SUCCESS: headers+body are bound to this sender key.")
    except Exception as e:
        print("[-] AHB verification FAILED.")
        print(f"    Reason: {e}")


if __name__ == "__main__":
    main()
