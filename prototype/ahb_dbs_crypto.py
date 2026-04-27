import base64

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)


def ahb_tag(sender_account: str, receiver_account: str, receiver_pubkey_bytes: bytes) -> bytes:
    """
    Concrete AHB tag:
        ahb_tag(A, B, pkBDev)  ~=  H("AHB" || A || B || pkBDev)

    This mirrors the symbolic term ahb_tag(A,B,pkBDev) in the Tamarin model,
    but instantiated as a SHA-256 hash over (A, B, pkBDev).
    """
    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"AHB|")
    digest.update(sender_account.encode("utf-8"))
    digest.update(b"|")
    digest.update(receiver_account.encode("utf-8"))
    digest.update(b"|")
    digest.update(receiver_pubkey_bytes)
    return digest.finalize()


def demo_single_message():
    """
    Demo:
      - Generate per-device keys for A and B
      - Compute pkBDev
      - Compute AHB tag bound to (A, B, pkBDev)
      - Sign (m || tag) with A's device key

    This is a concrete instantiation of the Autocrypt_AHB_DBS idea.
    """

    # --- Identities and devices (accounts + device IDs) ---
    A = "alice@example.org"
    B = "bob@example.org"
    DA = "A-phone"
    DB = "B-phone"

    m = "HELLO_FROM_AHB_DBS"

    print("=== Demo: AHB+DBS concrete instantiation ===")
    print(f"A (sender account): {A}  device: {DA}")
    print(f"B (receiver account): {B}  device: {DB}")
    print(f"Plaintext message m: {m}")
    print()

    # --- Generate per-device long-term keys (symbolic: Ltk(A,DA,~ltkA), Ltk(B,DB,~ltkB)) ---
    skA = ed25519.Ed25519PrivateKey.generate()
    skB = ed25519.Ed25519PrivateKey.generate()

    pkA = skA.public_key()
    pkB = skB.public_key()

    pkA_bytes = pkA.public_bytes(Encoding.Raw, PublicFormat.Raw)
    pkB_bytes = pkB.public_bytes(Encoding.Raw, PublicFormat.Raw)

    print("pkA_dev (base64):", base64.b64encode(pkA_bytes).decode("ascii"))
    print("pkB_dev (base64):", base64.b64encode(pkB_bytes).decode("ascii"))
    print()

    # --- Compute AHB tag bound to B's *device* key ---
    tag = ahb_tag(A, B, pkB_bytes)
    print("AHB_tag(A,B,pkB_dev) (base64):", base64.b64encode(tag).decode("ascii"))
    print()

    # --- Concrete "payload" = m || tag ---
    payload = m.encode("utf-8") + b"||" + tag
    print("Payload length (m || tag):", len(payload), "bytes")

    # --- Sign the payload with A's device key (this is extra; symbolic model doesn't require it) ---
    signature = skA.sign(payload)
    print("Signature by A-device (base64):", base64.b64encode(signature).decode("ascii"))
    print()

    print("You can now treat:")
    print("  - pkB_dev as the concrete pk(~ltkB)")
    print("  - AHB_tag(A,B,pkB_dev) as the concrete ahb_tag(A,B,pk(~ltkB))")
    print("and embed (m, tag) into your encrypted chat or sync messages.")


if __name__ == "__main__":
    demo_single_message()
