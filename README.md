# Artifact for CCS 2026 Submission

This artifact supports the paper:

**Verified Device-Bound Authenticity for Delta Chat in Adversarial Email Networks**

The artifact contains sanitized formal models, prototype code, and documentation for evaluating the paper's formal and empirical claims. It does **not** include exploit-ready Frida scripts, raw device logs, private account identifiers, authentication material, or unsanitized message traces.

## Artifact Structure

```text
artifact-review/
├── README.md
├── models/
│   ├── autocrypt_base.spthy
│   ├── autocrypt_ahb.spthy
│   ├── autocrypt_ahb_dbs.spthy
│   └── autocrypt_ahb_dbs_fixed.spthy
├── prototype/
│   ├── ahb_dbs_crypto.py
│   ├── ahb_sign.py
│   └── ahb_verify.py
└── docs/
    └── attack_summary.md