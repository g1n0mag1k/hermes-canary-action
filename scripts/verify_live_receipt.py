#!/usr/bin/env python3
"""
Verify a Hermes live Datadog receipt (hermes-datadog-receipt-*.json).

Usage:
    python scripts/verify_live_receipt.py <receipt.json> [--public-key HEX]

Pass --public-key with the key you published or gave your auditor. Without
it, the script only checks that the receipt was signed by the key printed
inside it, which proves the file wasn't edited after signing but not who
signed it.

Exit codes:
    0  signature valid (and matches --public-key when given)
    1  receipt invalid, tampered, or signed by another key
    2  usage error
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

REQUIRED_FIELDS = [
    "schema_version",
    "run_id",
    "datadog_site",
    "status",
    "counts",
    "canary_vectors",
    "signature_alg",
    "public_key",
    "signature",
]


def canonical_bytes(receipt: Dict[str, Any]) -> bytes:
    body = dict(receipt)
    body["signature"] = ""
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify(receipt: Dict[str, Any], expected_public_key: Optional[str] = None) -> Optional[str]:
    """Return None when valid, otherwise a short reason."""
    missing = [f for f in REQUIRED_FIELDS if f not in receipt]
    if missing:
        return f"missing fields: {', '.join(missing)}"
    if receipt["signature_alg"] != "ed25519":
        return f"unsupported signature_alg {receipt['signature_alg']!r}"
    key_hex = str(receipt["public_key"]).lower()
    if expected_public_key and key_hex != expected_public_key.strip().lower():
        return "signed by a different key than the one you expected"
    try:
        public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(key_hex))
        public_key.verify(bytes.fromhex(str(receipt["signature"])), canonical_bytes(receipt))
    except (ValueError, InvalidSignature):
        return "signature does not match the receipt contents"
    return None


def main(argv: Optional[list] = None) -> int:
    parser = argparse.ArgumentParser(description="Verify a Hermes live Datadog receipt.")
    parser.add_argument("receipt")
    parser.add_argument("--public-key", default=None, help="expected Ed25519 public key, 64 hex chars")
    try:
        args = parser.parse_args(argv)
    except SystemExit:
        return 2
    try:
        with open(args.receipt, encoding="utf-8") as fh:
            receipt = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"INVALID: could not read receipt: {exc}")
        return 1
    reason = verify(receipt, args.public_key)
    if reason:
        print(f"INVALID: {reason}")
        return 1
    pinned = " (key matches --public-key)" if args.public_key else " (key not pinned; pass --public-key)"
    print(f"VALID: run {receipt['run_id']} status {receipt['status']}{pinned}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
