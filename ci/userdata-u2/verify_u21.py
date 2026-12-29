"""Offline assertion for the U2.1 early stop. No device interaction or I/O retries."""
import argparse
import json
from pathlib import Path

from receipts import evaluate


def check(raw, nonce):
    result = evaluate(raw, nonce)
    rows = result["rows"]
    if (result["crc_failures"] or len(rows) != 13
            or [r["seq"] for r in rows] != list(range(13))
            or [r["kind"] for r in rows] != ["start"] + ["io", "end"] * 6):
        raise ValueError("Incomplete or corrupt U2.1 capture")
    start = rows[0]["fields"]
    if (start["handoff"] != "released" or start["slot"] == start["usb_slot"]
            or start["bank"] == start["usb_bank"]):
        raise ValueError("Handoff or DMA separation mismatch")
    first = rows[1]["fields"]
    if first["phase"] != "inactive power mode":
        raise ValueError("Different first failure")
    for key in ("err", "ocs", "sense", "protocol", "residual", "db", "revoked"):
        if int(first[key], 16):
            raise ValueError(f"Transport error in {key}")
    if first["scsi"] != "ffff" or first["smmu"] != "0/0" or int(first["polls"]) < 1:
        raise ValueError("Unexpected pre-TUR state")
    # The bounded replay emits diagnostic.stage instead of the failure string.
    replay = dict(first, phase="power mode query")
    if any(row["fields"] != replay for row in rows[3::2]):
        raise ValueError("Not an identical snapshot replay")
    if any(row["fields"] != {"status": "transport"} for row in rows[2::2]):
        raise ValueError("Inconsistent terminal status")
    return {
        "frames": len(rows),
        "unique_failures": 1,
        "replayed_pairs": 5,
        "first_stop": first["phase"],
        "media_read_verified": False,
        "power_value": None,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("raw", type=Path)
    parser.add_argument("nonce", type=lambda x: int(x, 0))
    args = parser.parse_args()
    print(json.dumps(check(args.raw.read_bytes(), args.nonce), indent=2))
