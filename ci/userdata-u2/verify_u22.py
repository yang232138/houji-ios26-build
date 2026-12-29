"""Validate the U2.2 PowerDown trace offline, including bounded replays."""
import argparse
import hashlib
import json
from pathlib import Path

from receipts import evaluate


def check(blob, nonce):
    session = evaluate(blob, nonce)
    rows = session["rows"]
    sequence = [row["seq"] for row in rows]
    if session["crc_failures"] or sequence != list(range(19)):
        raise ValueError("Expected the full 19-frame U2.2 capture")
    if [x["kind"] for x in rows] != ["start"] + ["power", "io", "end"] * 6:
        raise ValueError("Unexpected discovery path")
    if any(line and not line.startswith(b"U2 ") for line in blob.splitlines()):
        raise ValueError("Unexpected transport payload")
    start = rows[0]["fields"]
    if (start["handoff"] != "released" or start["slot"] == start["usb_slot"]
            or start["bank"] == start["usb_bank"]):
        raise ValueError("Ownership or DMA evidence missing")
    result = session["power"]
    if (result["value"] != 0x33 or not result["query_ok"]
            or result["active"] or result["tur_attempts"]):
        raise ValueError("Expected validated PowerDown before TUR")
    packet, stop = rows[1]["fields"], rows[2]["fields"]
    if (packet["deny"] != "e00002d8" or stop["err"] != packet["deny"]
            or stop["phase"] != "inactive power mode" or stop["tx"] != "3"
            or any(int(stop[k], 16) for k in ("ocs", "protocol", "residual", "db", "revoked"))
            or stop["smmu"] != "0/0" or stop["scsi"] != "ffff"):
        raise ValueError("Local gate or completion mismatch")
    for copy in range(6):
        start_at = 1 + copy * 3
        query, io, end = [x["fields"] for x in rows[start_at:start_at + 3]]
        expected_io = dict(stop, copy=str(copy), tx=io["tx"])
        if copy:
            expected_io["phase"] = "power mode query"
        if (query != dict(packet, copy=str(copy)) or io != expected_io
                or end != {"status": "transport"} or int(io["tx"], 16) != (1 << (start_at+1))-1):
            raise ValueError("Broken TX sequence or divergent sample")
    return dict(query=result, unique_stops=1, copies=5, frames=len(rows),
                media_verified=False, sha256=hashlib.sha256(blob).hexdigest())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path)
    parser.add_argument("nonce", type=lambda x: int(x, 0))
    options = parser.parse_args()
    print(json.dumps(check(options.capture.read_bytes(), options.nonce), indent=2))
