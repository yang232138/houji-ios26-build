"""Offline validator for one immutable CDC capture. No SCSI transport."""
import argparse
import hashlib
import json
import re
from pathlib import Path
from receipts import decode, power_sample


def require(ok, message):
    if not ok:
        raise ValueError(message)


def unpack(raw, nonce):
    rows, bad = decode(raw, nonce)
    require(not bad and rows and len(rows) == sum(bool(l.strip()) for l in raw.splitlines()), "incomplete CRC coverage")
    require([r["seq"] for r in rows] == list(range(len(rows))), "sequence gap")
    start = rows[0]["fields"]
    require(rows[0]["kind"] == "start" and start["handoff"] == "released"
            and start["slot"] != start["usb_slot"] and start["bank"] != start["usb_bank"], "ownership")
    fields = {}
    first = None
    replay = 0
    previous = 0
    for row in rows:
        kind, body = row["kind"], row["fields"]
        copy = int(body.get("copy", 0))
        if kind == "end":
            if first is None:
                first = row["seq"]
            require(body == rows[first]["fields"], "inconsistent end")
        if copy and kind in ("wake","power","io"):
            require(first and 1 <= copy <= 5, "invalid replay")
            replay = max(replay, copy)
        if kind == "io" and not copy:
            require(int(body["event"]) == previous+1, "IO order")
            previous += 1
        if kind in ("power","wake"):
            sample = {k:v for k,v in body.items() if k != "copy"}
            require(fields.setdefault(kind, sample) == sample, "conflicting replay")
    require(first is not None, "missing end")
    live = rows[:first+1]
    require(len(rows[first+1:]) <= 75, "replay overflow")
    for kind in fields:
        copies = [int(r["fields"]["copy"]) for r in rows if r["kind"] == kind]
        require(copies == list(range(replay+1)), "copy order")
    require(sum(r["kind"]=="end" for r in rows) == replay+1, "missing replay")
    power = power_sample(fields["power"]) if "power" in fields else {}
    wake = fields.get("wake", {})
    issued = wake.get("issued") == "1"
    active = power.get("active", False)
    if wake:
        require(wake["closed"]=="1" and wake["armed"]=="0", "open grant")
        if issued:
            require(power["value"]==0x33 and wake["lun"]=="d0" and
                    wake["cdb"]=="1b0000001000" and wake["spent"]=="1", "invalid SSU")
            require(sum(r["kind"]=="permit" for r in live)==1, "missing CDC interlock")
            post = next((r["fields"] for r in live if r["kind"]=="post"), {})
            if wake["post"]=="1":
                require(post["dma"]=="1" and post["echo"]=="03020000" and post["result"]=="0"
                        and post["raw"]==wake["value"] and wake["rc2"]==wake["ocs2"]=="0",
                        "invalid follow-up attribute")
                active = wake["value"]=="00000011"
        require(int(wake["active"])==int(active), "state mismatch")
    reads = [r for r in live if r["kind"]=="read"]
    if power.get("tur_attempts") or reads:
        require(active and (not issued or all(int(wake[k],16)==0 for k in
                ("status","ocs","rc","proto","retained","timeout","resp"))), "premature TUR")
    if reads:
        capacity = next(r["fields"] for r in live if r["kind"]=="capacity")
        require(capacity==dict(lun="0",last="61951999",block="4096"),"geometry")
        ready = [r["fields"] for r in live if r["kind"]=="io" and r["fields"]["phase"] in ("tur","capacity10")]
        require([f["phase"] for f in ready[-2:]]==["tur","capacity10"] and
                all(int(x[k],16)==0 for x in ready[-2:] for k in ("scsi","err","ocs","protocol","residual","revoked")),
                "missing TUR/capacity")
    completed, tx_between, prior = [], [], 0
    limits=[("primary",1,1),("entries",2,2),("backup",61951999,1),("mirror",None,2),("repeat",1,1)]
    require(len(reads)<=len(limits),"unexpected block read")
    for row,(name,lba,count) in zip(reads,limits):
        f=row["fields"]
        require(f["phase"]==name and int(f["pages"])==count and
                (int(f["lba"])==lba if lba else 61951995<=int(f["lba"])<=61951997), "read window")
        io=rows[row["seq"]-1]["fields"]
        require(io["phase"]==name and io["copy"]=="0", "missing IO")
        if f["submitted"]=="1" and f["done"]=="1" and f["released"]=="1" and all(
                int(io[k],16)==0 for k in ("ocs","scsi","err","protocol","residual","revoked")):
            begin,end = int(f["begin"],16),int(f["finish"],16)
            require(begin >= prior and end>begin,"transfer timing")
            if prior and f["txok"]=="1" and prior<int(f["txstart"],16)<=int(f["txend"],16)<begin:
                require(int(f["usbseq"])==row["seq"]-2,"incorrect CDC event")
                tx_between.append(int(f["usbseq"]))
            prior=end
            completed.append(name)
    status = rows[first]["fields"]["status"]
    if status=="pass":
        require(len(completed)==5,"missing native IO")
        table=next(r["fields"] for r in live if r["kind"]=="gpt")
        require(table["verified"]=="1" and table["backup_table"]==reads[3]["fields"]["lba"]
                and table["userdata"]=="2260480" and table["blocks"]=="59167227", "table mismatch")
        hashes = {r["fields"]["region"]:r["fields"]["sha256"] for r in live if r["kind"]=="hash"}
        require(len(hashes)==4 and hashes["primary"]==hashes["repeat"] and
                all(re.fullmatch("[0-9a-f]{64}",v) for v in hashes.values()),"media digest")
    return dict(status=status, boot=nonce, crc_errors=bad, power=power, wake=wake,
                active=active, completed=completed, usb_between_reads=tx_between,
                copies=replay, frames=len(rows), first_end=first,
                capture_sha256=hashlib.sha256(raw).hexdigest(),rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture",type=Path)
    parser.add_argument("nonce",type=lambda x:int(x,0))
    opts=parser.parse_args()
    print(json.dumps(unpack(opts.capture.read_bytes(),opts.nonce),indent=2))
