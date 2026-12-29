"""Stage and exercise the actual U2 probe with synthetic metadata and pipe-only USB."""
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import subprocess
import re
import zlib
from overlay import HERE, apply_overlay


def generate(folder, attach):
    command = (folder / "RootCommands.h").read_text()
    begin = command.index("static IOReturn hostSubmit (")
    (folder / "GeneratedCommands.inc").write_text(command[begin:])
    begin = attach.index('  nativeStage("NOP OUT");')
    end = attach.index("\n}",begin)
    body = (HERE / "sim.inc").read_text().replace("// GENERATED BRINGUP",attach[begin:end])
    return (HERE / "test.cpp").read_text() + "\n" + body


def check(path):
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        for source in path.iterdir():
            if source.is_file():
                (d / source.name).write_bytes(source.read_bytes())
        fixture = d / 'mock-hook'
        fixture.write_text("houji_ufs_root_attach(); houji_ufs_cache_readonly")
        (d/'TransferPoll.h').write_text((path/'TransferPoll.h').read_text())
        apply_overlay(d, d / "houji_usb_debug.c", fixture)
        attach = (d / 'HoujiUfsRead.cpp').read_text()
        assert 'device wake' not in attach and attach.count('u2Discover();') == 1
        for token in ("NopOut", "UnitReady"):
            assert attach.count("u2Gate.expected = houji_u2::" + token + ";") == 1
        probe = (d/'U2Probe.inc').read_text()
        assert 'houji_usb_cache_receive(' not in probe and 'mdevadd' not in probe
        assert 'READ' not in probe or 'WRITE' not in probe
        (d/'U2Harness.inc').write_text(probe.replace('houjiStockGptError(', 'fixtureStock('))
        harness = generate(d, attach)
        (d/'driver.cpp').write_text(harness)
        exe = d/'host'
        subprocess.run(['g++', '-O2', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function', '-Wno-unused-variable', '-Wformat=2',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-I', d, '-I', HERE, d/'driver.cpp', '-lcrypto','-o',exe],check=True)
        from verify_u23 import unpack
        cases = {
            "success": (1, 6, "pass"), "already": (0, 6, "pass"),
            "descriptor": (1, 0, "transport"), "hcs": (0, 0, "transport"),
            "residual": (1, 0, "transport"), "malformed-sense": (1, 0, "transport"),
            "tur-hardware": (1, 0, "transport"),
            "sleep": (0, 0, "transport"), "unknown": (0, 0, "transport"),
            "bad-query": (0, 0, "transport"), "bad-wire": (0, 0, "transport"),
            "wrong-order": (0, 0, "transport"), "bad-tag": (0, 0, "transport"),
            "query-rc": (0, 0, "transport"), "status": (0, 0, "transport"),
            "still": (1, 0, "transport"), "bad-post": (1, 0, "transport"),
            "scsi": (1, 0, "transport"), "wake-ua": (1, 0, "transport"),
            "bad-lun": (1, 0, "transport"), "ocs": (1, 0, "transport"),
            "dma-stuck": (1, 0, "transport"), "dma-lost": (0, 0, "transport"),
            "tur-ua": (1, 6, "pass"), "handoff": (0, 0, "transport"),
            "foreign": (1, 1, "geometry"), "identity": (1, 3, "stock-identity"),
            "timeout": (1, 4, "backup-io"), "unstable": (1, 6, "unstable"),
            "absent": (0, 0, None), "usb-off": (0, 0, None),
        }
        for fault, (issues, blocks, status) in cases.items():
            output = subprocess.check_output([exe, fault], text=True, timeout=6)
            assert f"COMMANDS={blocks}" in output and f"WAKE={issues} " in output, fault
            lines = [x for x in output.splitlines() if x.startswith("U2 ")]
            if status:
                raw = ('\n'.join(lines)+'\n').encode()
                decoded = unpack(raw, 0x2468)
                wake = decoded["wake"]
                assert decoded["status"] == status, fault
                if status == "pass":
                    assert decoded["usb_between_reads"] and decoded['completed'][-1]=='repeat'
                if fault == "descriptor":
                    assert wake["sense"]=="062900" and wake["len"]=="8"
                if fault == "tur-hardware":
                    assert "TUR=1 " in output
                if fault == "still":
                    assert wake["value"]=="00000033" and not decoded["active"]
                if fault == "dma-stuck":
                    assert wake["retained"]==wake["timeout"]=="1" and wake["done"]=="0"
                if fault in ("wake-ua","scsi"):
                    assert wake["len"]=="18" and wake["status"]=="2"
                    assert wake["sense"] == ("062900" if fault=="wake-ua" else "052900")
                    assert len(next(x["fields"]["data"] for x in decoded["rows"] if x["kind"]=="sense"))==36
                if fault == "success":
                    if args.replay:
                        args.replay.write_bytes(raw)
                    for altered, token in ((raw[45:],0x2468), (raw[1:],0x1357),
                                          (raw.replace(b"req=",b"Req=",1),0x2468),
                                          (raw.replace(b"repeat",b"damaged",1),0x2468)):
                        try:
                            unpack(altered,token)
                        except (ValueError,KeyError):
                            continue
                        raise AssertionError("corrupt receipt accepted")
            print(f"PASS {fault} issued={issues} metadata={blocks}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source",type=Path)
    parser.add_argument("--replay",type=Path)
    args=parser.parse_args()
    check(args.source)
