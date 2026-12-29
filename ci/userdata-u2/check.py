"""Stage and exercise the actual U2 probe with synthetic metadata and pipe-only USB."""
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import subprocess
import re
import zlib
from overlay import HERE, apply_overlay


def response_tests(folder, driver):
    # Compile the installed native parser/header and actual bring-up tail.
    cmd = (folder / 'RootCommands.h').read_text()
    root = (folder / 'HoujiUfsRead.cpp').read_text()
    def part(src, start):
        i = src.index(start)
        return src[i:src.index('\n}', i) + 2]

    code = [(HERE / 'test.cpp').read_text(),
            (HERE / 'power_test.inc').read_text().split('// GENERATED')[0],
            part(cmd, 'static uint32_t loadBe32 ('),
            part(cmd, 'static IOReturn hostProtocolError ('),
            part(cmd, 'static IOReturn hostResponseHeader ('),
            part(cmd, 'static IOReturn hostQueryRead ('),
            'static bool bringUp(const char **why) {',
            part(root, '  uint32_t power = 0;'),
            (HERE / 'power_test.inc').read_text().split('// GENERATED')[1]]
    (folder / 'query.cpp').write_text('\n'.join(code))
    exe = folder / 'query'
    subprocess.run(['c++', '-O2', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                    '-Wno-unused-function', '-Wno-unused-variable', '-Wformat=2',
                    '-fsanitize=undefined', '-fno-sanitize-recover=all',
                    '-I', folder, folder/'query.cpp', '-lcrypto', '-o', exe], check=True)
    subprocess.run([exe], check=True)

def check(path):
    with TemporaryDirectory() as tmp:
        d = Path(tmp)
        for source in path.iterdir():
            if source.is_file():
                (d / source.name).write_bytes(source.read_bytes())
        fixture = d / 'mock-hook'
        fixture.write_text("houji_ufs_root_attach(); houji_ufs_cache_readonly")
        apply_overlay(d, d / "houji_usb_debug.c", fixture)
        attach = (d / 'HoujiUfsRead.cpp').read_text()
        assert 'device wake' not in attach and attach.count('u2Discover();') == 1
        for token in ("NopOut", "PowerRead", "UnitReady"):
            assert attach.count("u2Gate.expected = houji_u2::" + token + ";") == 1
        probe = (d/'U2Probe.inc').read_text()
        assert 'houji_usb_cache_receive(' not in probe and 'mdevadd' not in probe
        assert 'READ' not in probe or 'WRITE' not in probe
        (d/'U2Harness.inc').write_text(probe.replace('houjiStockGptError(', 'fixtureStock('))
        harness = (HERE/'test.cpp').read_text() + '\n' + (HERE/'sim.inc').read_text()
        response_tests(d, harness)
        (d/'driver.cpp').write_text(harness)
        exe = d/'host'
        subprocess.run(['g++', '-O2', '-std=c++17', '-Wall', '-Wextra', '-Werror',
                        '-Wno-unused-function', '-Wno-unused-variable', '-Wformat=2',
                        '-fsanitize=undefined', '-fno-sanitize-recover=all',
                        '-I', d, '-I', HERE, d/'driver.cpp', '-lcrypto','-o',exe],check=True)
        for fault, requests, status in [('success',6,'pass'), ('sleep',0,'transport'), ('handoff',0,'transport'),
                                        ('foreign',1,'geometry'), ('identity',3,'stock-identity'),
                                        ('timeout',4,'backup-io'), ('unstable',6,'unstable'),
                                        ('absent',6,None)]:
            out = subprocess.check_output([exe,fault],text=True)
            assert out.strip().endswith(f'COMMANDS={requests}')
            lines = [x for x in out.splitlines() if x.startswith("U2 ")]
            assert bool(lines) == bool(status)
            for seq,line in enumerate(lines):
                payload,crc=line.split(' *')
                assert zlib.crc32(payload.encode())==int(crc,16)
                assert payload.startswith(f'U2 00002468 {seq} ')
            if status:
                assert f'end status={status} ' in lines[-1]
            print(f"PASS {fault} commands={requests} lines={len(lines)}")
            if fault == 'sleep':
                from receipts import evaluate
                outcome = evaluate(('\n'.join(lines)+'\n').encode(), 0x2468)
                assert outcome['power']['value'] == 0x22 and not outcome['power']['active']
                assert not outcome['complete']
            if fault == "success":
                print(out.split('U2 ',1)[0].strip())
                from receipts import evaluate
                raw = ('\n'.join(lines)+'\n').encode('ascii')
                assert evaluate(raw, 0x2468)['complete']
                assert not evaluate(raw.split(b'\n', 1)[1], 0x2468)['complete']
                assert not evaluate(raw.replace(b'primary',b'damaged',1), 0x2468)['complete']
                try:
                    evaluate(raw, 0x1234)
                except ValueError:
                    pass
                else:
                    raise AssertionError("foreign boot token accepted")
                print('PASS: CDC receipts, CRC, sequence loss and foreign nonce')
                probe_line = b'U2 00002468 0 io phase=power mode query err=0'
                wire = probe_line + b' *%08x\n' % zlib.crc32(probe_line)
                partial = evaluate(wire, 0x2468)
                assert partial['rows'][0]['fields']['phase'] == 'power mode query'
                assert not partial['complete']
                if args.replay:
                    args.replay.write_text('\n'.join(lines)+'\n')


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("source",type=Path)
    parser.add_argument("--replay",type=Path)
    args=parser.parse_args()
    check(args.source)
