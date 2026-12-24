"""A4-only COM3 entry. Importing this module performs no device operation."""
import argparse,contextlib,time
from pathlib import Path
from bridge import open_inputs,serve,v1,here
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('port',choices=['COM3','auto'])
    ap.add_argument('--seconds',type=int,default=300,choices=range(1,361))
    for k in ('status-trace','io-trace','events'):
        ap.add_argument('--'+k,required=True,type=Path)
    args=ap.parse_args()
    from serial.tools import list_ports
    import serial
    with contextlib.ExitStack() as stack:
        files,pins=open_inputs(stack,here.parents[2],Path('D:/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8'))
        status,io,events=[stack.enter_context(p.open('x',encoding='utf-8',buffering=1)) for p in
                        [args.status_trace,args.io_trace,args.events]]
        deadline=time.monotonic()+args.seconds
        com=stack.enter_context(v1['open_cache_port'](args.port,serial,list_ports,deadline))
        print('HOUJI USB PC: serial_open port='+com.port,flush=True)
        com.dtr=True
        print('HOUJI USB PC: dtr_asserted=1',flush=True)
        serve(files,pins,com,deadline,events,status,io)
if __name__=='__main__':main()
