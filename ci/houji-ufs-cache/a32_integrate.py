"""Integrate into the disposable lsd1 XNU assembly only."""
from pathlib import Path
import re,shutil,sys,hashlib
here=Path(__file__).resolve().parent

def bind_memdev(s):
    def edit(before,after):
        nonlocal s
        if s.count(before)!=1: raise ValueError('memdev anchor: '+repr(before))
        s=s.replace(before,after)
    edit('\nmdevadd_internal(int devid,','\na31_add_body(int devid,')
    marker='\ndev_t\nmdevadd(int devid,'
    edit(marker,'\n#define A31_DUAL 1\n#define A31_REMOVE_BOUND 1\n#include "a31_gate.inc"\n'+marker)
    edit('\nvoid\nmdevremoveall(void)\n{','\nstatic void\na31_remove_body(void)\n{')
    # Undo the first devfs node if allocating the second one failed.
    marker='printf("mdevadd: devfs_make_node for character failed!\\n");'
    edit(marker,marker+'''
        if (devid == 3 && ops != NULL) {
            devfs_remove(mdev[devid].mdbdevb);
            mdev[devid].mdbdevb = NULL;
            mdev[devid].mdBDev = mdev[devid].mdCDev = 0;
        }''')
    if s.count('mdevadd_internal(')!=2 or s.count('a31_add_body(')!=1:
        raise ValueError('registration entry drift')
    return s

def main(x):
    b=x/'bsd/dev'
    u=x/'iokit/Kernel/houji-ufs-root'
    f=x/'bsd/conf/files'
    md=b/'memdev.c'
    if hashlib.sha256((u/'HoujiUfsRead.cpp').read_bytes()).hexdigest()!='52bf14df30abed3c59545d536b5eb5951a888dad251b785721e3ec798a8b3ce3':
        raise ValueError('lsd1 attachment source differs')
    if 'bsd/dev/houji_usb_debug.c' not in f.read_text() or 'houji_a32_status.c' in f.read_text():
        raise ValueError('unexpected device inputs')
    # Observe only the successful read-open return. No authorization edits.
    vn=x/'bsd/vfs/vfs_vnops.c'
    before=vn.read_text()
    # apple-xnu ac9718fb (used by ci/houji-public-ram/assemble.sh).
    anchor='\t*fmodep = fmode;\n\tnameidone(ndp);\n\treturn 0;'
    finish='error = vn_open_auth_finish(vp, fmode, ctx);'
    if before.count(anchor)!=1 or before.count(finish)!=1 or before.index(anchor)<before.index(finish):
        raise ValueError('open completion anchor drift')
    hook='\tif ((fmode & FREAD) && !(fmode & O_EVTONLY)) {\n\t\textern void a41_observe_open(vnode_t);\n\t\ta41_observe_open(vp);\n\t}\n'
    vn.write_text(before.replace(anchor,hook+anchor))
    code=bind_memdev(md.read_text())
    for k in ['a31_gate.inc','a32_status.h','houji_a32_status.c']:
        shutil.copyfile(here/k,b/k)
    for k in ['a31_frames.inc','a31_io.inc','a31_pins.h','a32_status.h']:
        shutil.copyfile(here/k,u/k)
    md.write_text(code)
    with f.open('a') as stream:stream.write('\nbsd/dev/houji_a32_status.c standard\n')
    print('resource-a32: bound memdev, device arbiter and passive observer')
if __name__=='__main__':main(Path(sys.argv[1]))
