"""Host-only checks against a regular 32 GiB HFSX file. Linux + OpenSSL."""
import subprocess
import sys
import tempfile
from pathlib import Path
from volumes import geometry

here = Path(__file__).parent
staging, candidate = map(Path, sys.argv[1:])
assert __debug__ and candidate.is_file()
info = geometry(candidate, 32)
if info['header_diffs']:
    raise SystemExit("headers disagree, preserve and inspect both")
code=(here/'test.cpp').read_text().split('int main()')[0]
code+="""
int main(int argc,char **argv){
 assert(argc==2);
 auto *file=fopen(argv[1],"rb");
 assert(file);
 for(unsigned long long off:{1024ULL,(1ULL<<35)-1024}) {
  assert(!fseeko(file,off,SEEK_SET));
  assert(fread(dst,1,512,file)==512);
  assert(volume(dst));
 }
 Reader disk{rootOffset,false,true};
 auto reader=[file](unsigned page,uint8_t *p){
    return page>=rootOffset && page-rootOffset<pages &&
     !fseeko(file,uint64_t(page-rootOffset)*4096,SEEK_SET) && fread(p,1,4096,file)==4096;
 };
 for(auto pos:{1023ULL,(1ULL<<32)-31,(1ULL<<35)-9000ULL}){
    assert(!disk.read(pos,dst,9000,0,scratch,reader));
    uint8_t expected[9000];
    assert(!fseeko(file,pos,SEEK_SET) && fread(expected,1,9000,file)==9000);
    assert(!memcmp(expected,dst,9000));
 }
 puts("PASS 32 GiB HFSX primary, alternate, odd 9000 B, crossing 4 GiB, last 9000 B");
}
"""
with tempfile.TemporaryDirectory() as tmp:
    cc=Path(tmp)/'volumeio.cpp'
    cc.write_text('#include <initializer_list>\n'+code)
    exe=cc.with_suffix('.host')
    subprocess.run(['clang++','-std=c++17','-I',staging,cc,'-lcrypto','-o',exe],check=True)
    subprocess.run([exe,candidate],check=True)
