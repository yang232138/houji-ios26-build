"""Exercise the U3.1 admission rules with computer-only GPT and HFSX fixtures."""
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
here=Path(__file__).resolve().parent
compiled, observed, rehearsal, candidate=map(Path,sys.argv[1:])
assert __debug__ and all(p.is_file() and not p.is_symlink() for p in (observed,rehearsal,candidate))
assert observed.stat().st_size==rehearsal.stat().st_size==28672
assert observed.resolve()!=rehearsal.resolve() and candidate.stat().st_size==1<<35
code=(here/'test.cpp').read_text().split('int main()')[0]
code+="""
void pair(FILE *f){
 assert(fread(scratch,1,4096,f)==4096);
 for(auto p:{m.header,m.entries,m.copy,m.backup}){
   size_t n=(p==m.entries || p==m.copy)?8192:4096;
   assert(fread(p,1,n,f)==n);
 }
 assert(fgetc(f)==EOF);
 assert(m.inspect());
}
int main(int argc,char **argv){
 assert(argc==4);
 FILE *a=fopen(argv[1],"rb"),*b=fopen(argv[2],"rb"),*c=fopen(argv[3],"rb");
 assert(a && b && c);
 Pins trial{};
 pair(a);
 assert(!m.unixnu && !admit(m,trial));
 pair(b);
 assert(m.unixnu==1);
 assert(!admit(m,trial));
 unsigned hits=0;
 for(int i=0;i<64;i++){
  auto *e=m.entries+i*128;
  if(!Metadata::label(e,"unixnu"))continue;
  assert(i>33);
  hits++;
  trial.first=houjiLe64(e+32);
  trial.userdataEnd=houjiLe64(m.entries+4096+40);
  memcpy(trial.guid,e+16,16);
  memcpy(trial.type,e,16);
 }
 assert(hits==1);
 usbCacheSha256(m.header,pageBytes,trial.primary);
 usbCacheSha256(m.backup,pageBytes,trial.peer);
 usbCacheSha256(m.entries,tableBytes,trial.entries);
 assert(!fseeko(c,1024,SEEK_SET) && fread(dst,1,512,c)==512 && volume(dst));
 usbCacheSha256(dst,512,trial.volume);
 assert(admit(m,trial) && matches(dst,512,trial.volume));
 for(auto field:{trial.guid,trial.type,trial.primary,trial.peer,trial.entries}){
  field[0]^=1;
  assert(!admit(m,trial));
  field[0]^=1;
 }
 trial.first++;
 assert(!admit(m,trial));
 trial.first--;
 trial.userdataEnd++;
 assert(!admit(m,trial));
 trial.userdataEnd--;
 dst[27]^=64;
 assert(!matches(dst,512,trial.volume));
 rewind(a);pair(a);
 assert(!admit(m,trial));
 printf("PASS verified 4Kn pair, observed media rejected, host-only mock accepted, stale identity rejected\\n");
}
"""
with TemporaryDirectory() as temp:
 cpp=Path(temp)/'io.cpp'
 cpp.write_text('#include <initializer_list>\n'+code)
 exe=cpp.with_suffix('.host')
 run(['clang++','-std=c++17','-O2','-I',compiled,cpp,'-lcrypto','-o',exe],check=True)
 run([exe,observed,rehearsal,candidate],check=True)
