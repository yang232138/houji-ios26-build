import json,sys
from pathlib import Path
P=Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6')
sys.path.insert(0,'/mnt/d/Codex/2026-12-14/xiaomi-14-houji-soc-snapdragon-8/work')
from houji_darwinboot_root import verify_root_file,verify_darwinboot_root
h=json.loads((P/'work/a481/hfs.json').read_text())
efi=(P/'work/a481/darwinboot-stage/darwinboot/Build/DarwinBoot/DEBUG_CLANGPDB/AARCH64/DarwinBoot.efi').read_bytes()
print('root verify',verify_root_file(P/'work/a481/root.hfs',h))
print('boot verify',verify_darwinboot_root(efi,h))
print('efi bytes',len(efi))
