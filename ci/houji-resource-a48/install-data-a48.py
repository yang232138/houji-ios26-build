#!/usr/bin/env python3
from pathlib import Path
import hashlib, json, shutil
W = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a48')
prior = Path('/mnt/d/Codex/2026-12-18/14-houji-sm8650-ios-26-6/work/a47/data-a47.hfs')
dst = W/'data-a48.hfs'
assert hashlib.sha256(prior.read_bytes()).hexdigest() == '35a25831550678e0dbabe69d403c3c1b963ab4c6a8196149775c4fb98ceeadb9'
assert not dst.exists()
shutil.copyfile(prior, dst)
rec = dict(data_sha256=hashlib.sha256(dst.read_bytes()).hexdigest(), data_bytes=dst.stat().st_size,
           prior_data_sha256=hashlib.sha256(prior.read_bytes()).hexdigest(),
           note='A4.8 Data bytes identical to A4.7; no Data alterations.')
(W/'data-install.json').write_text(json.dumps(rec, indent=2)+'\n')
print(json.dumps(rec, indent=2))
