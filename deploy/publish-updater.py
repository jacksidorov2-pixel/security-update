#!/usr/bin/env python3
"""Publish one approved Bash updater. The Ed25519 private key stays with the publisher."""
import argparse
import grp
import json
import os
import subprocess
import tempfile
from pathlib import Path

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--script', required=True, type=Path)
p.add_argument('--key', required=True, type=Path)
p.add_argument('--output', required=True, type=Path)
p.add_argument('--group', help='group with read access to output (default: publisher only)')
args = p.parse_args()
raw = args.script.read_bytes()
if not raw or len(raw) > 512*1024 or b'\x00' in raw:
    p.error('script must be nonempty UTF-8, max 512 KiB, no NUL')
script = raw.decode('utf-8')
der = subprocess.check_output(['openssl','pkey','-in',str(args.key),'-pubout','-outform','DER'])
prefix = bytes.fromhex('302a300506032b6570032100')
if len(der) != len(prefix)+32 or not der.startswith(prefix):
    p.error('expected an Ed25519 signing key')
public = der[len(prefix):].hex()
# Sign exactly the bytes placed in the JSON, avoiding any concurrent changes to the source file.
with tempfile.TemporaryDirectory() as work:
    src = Path(work)/'script'
    src.write_bytes(raw)
    signature = subprocess.check_output(['openssl','pkeyutl','-sign','-rawin','-inkey',str(args.key),'-in',str(src)])
    if len(signature)!=64:
        raise RuntimeError('invalid Ed25519 signature length')
bundle = json.dumps({'public_key':public,'signature':signature.hex(),'script':script}, ensure_ascii=False).encode('utf-8')
if len(bundle)>4*1024*1024:
    p.error('bundle too large')
# Atomic replacement; private key is never included.
with tempfile.NamedTemporaryFile(dir=args.output.parent, prefix='.updater-', delete=False) as out:
    tmp = Path(out.name)
    try:
        if args.group:
            os.fchown(out.fileno(), -1, grp.getgrnam(args.group).gr_gid)
            os.fchmod(out.fileno(), 0o640)
        out.write(bundle)
        out.flush()
        os.fsync(out.fileno())
        os.replace(tmp, args.output)
    finally:
        if tmp.exists():
            tmp.unlink()
print('Updater public key (not secret): ' + public)
