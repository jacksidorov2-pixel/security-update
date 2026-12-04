#!/usr/bin/env python3
"""Reject build-host dylibs in distributed Mac executables.

The Mach-O loader resolves absolute install names regardless of PATH.
Testing --version on a Homebrew-equipped CI host is insufficient.
Only absolute Apple system libraries/frameworks are accepted. XZ must
be statically linked, even if a system liblzma happens to be present.
"""
import argparse
import re
import subprocess
from pathlib import PurePosixPath

DEPENDENCY = re.compile(r'^\s*(.+?)\s+\(compatibility version [^,]+, current version [^)]+\)(?:\s*.*)?$')
SYSTEM_PREFIXES = ('/usr/lib/', '/System/Library/')

def validate_links(output):
    lines = output.splitlines()
    if not lines or not lines[0].endswith(':'):
        raise ValueError('otool did not return a Mach-O dependency list')
    dependencies = []
    for line in lines[1:]:
        if not line.strip():
            continue
        match = DEPENDENCY.fullmatch(line)
        if not match:
            raise ValueError(f'Unrecognized otool dependency: {line}')
        name = match[1]
        if (not name.startswith(SYSTEM_PREFIXES)
                or '..' in PurePosixPath(name).parts
                or PurePosixPath(name).name.lower().startswith('liblzma')):
            raise ValueError(f'Non-portable dynamic library: {name}')
        dependencies.append(name)
    if not dependencies:
        raise ValueError('No Mach-O dynamic dependencies listed')
    return dependencies

def validate_rpaths(output):
    rpath = False
    for line in output.splitlines():
        s = line.strip()
        if s.startswith('cmd '):
            rpath = s == 'cmd LC_RPATH'
        elif rpath and s.startswith('path '):
            name = s.removeprefix('path ').rsplit(' (offset ', 1)[0]
            if not name.startswith(SYSTEM_PREFIXES) or '..' in PurePosixPath(name).parts:
                raise ValueError(f'Non-portable Mach-O rpath: {name}')
            rpath = False

def self_test():
    def fixture(name):
        return f'agent:\n\t{name} (compatibility version 1.0.0, current version 1.0.0)\n'
    assert validate_links(fixture('/usr/lib/libSystem.B.dylib')) == ['/usr/lib/libSystem.B.dylib']
    assert validate_links(fixture('/System/Library/Frameworks/Security.framework/Versions/A/Security'))
    for path in ('/opt/homebrew/opt/xz/lib/liblzma.5.dylib',
                 '/usr/local/opt/xz/lib/liblzma.5.dylib',
                 '/usr/lib/liblzma.5.dylib',
                 '@rpath/libfoo.dylib', '@loader_path/libfoo.dylib',
                 '/usr/lib/../../opt/local/libfoo.dylib',
                 '/Users/runner/build/libfoo.dylib'):
        try:
            validate_links(fixture(path))
        except ValueError:
            pass
        else:
            raise AssertionError(f'Accepted non-portable library: {path}')
    try:
        validate_rpaths('Load command 1\n cmd LC_RPATH\n path /opt/homebrew/lib (offset 12)\n')
    except ValueError:
        pass
    else:
        raise AssertionError('Accepted Homebrew LC_RPATH')
    print('PASS: Mach-O linkage checker rejects Homebrew XZ, external dylibs and rpaths')

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--self-test', action='store_true')
    parser.add_argument('binaries', nargs='*')
    args = parser.parse_args()
    if args.self_test:
        self_test()
    if not args.binaries and not args.self_test:
        parser.error('specify at least one Mach-O binary')
    for binary in args.binaries:
        try:
            links = subprocess.check_output(['/usr/bin/otool', '-L', binary], text=True)
            print(links, end='', flush=True)
            deps = validate_links(links)
            commands = subprocess.check_output(['/usr/bin/otool', '-l', binary], text=True)
            validate_rpaths(commands)
            print(f'PASS: {binary}: {len(deps)} Apple system dependencies; no dynamic XZ or Homebrew')
        except (ValueError, subprocess.CalledProcessError, OSError) as exc:
            parser.exit(1, f'ERROR: {binary}: {exc}\n')

if __name__ == '__main__':
    main()
