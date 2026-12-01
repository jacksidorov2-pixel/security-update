#!/usr/bin/env python3
"""Offline simulation; all writes and system calls go to temporary fixtures."""
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile

SOURCE = Path(__file__).with_name('install-and-launch.sh').read_text()
APP = 'ISEC Security Update Center.app'
URL = 'https://example.invalid/releases/isec.zip'
TEAM = 'ABC1234567'
VERSION = '0.1.0'
USER = 'employee'
CFG = 'https://example.invalid/webhook/test\n'


def run_case(name, existing=False, config=True, mismatch=False, gatekeeper=False,
             wrong_user=False, probe=False, bad_config=False, bad_signature=False):
    with tempfile.TemporaryDirectory(prefix='isec-bootstrap-test-') as td:
        root = Path(td)
        apps = root / 'Applications'
        cfg_dir = root / 'configuration'
        tmp = root / 'tmp'
        mocks = root / 'mock'
        for p in (apps, tmp, mocks):
            p.mkdir()
        archive = root / 'approved.zip'
        with zipfile.ZipFile(archive, 'w') as z:
            z.writestr(APP + '/Contents/Info.plist', 'test plist fixture')
            z.writestr(APP + '/Contents/MacOS/ISECUpdateCenter', 'test binary fixture')
            z.writestr('ISEC-webhook.conf', CFG)
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        if existing:
            with zipfile.ZipFile(archive) as z:
                z.extractall(apps)
            (apps / 'ISEC-webhook.conf').unlink()
            if config:
                cfg_dir.mkdir()
                (cfg_dir / 'webhook.conf').write_text('http://bad.invalid\n' if bad_config else CFG)
        log = root / 'calls'
        stubs = {
            'uname': '#!/bin/sh\necho Darwin\n',
            'stat': """#!/bin/bash
case "$3" in
/dev/console) if [[ "$2" == %u ]]; then echo 501; else echo employee; fi;;
*) if [[ "$2" == %u ]]; then echo 0; else echo 755; fi;;
esac
""",
            'id': '#!/bin/sh\necho 501\n',
            'launchctl': f'#!/bin/bash\nprintf "launchctl %s\\n" "$*" >> "{log}"\nexit 0\n',
            'PlistBuddy': '#!/bin/bash\nif [[ "$2" == *CFBundleIdentifier ]]; then echo tech.itrf.isec.updatecenter; else echo 0.1.0; fi\n',
            'codesign': '#!/bin/sh\nexit ' + ('1' if bad_signature else '0') + '\n',
            'spctl': '#!/bin/sh\nexit ' + ('1' if gatekeeper else '0') + '\n',
            'curl': f'''#!/bin/bash
echo curl >> "{log}"
while [[ "$1" != --output ]]; do shift; done
cp "{archive}" "$2"
''',
            'ditto': f'''#!/usr/bin/env python3
import sys, shutil, zipfile
if sys.argv[1:3] == ["-x", "-k"]:
    with zipfile.ZipFile(sys.argv[3]) as z: z.extractall(sys.argv[4])
else: shutil.copytree(sys.argv[1], sys.argv[2])
''',
            'install': '#!/usr/bin/env python3\nimport sys, pathlib, shutil\nif "-d" in sys.argv: pathlib.Path(sys.argv[-1]).mkdir(parents=True,exist_ok=True)\nelse: shutil.copyfile(sys.argv[-2],sys.argv[-1])\n',
        }
        paths = {
            '/usr/bin/uname': 'uname', '/usr/bin/stat': 'stat', '/usr/bin/id': 'id',
            '/bin/launchctl': 'launchctl', '/usr/libexec/PlistBuddy': 'PlistBuddy',
            '/usr/bin/codesign': 'codesign', '/usr/sbin/spctl': 'spctl',
            '/usr/bin/curl': 'curl', '/usr/bin/ditto': 'ditto', '/usr/bin/install': 'install',
        }
        for k, v in stubs.items():
            p = mocks / k
            p.write_text(v)
            p.chmod(0o755)
        # Unique test paths, replacing only the actual production path literals.
        src = SOURCE.replace('/Library/Application Support/ISEC', str(cfg_dir)).replace('/Applications', str(apps)).replace('/private/tmp/isec-bootstrap.', str(tmp / 'isec-bootstrap.'))
        src = src.replace('[[ "$EUID" == 0 ]]', '[[ 0 == 0 ]]')
        for original, stub in paths.items():
            src = src.replace(original, str(mocks / stub))
        script = root / 'test.sh'
        script.write_text(src)
        args = ['--probe'] if probe else ['--deploy', 'different' if wrong_user else USER, URL, '0'*64 if mismatch else sha, TEAM, VERSION]
        r = subprocess.run(['/bin/bash', str(script), *args], capture_output=True, text=True, timeout=10)
        calls = log.read_text() if log.exists() else ''
        expected_success = not (mismatch or gatekeeper or wrong_user or bad_config or bad_signature)
        assert (r.returncode == 0) == expected_success, (name, r.returncode, r.stdout, r.stderr)
        if probe:
            assert 'Calculator' in calls and 'curl' not in calls
        elif expected_success:
            assert 'launch_requested' in r.stdout and 'open -a' in calls
            assert (apps / APP).is_dir() and (cfg_dir / 'webhook.conf').read_text() == CFG
            assert ('curl' in calls) == (not existing or not config)
        else:
            assert 'open -a' not in calls
            if not existing:
                assert not (apps / APP).exists()
        print('PASS', name)


if __name__ == '__main__':
    run_case('first_install')
    run_case('reuse_existing', existing=True)
    run_case('restore_config', existing=True, config=False)
    run_case('hash_mismatch', mismatch=True)
    run_case('untrusted_gatekeeper', gatekeeper=True)
    run_case('invalid_signing_identity', bad_signature=True)
    run_case('wrong_console_user', wrong_user=True)
    run_case('bad_existing_config', existing=True, bad_config=True)
    run_case('probe', probe=True)
