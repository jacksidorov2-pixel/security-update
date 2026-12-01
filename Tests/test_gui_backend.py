#!/usr/bin/env python3
"""Offline regression tests. Substitute mock system binaries in a temporary copy only."""
import os
import pathlib
import queue
import shutil
import subprocess
import tempfile
import threading
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
src = (ROOT / 'Resources/macos-security-update.sh').read_text()
base = Path(tempfile.mkdtemp(prefix='isec-gui-test-'))
CLEAN = 'Software Update Tool\nFinding available software\nNo new software available.\n'
MAJOR = ('Software Update found the following new or updated software:\n'
         '* Label: macOS Golden Gate 27.2-26B123\n'
         '    Title: macOS Golden Gate 27.2, Version: 27.2, Size: 123K, Action: restart,\n')
MINOR = ('Software Update found the following new or updated software:\n'
         '* Label: macOS Tahoe 26.7.3-25G123\n'
         '    Title: macOS Tahoe 26.7.3, Version: 26.7.3, Size: 123K, Action: restart,\n')


def run_case(case, updates, answers, expected_rc, expected_detail, expected_prompts,
             brew_state='', manual=False, report='sent', osascript_fail=False,
             scan_fail=False, config_state='valid'):
    root = base / case
    root.mkdir()
    mocks = root / 'mock'
    mocks.mkdir()
    apps = root / 'Applications'
    apps.mkdir()
    home = root / 'home'
    home.mkdir()
    config = home / 'Library/Application Support/ISEC'
    config.mkdir(parents=True)
    if config_state != 'missing':
        (config / 'webhook.conf').write_text(
            'https://example.invalid/webhook/test\n' if config_state == 'valid' else 'http://example.invalid/webhook/test\n')
    webhook_log = root / 'webhook'
    calls = root / 'calls'
    state = root / 'state'
    state.write_text('26.6.1')
    fixture = root / 'apple'
    fixture.write_text(updates)

    def stub(name, text):
        p = mocks / name
        p.write_text('#!/bin/bash\n' + text + '\n')
        p.chmod(0o755)
        return str(p)

    stub('uname', 'echo Darwin')
    stub('scutil', 'echo MAC-GUI-TEST')
    stub('sw_vers', f'cat "{state}"')
    stub('softwareupdate', f'''echo "softwareupdate $*" >> "{calls}"
if [[ "$1" == --list ]]; then cat "{fixture}"; {'exit 1' if scan_fail else 'exit 0'}; fi
exit 1''')
    stub('curl', f'''printf "%s\\n" "$@" >> "{webhook_log}"
{'exit 22' if report == 'failed' else 'exit 0'}''')
    stub('sudo', f'echo "UNEXPECTED SUDO $*" >> "{calls}"; exit 91')
    stub('osascript', f'''printf '%s\\n' "$@" >> "{calls}"
[[ -z "${{ISEC_UI_TOKEN:-}}" ]] || exit 92
{'exit 1' if osascript_fail else 'echo 27.2 > "'+str(state)+'"; exit 0'}''')
    if brew_state:
        stub('brew', f'''echo "brew $*" >> "{calls}"
[[ -z "${{ISEC_UI_TOKEN:-}}" ]] || exit 92
case "$1" in
list) echo google-chrome;;
update) exit 0;;
outdated) {'echo google-chrome' if brew_state=='outdated' else 'exit 0'};;
upgrade) exit 0;;
*) exit 1;;
esac''')
    if manual:
        (apps / 'Firefox.app').mkdir()
    substitutions = {
        "'/Library/Application Support/ISEC/webhook.conf'": "'" + str(root / 'absent-global-config') + "'",
        '/usr/bin/uname': str(mocks / 'uname'),
        '/usr/sbin/scutil': str(mocks / 'scutil'),
        '/usr/bin/sw_vers': str(mocks / 'sw_vers'),
        '/usr/sbin/softwareupdate': str(mocks / 'softwareupdate'),
        '/usr/bin/curl': str(mocks / 'curl'),
        '/usr/bin/sudo': str(mocks / 'sudo'),
        '/usr/bin/osascript': str(mocks / 'osascript'),
        '/opt/homebrew/bin/brew': str(mocks / 'brew'),
        '/usr/local/bin/brew': str(mocks / 'brew'),
        '/opt/homebrew/bin/mas': str(mocks / 'mas'),
        '/usr/local/bin/mas': str(mocks / 'mas'),
        '/Applications': str(apps),
        '/Library/Application Support/Microsoft/MAU2.0/Microsoft AutoUpdate.app/Contents/MacOS/msupdate': str(mocks / 'mau'),
    }
    script = src
    for original, new in substitutions.items():
        script = script.replace(original, new)
    file = root / 'test.sh'
    file.write_text(script)
    token = str(uuid.uuid4())
    proc = subprocess.Popen(
        ['/bin/bash', str(file), '--gui'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True, encoding='utf-8', bufsize=1,
        env={**os.environ, 'HOME': str(home), 'TERM': 'dumb', 'NO_COLOR': '1', 'ISEC_UI_TOKEN': token, 'ISEC_WEBHOOK_FILE': ''},
    )
    q = queue.Queue()

    def reader():
        for line in proc.stdout:
            q.put(line)
        q.put(None)

    threading.Thread(target=reader, daemon=True).start()
    events = []
    transcript = []
    questions = []
    reply_index = 0
    try:
        while True:
            line = q.get(timeout=12)
            if line is None:
                break
            transcript.append(line)
            fields = line.rstrip('\r\n').split('|', 3)
            if len(fields) == 4 and fields[:2] == ['ISEC', token]:
                key, value = fields[2:]
                events.append((key, value))
                if key == 'question':
                    questions.append(value)
                    assert reply_index < len(answers), (case, questions, transcript)
                    proc.stdin.write(answers[reply_index] + '\n')
                    proc.stdin.flush()
                    reply_index += 1
        rc = proc.wait(timeout=5)
        assert rc == expected_rc, (case, rc, transcript)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    assert questions == expected_prompts, (case, questions, transcript)
    assert ('detail', expected_detail) in events, (case, events)
    assert ('report', report) in events, (case, events)
    assert ('exit_code', str(expected_rc)) in events, (case, events)
    body = calls.read_text() if calls.exists() else ''
    assert 'UNEXPECTED SUDO' not in body, (case, body)
    if report == 'not_sent' or config_state != 'valid':
        assert not webhook_log.exists()
    else:
        sent = webhook_log.read_text()
        assert sent.count('event=macos_update_attempt') == 1
        assert 'https://example.invalid/webhook/test' in sent
        assert 'network_access=corporate_vpn_or_office' in sent
        assert f'status_detail={expected_detail}' in sent
    if case == 'major_full':
        assert 'quoted form of updateLabel' in body
        assert 'do shell script cmd with administrator privileges' in body
        assert 'macOS Golden Gate 27.2-26B123' in body
    if case == 'major_minor':
        assert 'with administrator privileges' not in body
    print(f'PASS {case}: questions={questions}, exit={expected_rc}, report={report}')

try:
    run_case('clean', CLEAN, ['1'], 0, 'no_updates_available', ['network'])
    run_case('network_refused', CLEAN, ['2'], 3, 'cancelled', ['network'], report='not_sent')
    run_case('major_minor', MAJOR, ['1','1'], 0, 'no_eligible_updates', ['network','mode'])
    run_case('major_full', MAJOR, ['1','2','1'], 0, 'commands_completed', ['network','mode','confirm'])
    run_case('apps_clean', CLEAN, ['1'], 0, 'no_updates_available', ['network'], brew_state='clean')
    run_case('apps_outdated', CLEAN, ['1','1'], 0, 'commands_completed', ['network','confirm'], brew_state='outdated')
    run_case('manual_unverified', CLEAN, ['1'], 4, 'no_eligible_updates_manual_review', ['network'], manual=True)
    run_case('apple_error', 'error\n', ['1'], 1, 'apple_scan_failed', ['network'], scan_fail=True)
    run_case('config_missing', CLEAN, ['1'], 0, 'no_updates_available', ['network'], report='failed', config_state='missing')
    run_case('config_invalid', CLEAN, ['1'], 0, 'no_updates_available', ['network'], report='failed', config_state='invalid')
    run_case('report_failed', CLEAN, ['1'], 0, 'no_updates_available', ['network'], report='failed')
    run_case('admin_refused', MAJOR, ['1','2','1'], 1, 'some_commands_failed', ['network','mode','confirm'], osascript_fail=True)
    run_case('install_cancelled', MINOR, ['1','1','2'], 2, 'cancelled', ['network','mode','confirm'])
finally:
    shutil.rmtree(base)
