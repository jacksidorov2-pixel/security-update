#!/usr/bin/env python3
"""Check exact production LaunchAgent argv, including Unicode/XML paths."""
import json, plistlib, subprocess, sys, tempfile
from pathlib import Path

TEMPLATE=Path('deploy/ru.isec.update.agent.plist')
RENDER=Path('deploy/macos-render-launchagent.pl')
BINARY='/Library/PrivilegedHelperTools/ru.isec.update.agent'
with tempfile.TemporaryDirectory() as work:
    plist=Path(work)/'agent.plist'
    for home in ('/Users/Employee', '/Users/Employee & <QA> "Иван"'):
        raw=subprocess.check_output(['perl',RENDER,TEMPLATE,home])
        plist.write_bytes(raw)
        data=plistlib.loads(raw)
        expected=[BINARY,'run','--config',home+'/.config/isec-update/agent.json']
        assert data['ProgramArguments']==expected,data
        assert data['StandardOutPath']==home+'/Library/Logs/ISEC Update/agent.log'
        assert data['StandardErrorPath']==home+'/Library/Logs/ISEC Update/agent.err.log'
        assert data['KeepAlive'] and data['RunAtLoad'] and data['LimitLoadToSessionType']=='Aqua'
        if sys.platform=='darwin':
            subprocess.run(['plutil','-lint',plist],check=True)
            actual=json.loads(subprocess.check_output(['plutil','-extract','ProgramArguments','json','-o','-',plist]))
            assert actual==expected,actual
            # Reproduce the old mutation for diagnostics, without relying on
            # the host OS exhibiting the same plutil bug as every client.
            legacy=Path(work)/'legacy.plist';legacy.write_bytes(TEMPLATE.read_bytes())
            subprocess.run(['plutil','-replace','ProgramArguments.3','-string',expected[-1],legacy],check=True)
            print('Old plutil mutation argv:',plistlib.loads(legacy.read_bytes())['ProgramArguments'])
    for invalid in ('','relative','/','/Users/bad\npath'):
        assert subprocess.run(['perl',RENDER,TEMPLATE,invalid],capture_output=True).returncode!=0
    assert 'plutil -replace ProgramArguments.3' not in Path('deploy/install-macos-online.sh').read_text()
    assert 'plutil -replace ProgramArguments.3' not in Path('deploy/install-macos-agent.sh').read_text()
print('PASS: exact four LaunchAgent arguments and safe XML paths',flush=True)
