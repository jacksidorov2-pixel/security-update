"""Embedded in the signed ISEC agent. Uses the system DNF4 Python API.
No commands, executable paths, repositories or configuration supplied remotely.
"""
import contextlib
import json
import os
import sys
import dnf
import dnf.cli.cli
import dnf.cli.commands.upgrade
import dnf.transaction

def nevra(pkg):
    return '%s-%s:%s-%s.%s' % (pkg.name, pkg.epoch or 0, pkg.version, pkg.release, pkg.arch)

def spec(update, field):
    name, arch = update['name'].rsplit('.', 1)
    return '%s-%s.%s' % (name, update[field], arch)

def actions(base):
    allowed = {
        dnf.transaction.PKG_INSTALL: 'Install',
        dnf.transaction.PKG_UPGRADE: 'Upgrade',
        dnf.transaction.PKG_UPGRADED: 'Replaced',
    }
    rows = []
    for item in base.transaction:
        if item.action not in allowed:
            raise RuntimeError('DNF4 contains an unsupported RPM action: %s' % item.action)
        row = {'action': allowed[item.action], 'nevra': nevra(item.pkg)}
        if row['action'] != 'Replaced':
            row['repo_id'] = item.pkg.reponame
            row['source_rpm'] = getattr(item.pkg, 'sourcerpm', None)
            row['vendor'] = getattr(item.pkg, 'vendor', None)
        rows.append(row)
    return rows

def verify_pins(plan, rows):
    for update in plan['updates']:
        pin = update.get('rpm_pin')
        if not pin:
            continue
        matching = [r for r in rows if r['action'] == 'Upgrade' and r['nevra'] == spec(update, 'target')]
        if len(matching) != 1:
            raise RuntimeError('Pinned RPM missing from resolved DNF4 transaction')
        row = matching[0]
        src = row.get('source_rpm') or ''
        source = src[:-8].rsplit('-', 2)[0] if src.endswith('.src.rpm') and src.count('-') >= 2 else ''
        if row.get('repo_id') != pin['repo'] or source != pin['source_package'] or row.get('vendor') != pin['vendor']:
            raise RuntimeError('Pinned RPM repository or source metadata changed: %s' % update['name'])

def expected_actions(plan):
    result = []
    for update in plan['updates']:
        if update['installed']:
            result.append(('Upgrade', spec(update, 'target')))
            result.append(('Replaced', spec(update, 'installed')))
        else:
            result.append(('Install', spec(update, 'target')))
    return sorted(result)

def main():
    request = json.load(sys.stdin)
    original, effective = request['original'], request['effective']
    applying = effective is not None
    if applying and os.geteuid() != 0:
        raise RuntimeError('DNF4 apply requires root')
    if not original['updates'] or any(not u['installed'] for u in original['updates']):
        raise RuntimeError('DNF4 requires originally approved upgrades')
    args = [
        '-y', '--setopt=gpgcheck=1', '--setopt=localpkg_gpgcheck=1',
        '--setopt=obsoletes=0', '--setopt=install_weak_deps=False',
        '--setopt=installonly_limit=0', '--setopt=strict=True',
        'upgrade'
    ] + [spec(u, 'target') for u in original['updates']]
    # DNF's standard CLI configures cache, repository credentials, excludes,
    # modularity and plugins (including versionlock). Only resolver is used
    # without privilege. No do_transaction() in planning mode.
    with contextlib.redirect_stdout(sys.stderr):
        with dnf.cli.cli.BaseCli() as base:
            cli = dnf.cli.cli.Cli(base)
            cli.configure(args)
            if not isinstance(cli.command, dnf.cli.commands.upgrade.UpgradeCommand):
                raise RuntimeError('DNF4 upgrade command was redirected')
            if base.conf.installroot != '/' or base.conf.downloadonly or set(base.conf.tsflags) - {'nodocs'}:
                raise RuntimeError('Unsupported local DNF4 transaction configuration')
            for repo in base.repos.iter_enabled():
                repo.gpgcheck = True
            base.conf.localpkg_gpgcheck = True
            if applying:
                cli.run()
            else:
                # DemandSheet properties are write-once in DNF4. The CLI
                # upgrade command demands root only for running a transaction.
                # Load the same configured sack and mark typed upgrades via
                # the official read-only API, without overwriting its demand.
                base.fill_sack(load_system_repo=True, load_available_repos=True)
                cli.command.run()
            if not base.resolve(allow_erasing=False):
                raise RuntimeError('DNF4 resolved an empty transaction')
            cli.command.run_resolved()
            rows = actions(base)
            verify_pins(original, rows)
            if applying:
                actual = sorted((r['action'], r['nevra']) for r in rows)
                if actual != expected_actions(effective):
                    raise RuntimeError('DNF4 transaction changed after consent; no installation started')
                # Same resolved transaction, normal RPM test/lock and GPG
                # validation. Do not feed another generic CLI upgrade.
                base.do_transaction()
    print(json.dumps({'version': '1.0', 'rpms': rows}))

if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        print('DNF4: %s' % error, file=sys.stderr)
        sys.exit(1)
