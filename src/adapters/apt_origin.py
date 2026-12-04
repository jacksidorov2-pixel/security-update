"""Read-only Debian candidate scope from python-apt. No refresh or writes."""
import apt
import json
import sys

def suite_for(version, suite):
    if version is None:
        return None
    origins = []
    for origin in version.origins:
        # dpkg status itself isn't a repository.
        if origin.archive == 'now' and not origin.site and not origin.origin:
            continue
        if not (origin.trusted and origin.origin == 'Debian' and
                origin.codename in (suite, suite+'-security', suite+'-updates')):
            return None
        origins.append(origin.codename)
    return sorted(set(origins))[0] if origins else None

def collect(suite):
    rows = []
    cache = apt.Cache()
    for package in cache:
        if not package.is_installed or not package.is_upgradable:
            continue
        candidate = package.candidate
        installed = package.installed
        channel = suite_for(candidate, suite)
        if not channel or candidate.architecture != installed.architecture:
            continue
        rows.append(dict(name=package.shortname+':'+candidate.architecture,
                         installed=installed.version, target=candidate.version,
                         source_package=candidate.source_name,
                         source_version=candidate.source_version, suite=channel))
        if len(rows) > 25000:
            raise ValueError('candidate evidence limit')
    return rows

if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ('bullseye','bookworm','trixie'):
        raise SystemExit(2)
    print(json.dumps(collect(sys.argv[1]), separators=(',', ':')))
