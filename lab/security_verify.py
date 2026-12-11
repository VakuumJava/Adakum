"""Real local analyzers on synthetic fixtures; optional live health-gated rollback.

Run from the repo: .lab/security-tools/bin/python -m lab.security_verify [--live]
No fixture is executed. The live check modifies only Alpha's training DEBUG setting.
"""
import argparse
import copy
import http.cookiejar
import json
from pathlib import Path
import time
import urllib.request

from adkit.agent import cli, probe, tooling
from adkit.common import diffs
from lab import manage as lab


FIXTURES = {
    'unsafe.py': '''from flask import request
import yaml
def query(db):
    name = request.args.get('name')
    db.execute("SELECT name FROM items WHERE name = '" + name + "'")
    return yaml.load(name, Loader=yaml.Loader)
''',
    'safe.py': '''from flask import request
import yaml
def query(db):
    name = request.args.get('name')
    db.execute('SELECT name FROM items WHERE name = ?', (name,))
    return yaml.safe_load(name)
''',
    'unsafe.js': '''const child_process = require('child_process');
function handler(req) { child_process.exec(req.query.command); }
''',
    'safe.js': '''const child_process = require('child_process');
function handler(req) { child_process.execFile('/usr/bin/printf', ['%s', req.query.command]); }
''',
    'unsafe.php': '<?php\n$value = unserialize($_GET["value"]);\necho $_GET["value"];\n',
    'unsafe.c': '#include <stdio.h>\nvoid f(char *s) { gets(s); printf(s); }\n',
    # Non-working test token: split to keep the repository from looking like a real credential leak.
    'synthetic-secret.env': '# Synthetic non-working token.\nGITHUB_TOKEN=' + 'ghp_' +
                            'x7K9m2P4q6R8s1T3u5V7w9Y2z4A6b8C1d3E5' + '\n',
}


def live_check():
    """Fail a semantic health gate after a valid patch and confirm automatic restore."""
    from lab.verify import eventually
    credentials = json.loads((lab.STATE / 'credentials.json').read_text())
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
    csrf = ''

    def api(method, path, body=None):
        req = urllib.request.Request(lab.PANEL + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={'Content-Type': 'application/json', 'X-CSRF': csrf})
        with opener.open(req, timeout=10) as response:
            return json.load(response)

    csrf = api('POST', '/api/login', {'name': 'security-verification', 'password': credentials['panel_password']})['csrf']
    policy_file = lab.STATE / 'patch-policy.json'
    policy_text = policy_file.read_text()
    source = lab.STATE / 'teams/alpha/source/notes/settings.py'
    before = source.read_text()
    pid = None
    try:
        original_health = lab.fetch('http://127.0.0.1:18101/health')
        after = before.replace('DEBUG = True', 'DEBUG = False') if original_health['debug'] else before.replace('DEBUG = False', 'DEBUG = True')
        assert after != before, 'Missing training setting'
        policy = copy.deepcopy(json.loads(policy_text))
        policy['services']['notes']['health']['json_equals'] = {'ok': True, 'debug': original_health['debug']}
        # Preserve the bind-mounted inode: an atomic replacement would leave the container on the old file.
        policy_file.write_text(json.dumps(policy, indent=2))
        lab.scan()
        sid = next(s['id'] for s in api('GET', '/api/services') if s['name'] == 'notes')
        created = api('POST', '/api/patches', {'service_id': sid, 'title': 'Проверка автоматического отката по health-check',
                                             'diff': diffs.unified('settings.py', before, after)})
        pid = created['id']
        api('POST', '/api/patches/%d/approve' % pid, {})
        def terminal():
            row = api('GET', '/api/patches/%d' % pid)
            return row if row['status'] in ('failed', 'applied') else None
        result = eventually(terminal, 'health-gated patch completed', timeout=100)
        assert result['status'] == 'failed', 'Health gate did not reject changed semantics'
        assert source.read_text() == before, 'Original file was not restored'
        manifest = json.loads((lab.STATE / 'backups' / str(pid) / 'manifest.json').read_text())
        assert manifest['state'] == 'rolled_back', 'Missing rollback evidence'
        assert lab.fetch('http://127.0.0.1:18101/health')['debug'] == original_health['debug']
        return {'patch_id': pid, 'status': result['status'], 'manifest': manifest['state'], 'restored': True}
    finally:
        policy_file.write_text(policy_text)
        if pid is not None and api('GET', '/api/patches/%d' % pid)['status'] == 'applied':
            api('POST', '/api/patches/%d/revert' % pid, {})
            eventually(lambda: api('GET', '/api/patches/%d' % pid)['status'] == 'reverted', 'cleanup patch')
        api('POST', '/api/logout', {})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--live', action='store_true', help='also check Nmap and automatic rollback in the running lab')
    args = parser.parse_args()
    directory = lab.STATE / 'security-fixtures'
    directory.mkdir(parents=True, exist_ok=True)
    for name, content in FIXTURES.items():
        (directory / name).write_text(content)
    output = lab.STATE / 'security-findings.json'
    command = ['scan', str(directory), '--show', '0', '--out', str(output)]
    for tool in tooling.TOOLS:
        command += ['--tool', tool]
    assert cli.main(command) == 0, 'An analyzer did not complete'
    found = json.loads(output.read_text())
    assert not any(f['file'].startswith('safe.') for f in found), 'Safe paired fixture triggered'
    expected = {'python-request-sql', 'python-unsafe-yaml', 'javascript-request-command',
                'php-request-unserialize', 'php-request-echo', 'c-unbounded-gets', 'c-variable-format'}
    actual = {f['rule'].split(':', 1)[1] for f in found if f['source'] == 'semgrep'}
    assert actual == expected, 'Unexpected Semgrep coverage on fixtures'
    assert {f['rule'] for f in found if f['source'] == 'bandit'} == {'bandit:B506', 'bandit:B608'}
    secret = FIXTURES['synthetic-secret.env'].split('GITHUB_TOKEN=')[1].strip()
    assert secret not in output.read_text(), 'Unredacted synthetic secret in report'
    assert any(f['source'] == 'gitleaks' and f['vclass'] == 'secret' for f in found)
    evidence = {'time': time.time(), 'runs': json.loads(Path(str(output) + '.runs.json').read_text()),
                'versions': [{k: row[k] for k in ('tool', 'status', 'version')} for row in tooling.doctor()],
                'safe_pairs_clean': True, 'secret_redacted': True, 'fixtures': len(FIXTURES)}
    if args.live:
        evidence['probe'] = probe.run('127.0.0.1', [18101], ['127.0.0.0/8'])
        evidence['automatic_rollback'] = live_check()
    lab.write_json(lab.STATE / 'security-validation.json', evidence)
    print('PASS: security integration; evidence:', lab.STATE / 'security-validation.json')


if __name__ == '__main__':
    main()
