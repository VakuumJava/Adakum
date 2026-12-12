"""Exercise real checker verdicts and adkit patch delivery in the local lab."""
import difflib
import http.cookiejar
import json
from pathlib import Path
import time
import urllib.request

from lab import manage as lab


def eventually(probe, label, timeout=100):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = probe()
        if result:
            print('PASS:', label, flush=True)
            return result
        time.sleep(2)
    raise AssertionError('Timed out: ' + label)


def main():
    urls = lab.public_urls()
    panel_url, board_url = urls.get('panel', lab.PANEL), urls.get('board', lab.BOARD)
    credentials = json.loads((lab.STATE / 'credentials.json').read_text())
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    csrf = ''

    def api(method, path, body=None):
        req = urllib.request.Request(panel_url + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={'Content-Type': 'application/json', 'X-CSRF': csrf})
        with opener.open(req, timeout=10) as response:
            return json.load(response)

    csrf = api('POST', '/api/login', {'name': 'lab-verification', 'password': credentials['panel_password']})['csrf']
    results = {'started': time.time(), 'forcad_revision': lab.REVISION, 'checks': []}

    def verdict(service, status):
        board = lab.fetch(board_url + '/api/client/scoreboard/')
        team_id = next(t['id'] for t in board['teams'] if t['ip'] == lab.TEAM_IPS['alpha'])
        task_id = next(t['id'] for t in board['tasks'] if t['name'] == service)
        return any(x['team_id'] == team_id and x['task_id'] == task_id and x['status'] == status
                   for x in board.get('state', {}).get('team_tasks', []))

    def panel_verdict(service, status):
        return any(x['service'] == service and x['current'] == status for x in api('GET', '/api/sla'))

    def record(label):
        results['checks'].append({'name': label, 'passed': True, 'at': time.time()})
        lab.write_json(lab.STATE / 'verification.json', results)

    lab.wait_ready()
    for service in lab.PORTS:
        lab.fault('alpha', service, 'normal')
        eventually(lambda s=service: verdict(s, 101), service + ': ForcAD UP')
    record('all_services_up')
    eventually(lambda: all(panel_verdict(s, 101) for s in lab.PORTS), 'adkit receives real SLA')
    record('real_sla_ingestion')

    lab.scan()
    services = api('GET', '/api/services')
    sid = next(s['id'] for s in services if s['name'] == 'notes')
    source = lab.STATE / 'teams' / 'alpha' / 'source' / 'notes' / 'settings.py'
    before = source.read_text()
    after = before.replace('DEBUG = True', 'DEBUG = False') if 'DEBUG = True' in before else before.replace('DEBUG = False', 'DEBUG = True')
    assert before != after, 'Missing training setting'
    diff = ''.join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), 'a/settings.py', 'b/settings.py'))
    patch = api('POST', '/api/patches', {'service_id': sid, 'title': 'Проверка доставки и отката', 'diff': diff})
    pid = patch['id']
    try:
        api('POST', '/api/patches/%s/approve' % pid, {})
        eventually(lambda: api('GET', '/api/patches/%s' % pid)['status'] == 'applied', 'patch delivered')
        assert source.read_text() == after
        record('patch_applied_to_real_file')
    finally:
        if api('GET', '/api/patches/%s' % pid)['status'] == 'applied':
            api('POST', '/api/patches/%s/revert' % pid, {})
            eventually(lambda: api('GET', '/api/patches/%s' % pid)['status'] == 'reverted', 'patch reverted')
            assert source.read_text() == before
            record('backup_restored')

    for mode, code in [('unavailable', 104), ('degraded', 103), ('corrupt', 102)]:
        try:
            lab.fault('alpha', 'notes', mode)
            eventually(lambda c=code: verdict('notes', c), 'ForcAD ' + mode)
            eventually(lambda c=code: panel_verdict('notes', c), 'adkit ' + mode)
            record('fault_' + mode)
        finally:
            lab.fault('alpha', 'notes', 'normal')
            eventually(lambda: verdict('notes', 101), 'ForcAD recovered')
            eventually(lambda: panel_verdict('notes', 101), 'adkit recovered')
    record('recovery')
    lab.scan()
    results['finished'] = time.time()
    lab.write_json(lab.STATE / 'verification.json', results)
    print('Evidence:', lab.STATE / 'verification.json', flush=True)


if __name__ == '__main__':
    main()
