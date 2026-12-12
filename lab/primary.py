"""Attach the training workers to the existing primary panel without replacing its database."""
import http.cookiejar
import json
import urllib.parse
import urllib.request

from lab import manage
from adkit.server import logic
from adkit.server.db import DB


def connect(panel):
    parsed = urllib.parse.urlsplit(panel)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.path not in ('', '/'):
        raise ValueError('Primary panel must be an HTTPS origin')
    panel = panel.rstrip('/')
    credentials = json.loads((manage.STATE / 'credentials.json').read_text())
    jar = http.cookiejar.CookieJar()
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(jar))
    csrf = ''

    def api(path, method='GET', body=None):
        request = urllib.request.Request(panel + path, method=method,
            data=json.dumps(body).encode() if body is not None else None,
            headers={'Content-Type': 'application/json', 'Origin': panel, 'X-CSRF': csrf})
        with client.open(request, timeout=20) as response:
            return json.load(response)

    csrf = api('/api/login', 'POST', {'name': 'Настройка стенда', 'password': credentials['panel_password']})['csrf']
    try:
        db = DB(manage.STATE / 'panel' / 'adkit.db')
        config = logic.settings(db, 'farm')
        api('/api/settings', 'PATCH', {k: config[k] for k in ('our_name', 'our_ip', 'forcad_url', 'round_time',
            'allowed_cidrs', 'team_token', 'submit_mode', 'submit_url', 'farm_workers', 'farm_timeout')})
        for kind, name in [('vulnbox', 'Учебный вулнбокс'), ('farm', 'Учебная ферма')]:
            key = 'primary_' + kind + '_token'
            if not credentials.get(key):
                credentials[key] = api('/api/agents', 'POST', {'name': name, 'kind': kind})['token']
        existing = {s['name'] for s in api('/api/services')}
        for name, port in manage.PORTS.items():
            if name not in existing:
                api('/api/services', 'POST', {'name': name, 'port': port, 'path': '/services/' + name,
                    'proto': 'http', 'kind': 'web'})
        existing = {e['name'] for e in api('/api/exploits')}
        for exploit in db.all("SELECT name, service, code, timeout, notes FROM exploits WHERE name LIKE 'training-%'"):
            if exploit['name'] not in existing:
                exploit['code'] = exploit['code'].decode()
                api('/api/exploits', 'POST', dict(exploit, enabled=True))
        db.con().close()
        manage.write_json(manage.STATE / 'credentials.json', credentials, True)
        manage.write_json(manage.STATE / 'primary.json', {'panel': panel, 'upstream': 'adkit:8080'}, True)
        for kind, filename in [('vulnbox', 'agent.json'), ('farm', 'farm.json')]:
            manage.write_json(manage.STATE / filename, {'panel': 'http://nginx:8082',
                'token': credentials['primary_' + kind + '_token']}, True)
        print('Primary panel configured:', panel)
    finally:
        api('/api/logout', 'POST', {})


if __name__ == '__main__':
    import sys
    connect(sys.argv[1])
