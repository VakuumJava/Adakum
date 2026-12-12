"""API атаки: эксплойты, выдача ферме, фильтр целей по сети, отчёт о раунде, повтор из атаки."""
import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.server import auth, logic  # noqa: E402
from adkit.server.db import DB  # noqa: E402
from adkit.server.main import Panel  # noqa: E402


class AttackApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 'a.db')
        auth.ensure_password(self.db, 'team-password-1234')
        self.server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]
        self.csrf, self.cookie = self.login()
        self.farm_token = self.api('POST', '/api/agents', {'name': 'farm-1', 'kind': 'farm'})['token']
        logic.update_settings(self.db, {'allowed_cidrs': '10.60.0.0/16', 'our_ip': '10.60.0.1'}, 'test')
        self.db.set_game('teams', [{'id': 1, 'name': 'a', 'ip': '10.60.3.2', 'active': True},
                                   {'id': 2, 'name': 'ext', 'ip': '8.8.8.8', 'active': True},
                                   {'id': 3, 'name': 'us', 'ip': '10.60.0.1', 'active': True}])
        self.db.set_game('round', {'round': 7})

    def req(self, method, path, body=None, csrf=None, cookie=None, token=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header('Content-Type', 'application/json')
        if csrf:
            r.add_header('X-CSRF', csrf)
        if cookie:
            r.add_header('Cookie', cookie)
        if token:
            r.add_header('Authorization', 'Bearer ' + token)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or '{}')

    def login(self):
        import http.cookiejar
        r = urllib.request.Request(self.base + '/api/login', data=json.dumps(
            {'name': 'cap', 'password': 'team-password-1234'}).encode(), method='POST')
        r.add_header('Content-Type', 'application/json')
        with urllib.request.urlopen(r, timeout=10) as resp:
            return json.loads(resp.read().decode())['csrf'], resp.headers['Set-Cookie'].split(';')[0]

    def api(self, method, path, body=None):
        status, data = self.req(method, path, body, csrf=self.csrf, cookie=self.cookie)
        self.assertLess(status, 300, data)
        return data

    def farm_get(self, path):
        status, data = self.req('GET', path, token=self.farm_token)
        self.assertEqual(status, 200, data)
        return data

    def test_exploit_lifecycle_and_farm_feed(self):
        code = '#!/usr/bin/env python3\nprint("hi")\n'
        eid = self.api('POST', '/api/exploits', {'name': 'web-rce', 'service': 'web', 'code': code, 'timeout': 20})['id']
        # выключенный эксплойт ферме не отдаётся
        self.assertEqual(self.farm_get('/farm/exploits'), [])
        self.api('POST', '/api/exploits/%d/toggle' % eid)
        feed = self.farm_get('/farm/exploits')
        self.assertEqual(len(feed), 1)
        self.assertEqual(base64.b64decode(feed[0]['code_b64']).decode(), code)

    def test_farm_targets_filtered_by_network(self):
        targets = self.farm_get('/farm/targets')
        ips = {t['ip'] for t in targets['teams']}
        self.assertEqual(ips, {'10.60.3.2'})
        self.assertEqual(targets['round'], 7)

    def test_farm_report_updates_flags_and_runs(self):
        eid = self.api('POST', '/api/exploits', {'name': 'e', 'code': 'print(1)', 'enabled': True})['id']
        flag = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ01234='
        status, data = self.req('POST', '/farm/report', {
            'round': 7, 'runs': [{'exploit_id': eid, 'team_ip': '10.60.3.2', 'flags': 1, 'ok': True, 'duration': 0.3}],
            'flags': [{'flag': flag, 'exploit_id': eid, 'team_ip': '10.60.3.2', 'service': 'web', 'round': 7,
                       'status': 'accepted', 'msg': 'Flag accepted!'}]}, token=self.farm_token)
        self.assertEqual(status, 200, data)
        rows = self.api('GET', '/api/flags')
        self.assertEqual(rows['stats']['by_status'].get('accepted'), 1)
        detail = self.api('GET', '/api/exploits/%d' % eid)
        self.assertEqual(detail['runs'][0]['team_ip'], '10.60.3.2')

    def test_replay_exploit_from_attack_is_created_disabled(self):
        self.db.run("INSERT INTO attacks(signature, service, endpoint, vclasses, rules, summary, severity, first_ts, "
                    "last_ts, count, flags_out, sources, sample) VALUES('sig12345','web','POST /login','sqli','x',"
                    "'SQLi в POST /login','critical',1,1,3,1,'{}',?)",
                    (json.dumps({'port': 8080, 'requests': [{'method': 'POST', 'path': '/login',
                                 'headers': {}, 'body': "u=' OR 1=1--"}]}),))
        aid = self.db.value('SELECT id FROM attacks LIMIT 1')
        r = self.api('POST', '/api/attacks/%d/exploit' % aid)
        ex = self.api('GET', '/api/exploits/%d' % r['id'])
        self.assertEqual(ex['enabled'], 0)
        self.assertIn("' OR 1=1--", ex['code'])
        self.assertIn('ATTACK', ex['code'])

    def test_netscan_stores_only_allowed_hosts(self):
        body = {'round': 7, 'results': [
            {'ip': '10.60.3.2', 'open': [{'port': 80, 'proto': 'tcp', 'service': 'http', 'product': 'nginx',
                                          'version': '1.25'}], 'error': ''},
            {'ip': '8.8.8.8', 'open': [{'port': 22, 'proto': 'tcp'}], 'error': ''},
            {'ip': '10.60.0.1', 'open': [{'port': 443, 'proto': 'tcp'}], 'error': ''},
        ]}
        status, data = self.req('POST', '/farm/netscan', body, token=self.farm_token)
        self.assertEqual(status, 200, data)
        self.assertEqual(data['saved'], 1)
        rows = self.api('GET', '/api/netscan')
        self.assertEqual([(r['team_ip'], r['port'], r['service']) for r in rows], [('10.60.3.2', 80, 'http')])

    def test_netscan_settings_are_validated_and_reach_farm(self):
        with self.assertRaises(ValueError):
            logic.update_settings(self.db, {'netscan_ports': '22,99999'}, 'test')
        with self.assertRaises(ValueError):
            logic.update_settings(self.db, {'netscan_ports': 'abc'}, 'test')
        logic.update_settings(self.db, {'netscan_enabled': 1, 'netscan_ports': '22,80'}, 'test')
        cfg = self.farm_get('/farm/settings')
        self.assertEqual(cfg['netscan_enabled'], '1')
        self.assertEqual(cfg['netscan_ports'], '22,80')

    def test_farm_token_cannot_use_browser_api(self):
        status, _ = self.req('GET', '/api/exploits', token=self.farm_token)
        self.assertEqual(status, 401)
        status, _ = self.req('GET', '/farm/targets', csrf=self.csrf, cookie=self.cookie)
        self.assertEqual(status, 401)


if __name__ == '__main__':
    unittest.main()
