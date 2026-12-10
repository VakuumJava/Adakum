"""Супервизор (локальная проверка здоровья) и пробный прогон эксплойта через API."""
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import supervisor  # noqa: E402
from adkit.server import auth, logic  # noqa: E402
from adkit.server.db import DB  # noqa: E402
from adkit.server.main import Panel  # noqa: E402


class HealthCheckTests(unittest.TestCase):
    def test_tcp_open_and_closed(self):
        srv = socket.socket()
        srv.bind(('127.0.0.1', 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        self.addCleanup(srv.close)
        ok, detail, latency = supervisor.check_service(port, 'tcp')
        self.assertTrue(ok)
        self.assertGreaterEqual(latency, 0)
        ok, _, _ = supervisor.check_service(1, 'tcp', timeout=0.5)
        self.assertFalse(ok)

    def test_http_probe(self):
        import http.server
        srv = http.server.HTTPServer(('127.0.0.1', 0), http.server.BaseHTTPRequestHandler)
        port = srv.server_address[1]

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
            def log_message(self, *a):
                pass
        srv.RequestHandlerClass = H
        threading.Thread(target=srv.handle_request, daemon=True).start()
        ok, detail, _ = supervisor.check_service(port, 'http')
        srv.server_close()
        self.assertTrue(ok)
        self.assertIn('HTTP', detail)


class ExploitTestApi(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 't.db')
        auth.ensure_password(self.db, 'team-password-xyz')
        logic.update_settings(self.db, {'allowed_cidrs': '10.60.0.0/16'}, 'test')
        self.server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]
        self.csrf, self.cookie = self.login()
        self.farm = self.api('POST', '/api/agents', {'name': 'f', 'kind': 'farm'})['token']

    def req(self, method, path, body=None, **h):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header('Content-Type', 'application/json')
        for k, v in h.items():
            r.add_header(k.replace('_', '-'), v)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or '{}')

    def login(self):
        r = urllib.request.Request(self.base + '/api/login', data=json.dumps(
            {'name': 'c', 'password': 'team-password-xyz'}).encode(), method='POST')
        r.add_header('Content-Type', 'application/json')
        with urllib.request.urlopen(r, timeout=10) as resp:
            return json.loads(resp.read().decode())['csrf'], resp.headers['Set-Cookie'].split(';')[0]

    def api(self, method, path, body=None):
        s, d = self.req(method, path, body, X_CSRF=self.csrf, Cookie=self.cookie)
        self.assertLess(s, 300, d)
        return d

    def test_test_run_requires_game_network_and_flows_to_farm(self):
        import urllib.error
        global urllib
        eid = self.api('POST', '/api/exploits', {'name': 't', 'code': 'print(1)'})['id']
        # вне подсети — отказ
        s, _ = self.req('POST', '/api/exploits/%d/test' % eid, {'target_ip': '8.8.8.8'},
                        X_CSRF=self.csrf, Cookie=self.cookie)
        self.assertEqual(s, 400)
        # в подсети — ок, попадает в очередь фермы
        self.api('POST', '/api/exploits/%d/test' % eid, {'target_ip': '10.60.3.2'})
        s, jobs = self.req('GET', '/farm/testjobs', Authorization='Bearer ' + self.farm)
        self.assertEqual(s, 200)
        self.assertEqual(len(jobs), 1)
        self.assertEqual(jobs[0]['target_ip'], '10.60.3.2')
        # ферма отчитывается
        jid = jobs[0]['id']
        s, _ = self.req('POST', '/farm/testjobs/%d' % jid, {'status': 'done', 'flags': 2, 'result': 'ok'},
                        Authorization='Bearer ' + self.farm)
        self.assertEqual(s, 200)
        tests = self.api('GET', '/api/exploits/%d/tests' % eid)
        self.assertEqual(tests[0]['flags'], 2)
        self.assertEqual(tests[0]['status'], 'done')


if __name__ == '__main__':
    import urllib.error
    unittest.main()
