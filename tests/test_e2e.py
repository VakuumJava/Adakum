"""Сквозной путь: скан → панель → одобрение → применение на вулнбоксе → откат."""
import io
import json
import os
import shutil
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from pathlib import Path

import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import cli  # noqa: E402
from adkit.server import auth  # noqa: E402
from adkit.server.db import DB  # noqa: E402
from adkit.server.main import Panel  # noqa: E402


@unittest.skipUnless(shutil.which('patch'), 'нужна утилита patch')
class EndToEnd(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.db = DB(self.tmp / 'adkit.db')
        auth.ensure_password(self.db, 'correct-horse-battery')
        self.server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]
        self.csrf = self.login()
        token = self.api('POST', '/api/agents', {'name': 'vulnbox-1', 'kind': 'vulnbox'})['token']
        self.cfg = self.tmp / 'agent.json'
        self.cfg.write_text(json.dumps({'panel': self.base, 'token': token}))
        self.env_old = os.environ.get('ADKIT_CONFIG'), os.environ.get('ADKIT_BACKUPS')
        os.environ['ADKIT_CONFIG'] = str(self.cfg)
        os.environ['ADKIT_BACKUPS'] = str(self.tmp / 'backups')
        self.addCleanup(self.restore_env)
        self.app = self.tmp / 'srv' / 'app'
        self.app.mkdir(parents=True)
        (self.app / 'settings.py').write_text('DEBUG = True\nSECRET = "value"\n')
        (self.app / 'loader.py').write_text('import yaml\n\ndef load(s):\n    return yaml.load(s)\n')

    def restore_env(self):
        for key, value in zip(('ADKIT_CONFIG', 'ADKIT_BACKUPS'), self.env_old):
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def request(self, method, path, body=None, csrf=None, cookie=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method)
        req.add_header('Content-Type', 'application/json')
        if csrf:
            req.add_header('X-CSRF', csrf)
        if cookie:
            req.add_header('Cookie', cookie)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or '{}'), resp.headers
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or '{}'), exc.headers

    def login(self):
        status, data, headers = self.request('POST', '/api/login', {'name': 'alihan', 'password': 'correct-horse-battery'})
        self.assertEqual(status, 200)
        self.cookie = headers['Set-Cookie'].split(';')[0]
        return data['csrf']

    def api(self, method, path, body=None):
        status, data, _ = self.request(method, path, body, csrf=self.csrf, cookie=self.cookie)
        self.assertLess(status, 300, data)
        return data

    def run_cli(self, *argv):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(list(argv))
        return code, out.getvalue()

    def test_scan_push_approve_apply_revert(self):
        code, text = self.run_cli('scan', str(self.app), '--service', 'web', '--push')
        self.assertEqual(code, 0, text)
        self.assertIn('в панель', text)
        findings = self.api('GET', '/api/findings')
        rules = {f['rule'] for f in findings}
        self.assertIn('py-deser-yaml', rules)
        self.assertIn('py-debug-on', rules)
        yaml_finding = next(f for f in findings if f['rule'] == 'py-deser-yaml')
        self.assertTrue(yaml_finding['has_fix'])

        pid = self.api('POST', '/api/findings/%d/patch' % yaml_finding['id'])['id']
        self.api('POST', '/api/patches/%d/approve' % pid)
        tasks = self.db.all("SELECT id, kind FROM tasks WHERE status='pending'")
        self.assertEqual([t['kind'] for t in tasks], ['apply_patch'])

        code, text = self.run_cli('sync', '--once')
        self.assertEqual(code, 0, text)
        self.assertIn('done', text)
        self.assertIn('yaml.safe_load(s)', (self.app / 'loader.py').read_text())
        self.assertEqual(self.db.one('SELECT status FROM patches WHERE id=?', (pid,))['status'], 'applied')

        self.api('POST', '/api/patches/%d/revert' % pid)
        code, text = self.run_cli('sync', '--once')
        self.assertIn('done', text)
        self.assertIn('yaml.load(s)', (self.app / 'loader.py').read_text())
        self.assertEqual(self.db.one('SELECT status FROM patches WHERE id=?', (pid,))['status'], 'reverted')

    def test_patch_refused_when_file_changed_after_draft(self):
        self.run_cli('scan', str(self.app), '--service', 'web', '--push')
        f = next(x for x in self.api('GET', '/api/findings') if x['rule'] == 'py-deser-yaml')
        pid = self.api('POST', '/api/findings/%d/patch' % f['id'])['id']
        self.api('POST', '/api/patches/%d/approve' % pid)
        (self.app / 'loader.py').write_text('import yaml\n# changed by hand\n')
        code, text = self.run_cli('sync', '--once')
        self.assertIn('failed', text)
        self.assertEqual(self.db.one('SELECT status FROM patches WHERE id=?', (pid,))['status'], 'failed')
        self.assertIn('changed by hand', (self.app / 'loader.py').read_text())

    def test_csrf_and_agent_scopes(self):
        status, _, _ = self.request('POST', '/api/services', {'name': 'x'}, csrf='wrong', cookie=self.cookie)
        self.assertEqual(status, 403)
        status, _, _ = self.request('GET', '/agent/tasks')
        self.assertEqual(status, 401)
        status, _, _ = self.request('GET', '/api/overview')
        self.assertEqual(status, 401)

    def test_login_rate_limit_and_password_storage(self):
        for _ in range(auth.LOGIN_ATTEMPTS):
            self.request('POST', '/api/login', {'name': 'a', 'password': 'nope'})
        status, data, _ = self.request('POST', '/api/login', {'name': 'a', 'password': 'correct-horse-battery'})
        self.assertEqual(status, 429)
        stored = self.db.meta('password')
        self.assertTrue(stored.startswith('scrypt$'))
        self.assertNotIn('correct-horse', stored)

    def test_nginx_config_is_written_once(self):
        target = self.tmp / 'adkit-log.conf'
        code, text = self.run_cli('nginx-logging', '--out', str(target))
        self.assertEqual(code, 0)
        self.assertIn('log_format adkit_json', target.read_text())
        code, text = self.run_cli('nginx-logging', '--out', str(target))
        self.assertEqual(code, 1)


if __name__ == '__main__':
    unittest.main()
