"""Командный чат: отправка показывает автора и цвет, порядок и пагинация, пустое отклоняется."""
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

from adkit.server import auth  # noqa: E402
from adkit.server.db import DB  # noqa: E402
from adkit.server.main import Panel  # noqa: E402


class ChatTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 'c.db')
        auth.ensure_password(self.db, 'pw-chat-123456')
        self.server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]

    def login(self, name):
        r = urllib.request.Request(self.base + '/api/login', data=json.dumps(
            {'name': name, 'password': 'pw-chat-123456'}).encode(), method='POST')
        r.add_header('Content-Type', 'application/json')
        with urllib.request.urlopen(r, timeout=10) as resp:
            return json.loads(resp.read().decode())['csrf'], resp.headers['Set-Cookie'].split(';')[0]

    def call(self, method, path, body, csrf, cookie):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header('Content-Type', 'application/json')
        r.add_header('X-CSRF', csrf)
        r.add_header('Cookie', cookie)
        try:
            with urllib.request.urlopen(r, timeout=10) as resp:
                return resp.status, json.loads(resp.read().decode() or '{}')
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode() or '{}')

    def test_messages_show_author_and_keep_order(self):
        ca, ka = self.login('alice')
        cb, kb = self.login('bob')
        self.call('POST', '/api/chat', {'text': 'смотрите @эксплойт:3 и @сервис:1'}, ca, ka)
        self.call('POST', '/api/chat', {'text': 'ок, чиню'}, cb, kb)
        status, rows = self.call('GET', '/api/chat', None, ca, ka)
        self.assertEqual(status, 200)
        self.assertEqual([m['user'] for m in rows], ['alice', 'bob'])
        self.assertEqual(rows[0]['text'], 'смотрите @эксплойт:3 и @сервис:1')
        self.assertTrue(rows[0]['color'].startswith('#'))
        self.assertLess(rows[0]['id'], rows[1]['id'])

    def test_empty_message_rejected(self):
        c, k = self.login('alice')
        status, _ = self.call('POST', '/api/chat', {'text': '   '}, c, k)
        self.assertEqual(status, 400)

    def test_pagination_before(self):
        c, k = self.login('alice')
        for i in range(60):
            self.call('POST', '/api/chat', {'text': 'm%d' % i}, c, k)
        _, recent = self.call('GET', '/api/chat', None, c, k)
        self.assertEqual(len(recent), 50)
        self.assertEqual(recent[-1]['text'], 'm59')
        oldest_id = recent[0]['id']
        _, older = self.call('GET', '/api/chat?before=%d' % oldest_id, None, c, k)
        self.assertTrue(older and older[-1]['id'] < oldest_id)

    def test_chat_requires_login(self):
        r = urllib.request.Request(self.base + '/api/chat')
        try:
            urllib.request.urlopen(r, timeout=10)
            self.fail('ожидался 401')
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 401)


if __name__ == '__main__':
    unittest.main()
