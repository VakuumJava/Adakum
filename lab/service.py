"""Three small authenticated storage services for checker/patch/recovery exercises.

Faults are local operator-controlled files, never unauthenticated network endpoints.
Records require a capability. The explicitly enabled internal training debug route
demonstrates a leak fixed by setting DEBUG=False; the public gateway blocks it.
"""
import ast
import contextlib
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICES = {'notes': 8101, 'vault': 8102, 'tasks': 8103}


def read_settings(path):
    values = {}
    for node in ast.parse(path.read_text()).body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            values[node.targets[0].id] = ast.literal_eval(node.value)
    return values


class Service(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, name, data, source):
        self.name, self.data, self.source = name, Path(data), Path(source)
        self.data.mkdir(parents=True, exist_ok=True)
        self.started = time.time()
        with self.connection() as con:
            con.execute('CREATE TABLE IF NOT EXISTS records(id TEXT PRIMARY KEY, capability TEXT, content TEXT, created REAL)')
        super().__init__(address, Handler)

    @contextlib.contextmanager
    def connection(self):
        # A SQLite transaction context alone does not close the connection.
        with contextlib.closing(sqlite3.connect(self.data / 'records.db', timeout=5)) as con, con:
            yield con

    def mode(self):
        try:
            return json.loads((self.data / 'fault.json').read_text()).get('mode', 'normal')
        except (OSError, ValueError):
            return 'normal'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def dispatch(self, write=False):
        if self.server.mode() == 'unavailable':
            return self.send_json(503, {'error': 'Учебный сбой доступности'})
        if not write and self.path in ('/', '/health'):
            try:
                settings = read_settings(self.server.source / 'settings.py')
            except (OSError, ValueError, SyntaxError):
                return self.send_json(500, {'error': 'Неверный файл настроек'})
            return self.send_json(200, {'service': self.server.name, 'ok': True,
                                       'debug': bool(settings.get('DEBUG')), 'uptime': int(time.time() - self.server.started)})
        if not write and self.path == '/ping':
            return self.send_json(200, {'value': 'unexpected' if self.server.mode() == 'degraded' else 'pong'})
        if not write and self.path == '/debug/records' and os.environ.get('ADKIT_TRAINING_DEBUG') == '1':
            try:
                debug = read_settings(self.server.source / 'settings.py').get('DEBUG')
            except (OSError, ValueError, SyntaxError):
                debug = False
            if debug:
                with self.server.connection() as con:
                    rows = con.execute('SELECT content FROM records WHERE created > ? ORDER BY created DESC LIMIT 100',
                                       (time.time() - 180,)).fetchall()
                return self.send_json(200, {'records': [{'content': row[0]} for row in rows]})
        if write and self.path == '/records':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 8192:
                    return self.send_json(413, {'error': 'Размер запроса'})
                value = json.loads(self.rfile.read(size))
                content = value.get('content') if isinstance(value, dict) else None
                if not isinstance(content, str) or not 1 <= len(content) <= 4096:
                    return self.send_json(400, {'error': 'Ожидается непустое поле content'})
            except (ValueError, UnicodeError):
                return self.send_json(400, {'error': 'Неверный JSON'})
            rid, capability = secrets.token_urlsafe(18), secrets.token_urlsafe(32)
            with self.server.connection() as con:
                con.execute('INSERT INTO records VALUES(?,?,?,?)',
                            (rid, hashlib.sha256(capability.encode()).hexdigest(), content, time.time()))
                con.execute('DELETE FROM records WHERE created < ?', (time.time() - 86400,))
            return self.send_json(201, {'id': rid, 'capability': capability})
        if not write and self.path.startswith('/records/'):
            rid = self.path[len('/records/'):]
            supplied = self.headers.get('Authorization', '')
            if supplied.startswith('Bearer '):
                supplied = supplied[len('Bearer '):]
            with self.server.connection() as con:
                row = con.execute('SELECT capability, content FROM records WHERE id=?', (rid,)).fetchone()
            if not row or not hmac.compare_digest(row[0], hashlib.sha256(supplied.encode()).hexdigest()):
                return self.send_json(404, {'error': 'Запись недоступна'})
            content = 'training-corruption' if self.server.mode() == 'corrupt' else row[1]
            return self.send_json(200, {'content': content})
        return self.send_json(404, {'error': 'Нет такого пути'})

    def do_GET(self):
        self.dispatch()

    def do_POST(self):
        self.dispatch(True)


def main():
    servers = []
    for name, port in SERVICES.items():
        server = Service(('0.0.0.0', port), name, '/data/' + name, '/services/' + name)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        print('%s listening on %d' % (name, port), flush=True)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for server in servers:
            server.shutdown()


if __name__ == '__main__':
    main()
