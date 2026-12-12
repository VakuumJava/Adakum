"""HTTP-сервер панели: API браузера (сессия + CSRF), API агентов (Bearer), SSE, статика.

Запуск: python3 -m adkit.server --data ./data --port 8080
Маршруты объявлены декоратором @route в этом и в app_routes.py (импортируется ниже).
"""
import json
import mimetypes
import queue
import re
import sys
import threading
import time
import urllib.parse
from http import cookies
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from . import auth, logic
from .db import now

STATIC = Path(__file__).resolve().parent / 'static'
MAX_BODY = 24 * 1024 * 1024
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")

ROUTES = []


def route(method, pattern, who='user'):
    regex = re.compile('^' + pattern + '$')

    def deco(func):
        ROUTES.append((method, regex, who, func))
        return func
    return deco


class Hub:
    """Рассылка событий открытым SSE-соединениям."""

    def __init__(self):
        self.lock = threading.Lock()
        self.queues = set()

    def subscribe(self):
        q = queue.Queue(maxsize=200)
        with self.lock:
            self.queues.add(q)
        return q

    def unsubscribe(self, q):
        with self.lock:
            self.queues.discard(q)

    def publish(self, kind, data=None):
        message = json.dumps({'kind': kind, 'data': data or {}, 'ts': now()}, ensure_ascii=False)
        with self.lock:
            for q in list(self.queues):
                try:
                    q.put_nowait(message)
                except queue.Full:
                    pass


class HTTPError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


class Handler(BaseHTTPRequestHandler):
    server_version = 'adkit'
    sys_version = ''
    protocol_version = 'HTTP/1.1'
    # Small header/body writes on a persistent connection must not wait for
    # Nagle + delayed ACK before the client receives the JSON body.
    disable_nagle_algorithm = True

    @property
    def app(self):
        return self.server.app

    def client_ip(self):
        if self.app.trust_proxy:
            forwarded = self.headers.get('X-Forwarded-For', '')
            if forwarded:
                return forwarded.split(',')[0].strip()
        return self.client_address[0]

    def log_message(self, fmt, *args):
        if self.app.verbose:
            sys.stderr.write('%s %s\n' % (self.client_ip(), fmt % args))

    def body(self):
        length = int(self.headers.get('Content-Length') or 0)
        if not 0 <= length <= MAX_BODY:
            raise HTTPError(413, 'слишком большой запрос')
        raw = self.rfile.read(length) if length else b''
        self._body_consumed = True
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode('utf-8'))
        except ValueError:
            raise HTTPError(400, 'ожидается JSON')
        if not isinstance(data, dict):
            raise HTTPError(400, 'ожидается JSON-объект')
        return data

    def send(self, code, payload, ctype='application/json; charset=utf-8', headers=None):
        if isinstance(payload, (dict, list)):
            data = json.dumps(payload, ensure_ascii=False).encode()
        elif isinstance(payload, str):
            data = payload.encode()
        else:
            data = payload
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(data)))
        if self.headers.get('Transfer-Encoding') or (
                self.headers.get('Content-Length', '0') != '0' and not getattr(self, '_body_consumed', False)):
            # Routes such as logout/toggle do not need the body. Never let unread
            # bytes become the next method on a proxy's reused HTTP/1.1 connection.
            self.close_connection = True
            self.send_header('Connection', 'close')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('X-Frame-Options', 'DENY')
        self.send_header('Content-Security-Policy', CSP)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(data)

    def cookie(self, name):
        jar = cookies.SimpleCookie()
        try:
            jar.load(self.headers.get('Cookie', ''))
        except cookies.CookieError:
            return ''
        return jar[name].value if name in jar else ''

    def bearer(self):
        value = self.headers.get('Authorization', '')
        return value[7:].strip() if value.startswith('Bearer ') else ''

    def dispatch(self, method):
        self._body_consumed = False
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        self.query = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query).items()}
        try:
            lengths = self.headers.get_all('Content-Length') or ['0']
            if self.headers.get('Transfer-Encoding') or len(lengths) != 1 or not lengths[0].isdigit():
                self.close_connection = True
                raise HTTPError(400, 'неверная длина запроса')
            if int(lengths[0]) > MAX_BODY:
                self.close_connection = True
                raise HTTPError(413, 'слишком большой запрос')
            if method == 'GET' and not path.startswith(('/api/', '/agent/', '/farm/')):
                return self.static(path)
            for verb, regex, who, func in ROUTES:
                match = regex.match(path)
                if verb != method or not match:
                    continue
                self.user = self.agent = None
                self.authorize(who, method)
                result = func(self, *match.groups())
                if result is not None:
                    self.send(200, result)
                return
            raise HTTPError(404, 'нет такого пути')
        except HTTPError as exc:
            self.send(exc.code, {'error': exc.message})
        except KeyError as exc:
            self.send(404, {'error': str(exc).strip("'")})
        except ValueError as exc:
            self.send(400, {'error': str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception as exc:
            sys.stderr.write('error %s %s: %r\n' % (method, path, exc))
            try:
                self.send(500, {'error': 'внутренняя ошибка: %s' % type(exc).__name__})
            except OSError:
                pass

    def authorize(self, who, method):
        if who == 'public':
            return
        if who == 'user':
            self.user = auth.session_user(self.app.db, self.cookie('adk_session'))
            if not self.user:
                raise HTTPError(401, 'нужен вход')
            if method not in ('GET', 'HEAD') and self.headers.get('X-CSRF') != self.user['csrf']:
                raise HTTPError(403, 'CSRF-токен не совпадает')
            return
        self.agent = auth.agent_by_token(self.app.db, self.bearer())
        if who == 'any' and not self.agent:
            self.user = auth.session_user(self.app.db, self.cookie('adk_session'))
            if not self.user:
                raise HTTPError(401, 'нужен вход или токен агента')
        elif not self.agent:
            raise HTTPError(401, 'нужен токен агента')
        elif who in ('vulnbox', 'farm') and self.agent['kind'] != who:
            raise HTTPError(403, 'токен не того типа (%s)' % self.agent['kind'])

    def do_GET(self):
        self.dispatch('GET')

    def do_HEAD(self):
        self.dispatch('GET')

    def do_POST(self):
        self.dispatch('POST')

    def do_PATCH(self):
        self.dispatch('PATCH')

    def do_DELETE(self):
        self.dispatch('DELETE')

    def static(self, path):
        name = 'index.html' if path in ('/', '') or '.' not in path.rsplit('/', 1)[-1] else path.lstrip('/')
        file = (STATIC / name).resolve()
        if STATIC.resolve() not in file.parents or not file.is_file():
            raise HTTPError(404, 'нет файла')
        ctype = mimetypes.guess_type(str(file))[0] or 'application/octet-stream'
        if ctype.startswith('text/') or ctype == 'application/javascript':
            ctype += '; charset=utf-8'
        self.send(200, file.read_bytes(), ctype)

    def publish(self, kind, data=None):
        self.app.hub.publish(kind, data)

    @property
    def who(self):
        if self.user:
            return self.user['name']
        if self.agent:
            return self.agent['name']
        return ''
