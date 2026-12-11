"""Клиент проверяющей системы ForcAD и отправка флагов.

Поддерживаются пути ForcAD нового API (`/api/v1/client/...`) и старого (`/api/client/...`).
Сдача флагов: HTTP `PUT /flags/` с заголовком `X-Team-Token` (ForcAD, Hackerdom), TCP
построчно (многие самописные системы) или внешняя команда, читающая флаги из stdin.

Только stdlib; совместимо с Python 3.8.
"""
import json
import re
import socket
import subprocess
import time
import urllib.error
import urllib.request

FLAG_RE = r'[A-Z0-9]{31}='
STATUS = {101: 'UP', 102: 'CORRUPT', 103: 'MUMBLE', 104: 'DOWN', 110: 'CHECK_FAILED'}
STATUS_RU = {101: 'работает', 102: 'флаг испорчен', 103: 'работает неправильно', 104: 'недоступен',
             110: 'проверка не удалась'}
BATCH = 100


class GameError(Exception):
    pass


def _request(url, method='GET', body=None, headers=None, timeout=10):
    data = None
    head = {'Accept': 'application/json', 'User-Agent': 'adkit/1'}
    if body is not None:
        data = json.dumps(body).encode()
        head['Content-Type'] = 'application/json'
    head.update(headers or {})
    req = urllib.request.Request(url, data=data, method=method, headers=head)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(32 * 1024 * 1024)
            return resp.status, raw
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(1024 * 1024)
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise GameError('%s: %s' % (url, getattr(exc, 'reason', exc)))


class ForcAD:
    """Публичные ручки ForcAD. base — адрес табло, например http://10.10.10.10."""

    def __init__(self, base, timeout=10):
        self.base = base.rstrip('/')
        self.timeout = timeout
        self.prefix = None

    def _get(self, path):
        prefixes = [self.prefix] if self.prefix else ['/api/v1/client', '/api/client']
        last = None
        for prefix in prefixes:
            status, raw = _request(self.base + prefix + path, timeout=self.timeout)
            if status == 200:
                try:
                    data = json.loads(raw.decode('utf-8', 'replace'))
                except ValueError:
                    last = '200, ответ не JSON'
                    continue
                self.prefix = prefix
                return data
            last = status
        raise GameError('ForcAD %s: HTTP %s' % (path, last))

    def teams(self):
        return self._get('/teams/')

    def tasks(self):
        return self._get('/tasks/')

    def attack_data(self):
        return self._get('/attack_data/') or {}

    def scoreboard(self):
        """Новый API: одним запросом. Старый: состояние в /teams/ нет, поэтому только команды."""
        try:
            return self._get('/scoreboard/')
        except GameError:
            return {'teams': self.teams(), 'tasks': self.tasks(), 'state': {}, 'config': {}}

    def config(self):
        try:
            return self._get('/config/')
        except GameError:
            return {}


def classify(msg):
    """Статус сдачи по тексту ответа проверяющей системы."""
    low = (msg or '').lower()
    if 'accepted' in low or 'принят' in low or low.startswith('ok') or 'congrat' in low:
        return 'npc' if 'npc' in low else 'accepted'
    if 'too old' in low or 'expired' in low or 'устар' in low:
        return 'old'
    if 'own' in low or 'свой' in low:
        return 'own'
    if 'already' in low or 'duplicate' in low or 'повтор' in low or 'уже' in low:
        return 'dup'
    if 'invalid' in low or 'not found' in low or 'no such' in low or 'неверн' in low or 'bad' in low:
        return 'invalid'
    if 'rate' in low or 'too many' in low or 'slow' in low:
        return 'retry'
    if 'not started' in low or 'game is not' in low or 'over' in low:
        return 'retry'
    return 'error'


def submit_http(url, token, flags, timeout=15):
    """PUT /flags/ пачками по 100: список (flag, status, msg)."""
    out = []
    for start in range(0, len(flags), BATCH):
        chunk = flags[start:start + BATCH]
        status, raw = _request(url, method='PUT', body=chunk, timeout=timeout,
                               headers={'X-Team-Token': token})
        if status == 429 or status >= 500:
            out.extend((flag, 'retry', 'HTTP %d' % status) for flag in chunk)
            continue
        try:
            data = json.loads(raw.decode('utf-8', 'replace'))
        except ValueError:
            data = None
        if not isinstance(data, list):
            msg = raw.decode('utf-8', 'replace')[:200] if raw else 'HTTP %d' % status
            out.extend((flag, 'retry' if status != 400 else 'invalid', msg) for flag in chunk)
            continue
        answered = {}
        for item in data:
            if isinstance(item, dict) and isinstance(item.get('flag'), str):
                answered[item['flag']] = str(item.get('msg', ''))
        for flag in chunk:
            msg = answered.get(flag, 'нет ответа')
            out.append((flag, classify(msg) if flag in answered else 'retry', msg))
    return out


def submit_tcp(host, port, flags, token='', timeout=10):
    """Построчная сдача: приветствие, (токен), затем флаг — строка ответа."""
    out = []
    with socket.create_connection((host, int(port)), timeout=timeout) as sock:
        sock.settimeout(timeout)
        reader = sock.makefile('rb')
        sock.settimeout(1.5)
        try:
            sock.recv(4096)
        except socket.timeout:
            pass
        sock.settimeout(timeout)
        if token:
            sock.sendall(token.encode() + b'\n')
            try:
                sock.settimeout(1.5)
                sock.recv(4096)
            except socket.timeout:
                pass
            sock.settimeout(timeout)
        for flag in flags:
            sock.sendall(flag.encode() + b'\n')
            line = reader.readline(4096).decode('utf-8', 'replace').strip()
            out.append((flag, classify(line), line))
    return out


def submit_command(command, flags, timeout=60):
    """Внешний сдатчик: флаги в stdin по строке, ответы — строки stdout в том же порядке."""
    proc = subprocess.run(command, shell=True, input='\n'.join(flags) + '\n', capture_output=True,
                          text=True, timeout=timeout)
    lines = proc.stdout.splitlines()
    out = []
    for index, flag in enumerate(flags):
        line = lines[index] if index < len(lines) else (proc.stderr.strip()[:200] or 'нет ответа')
        out.append((flag, classify(line), line))
    return out


def submit(settings, flags):
    """Сдать флаги способом из настроек панели."""
    mode = settings.get('submit_mode') or 'forcad'
    if not flags:
        return []
    if mode in ('forcad', 'http'):
        url = settings.get('submit_url') or (settings.get('forcad_url', '').rstrip('/') + '/flags/')
        if not url.startswith('http'):
            raise GameError('не задан адрес сдачи флагов (forcad_url или submit_url)')
        return submit_http(url, settings.get('team_token', ''), flags)
    if mode == 'tcp':
        host, _, port = (settings.get('submit_addr') or '').rpartition(':')
        if not host or not port.isdigit():
            raise GameError('submit_addr должен быть host:port')
        return submit_tcp(host, int(port), flags, settings.get('team_token', ''))
    if mode == 'command':
        return submit_command(settings.get('submit_command', ''), flags)
    raise GameError('неизвестный способ сдачи: %s' % mode)


def now():
    return time.time()
