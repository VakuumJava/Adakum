"""Клиент API панели для агента вулнбокса и фермы: токен агента, JSON, повторы.

Конфигурация хранится в JSON-файле (по умолчанию ~/.adkit.json или путь из ADKIT_CONFIG):
{"panel": "https://ad.vakuum.cc", "token": "...", "name": "vulnbox"}
"""
import http.client
import json
import os
import ssl
import time
import urllib.error
import urllib.request
from pathlib import Path


def config_path():
    return Path(os.environ.get('ADKIT_CONFIG') or Path.home() / '.adkit.json')


def load_config():
    path = config_path()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError):
        data = {}
    if os.environ.get('ADKIT_PANEL'):
        data['panel'] = os.environ['ADKIT_PANEL']
    if os.environ.get('ADKIT_TOKEN'):
        data['token'] = os.environ['ADKIT_TOKEN']
    return data


def save_config(data):
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)
    return path


class PanelError(Exception):
    pass


class Panel:
    def __init__(self, base=None, token=None, timeout=20, insecure=False):
        cfg = load_config()
        self.base = (base or cfg.get('panel') or '').rstrip('/')
        self.token = token or cfg.get('token') or ''
        self.timeout = timeout
        self.context = ssl._create_unverified_context() if insecure or cfg.get('insecure') else None
        if not self.base or not self.token:
            raise PanelError('панель не настроена: выполните setup --panel URL --token TOKEN')

    def call(self, method, path, body=None, retries=2, raw=False):
        data = json.dumps(body).encode() if body is not None else None
        headers = {'Authorization': 'Bearer ' + self.token, 'User-Agent': 'adkit-agent/1',
                   'Accept': 'application/json'}
        if data is not None:
            headers['Content-Type'] = 'application/json'
        handlers = [urllib.request.ProxyHandler({})]
        if self.context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=self.context))
        opener = urllib.request.build_opener(*handlers)
        last = None
        for attempt in range(retries + 1):
            req = urllib.request.Request(self.base + path, data=data, method=method, headers=headers)
            try:
                with opener.open(req, timeout=self.timeout) as resp:
                    payload = resp.read()
                    if raw:
                        return payload
                    return json.loads(payload.decode('utf-8')) if payload else {}
            except urllib.error.HTTPError as exc:
                with exc:
                    try:
                        text = exc.read(2000).decode('utf-8', 'replace')
                    except (OSError, http.client.HTTPException):
                        text = 'неполный ответ'
                if exc.code in (400, 401, 403, 404, 409, 413):
                    try:
                        text = json.loads(text).get('error', text)
                    except (ValueError, AttributeError):
                        pass
                    raise PanelError('панель: HTTP %d: %s' % (exc.code, text))
                last = 'HTTP %d' % exc.code
            except (urllib.error.URLError, OSError, ValueError) as exc:
                last = str(getattr(exc, 'reason', exc))
            except http.client.HTTPException:
                # The panel may have committed the request before a truncated
                # response. Let the caller reconcile its delivery journal.
                raise PanelError('панель вернула неполный HTTP-ответ') from None
            if attempt < retries:
                time.sleep(1.5 * (attempt + 1))
        raise PanelError('панель недоступна: %s' % last)

    def get(self, path, **kw):
        return self.call('GET', path, **kw)

    def post(self, path, body=None, **kw):
        return self.call('POST', path, body if body is not None else {}, **kw)
