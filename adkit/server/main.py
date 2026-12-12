"""Запуск панели: база, пароль команды, HTTP-сервер (потоки) и маршруты."""
import argparse
import os
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

from . import auth, routes, routes_attack  # noqa: F401 — регистрирует маршруты
from .app import Handler, Hub
from .db import DB


class Panel(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, db, trust_proxy=False, secure_cookies=False, verbose=False):
        self.app = self
        self.db = db
        self.hub = Hub()
        self.limiter = auth.Limiter()
        self.stopping = threading.Event()
        self.trust_proxy = trust_proxy
        self.secure_cookies = secure_cookies
        self.verbose = verbose
        super().__init__(address, Handler)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            # Keep the connection for HTTP keep-alive, then release it before
            # the worker exits instead of waiting for a cyclic GC pass.
            self.db.close()


def main(argv=None):
    ap = argparse.ArgumentParser(prog='adkit-panel', description='Панель команды Attack-Defense')
    ap.add_argument('--data', default=os.environ.get('ADKIT_DATA', './data'), help='каталог данных (SQLite)')
    ap.add_argument('--host', default=os.environ.get('ADKIT_HOST', '127.0.0.1'))
    ap.add_argument('--port', type=int, default=int(os.environ.get('ADKIT_PORT', '8080')))
    ap.add_argument('--trust-proxy', action='store_true', help='брать адрес клиента из X-Forwarded-For (за Caddy)')
    ap.add_argument('--secure-cookies', action='store_true', help='cookie только по HTTPS')
    ap.add_argument('-v', '--verbose', action='store_true')
    args = ap.parse_args(argv)

    data = Path(args.data).expanduser().absolute()
    db = DB(data / 'adkit.db')
    created = auth.ensure_password(db, os.environ.get('ADKIT_PASSWORD'))
    if created:
        pass_file = data / 'first-password.txt'
        pass_file.write_text(created + '\n')
        os.chmod(pass_file, 0o600)
        print('Пароль команды создан и записан в %s (удалите файл после того, как сохраните пароль).' % pass_file,
              file=sys.stderr)
    server = Panel((args.host, args.port), db, args.trust_proxy, args.secure_cookies, args.verbose)
    print('adkit panel: http://%s:%d  (данные: %s)' % (args.host, args.port, data), file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stopping.set()
        server.server_close()
        db.close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
