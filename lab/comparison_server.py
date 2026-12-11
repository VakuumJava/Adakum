"""Serve only archive reads from pinned projects on an ephemeral loopback port.

This adapter does not change their query, authentication or serialization code.
It deliberately does not start workers, receivers, schedulers or submitters.
"""
import argparse
import json
import os
from pathlib import Path
import socket
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('project', choices=('adkit', 's4d', 'destructive'))
    parser.add_argument('--state', type=Path, required=True)
    parser.add_argument('--references', type=Path, required=True)
    parser.add_argument('--adkit-root', type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(args.adkit_root))

    # Imports and read handlers may only open outbound TCP connections to the
    # fixture database on loopback. The archive endpoint itself is allowlisted.
    original_connect = socket.socket.connect

    def local_connect(sock, address):
        if isinstance(address, tuple) and address[0] not in ('127.0.0.1', '::1', 'localhost'):
            raise OSError('Comparison adapter allows only loopback connections')
        return original_connect(sock, address)

    socket.socket.connect = local_connect

    if args.project == 'adkit':
        from adkit.server.app import Handler
        from adkit.server.db import DB
        from adkit.server.main import Panel

        class ArchiveHandler(Handler):
            def dispatch(self, method):
                if method != 'GET' or self.path.split('?')[0] != '/api/journal':
                    return self.send(405, {'error': 'archive-only comparison'})
                return super().dispatch(method)

        server = Panel(('127.0.0.1', 0), DB(args.state / 'adkit.db'))
        server.RequestHandlerClass = ArchiveHandler
        port = server.server_address[1]
        run = server.serve_forever
    else:
        if args.project == 's4d':
            sys.path.insert(0, str(args.references / 'S4DFarm/server/app'))
            from factory import create_app
            app = create_app()
            allowed = ('GET', '/api/filter_flags')
        else:
            sys.path.insert(0, str(args.references / 'DestructiveFarm'))
            os.environ['FLAGS_DATABASE'] = str(args.state / 'destructive.db')
            os.environ['CONFIG'] = str(args.state / 'destructive_config.py')
            from server import app
            allowed = ('POST', '/ui/show_flags')

        def readonly(environ, start_response):
            if (environ['REQUEST_METHOD'], environ['PATH_INFO']) != allowed:
                start_response('405 Method Not Allowed', [('Content-Type', 'text/plain')])
                return [b'archive-only comparison']
            return app(environ, start_response)

        from waitress import create_server
        server = create_server(readonly, host='127.0.0.1', port=0, threads=8)
        port = int(server.effective_port)
        run = server.run

    (args.state / (args.project + '-ready.json')).write_text(json.dumps({'port': port}))
    run()


if __name__ == '__main__':
    main()
