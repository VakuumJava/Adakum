"""Regression tests for the operator-facing defensive workflow."""
import contextlib
import io
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import urllib.error
import urllib.request

from adkit.agent import cli, supervisor
from adkit.common import forcad
from lab.service import Service
from adkit.server import logic, routes
from adkit.server.db import DB


class DiscoverTests(unittest.TestCase):
    def test_actual_discover_parses_container(self):
        result = SimpleNamespace(returncode=0, stdout='notes\timage\t127.0.0.1:8101->8101/tcp\t/srv/notes\n', stderr='')
        with patch.object(cli.subprocess, 'run', return_value=result), patch.object(cli.P, 'Panel') as panel:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli.cmd_discover(SimpleNamespace(push=True)), 0)
            service = panel.return_value.post.call_args.args[1]['services'][0]
            self.assertEqual((service['name'], service['port'], service['path']), ('notes', 8101, '/srv/notes'))

    def test_daemon_failure_is_not_empty_success(self):
        result = SimpleNamespace(returncode=1, stdout='', stderr='Cannot connect to Docker')
        with patch.object(cli.subprocess, 'run', return_value=result), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.cmd_discover(SimpleNamespace(push=False)), 1)


class HealthTests(unittest.TestCase):
    def probe(self, status):
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                self.request.recv(2048)
                self.request.sendall(('HTTP/1.1 %s Test\r\nContent-Length: 0\r\n\r\n' % status).encode())
        with socketserver.TCPServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.handle_request)
            thread.start()
            result = supervisor.check_service(server.server_address[1])
            thread.join(5)
            return result

    def test_http_error_is_unhealthy(self):
        self.assertFalse(self.probe(500)[0])
        self.assertFalse(self.probe(503)[0])

    def test_success_and_redirect_are_healthy(self):
        self.assertTrue(self.probe(200)[0])
        self.assertTrue(self.probe(302)[0])

    def test_failed_patch_is_reported_and_loop_survives(self):
        stop = threading.Event()
        task = {'id': 1, 'kind': 'apply_patch', 'payload': '{}'}
        panel = unittest.mock.Mock()
        panel.get.return_value = [task]
        def report(path, payload):
            if payload.get('status') == 'failed':
                stop.set()
        panel.post.side_effect = report
        with patch.object(cli, 'apply_patch', side_effect=OSError('missing patch')), contextlib.redirect_stdout(io.StringIO()):
            supervisor.sync_loop(panel, 0, stop)
        self.assertEqual(panel.post.call_args.args[1]['status'], 'failed')


class ForcadCompatibilityTests(unittest.TestCase):
    def test_spa_html_does_not_poison_prefix_detection(self):
        with patch.object(forcad, '_request', side_effect=[(200, b'<!doctype html>'), (200, b'{"teams": []}')]) as request:
            client = forcad.ForcAD('http://localhost')
            self.assertEqual(client._get('/scoreboard/'), {'teams': []})
            self.assertEqual(client.prefix, '/api/client')
            self.assertEqual(request.call_count, 2)


class ServiceSettingsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = DB(Path(self.tmp.name) / 'panel.db')
        self.addCleanup(self.db.con().close)
        self.sid = logic.service_id(self.db, 'notes')

    def update(self, body):
        h = SimpleNamespace(body=lambda: body, app=SimpleNamespace(db=self.db), who='tester', publish=lambda *_: None)
        return routes.update_service(h, str(self.sid))

    def test_settings_round_trip_and_clear_port(self):
        self.update({'port': '8101', 'proto': 'http', 'owner': 'operator', 'path': '/services/notes'})
        row = self.db.one('SELECT * FROM services WHERE id=?', (self.sid,))
        self.assertEqual((row['port'], row['owner'], row['path']), (8101, 'operator', '/services/notes'))
        self.update({'port': ''})
        self.assertIsNone(self.db.one('SELECT port FROM services WHERE id=?', (self.sid,))['port'])

    def test_invalid_settings_do_not_modify_service(self):
        for body in ({'port': 65536}, {'port': -1}, {'proto': 'file'}, {'name': ''}):
            with self.subTest(body=body), self.assertRaises(ValueError):
                self.update(body)
        self.assertEqual(self.db.one('SELECT name FROM services WHERE id=?', (self.sid,))['name'], 'notes')

    def test_forcad_public_message_reaches_sla(self):
        logic.update_settings(self.db, {'our_name': 'Alpha'}, 'tester')
        logic.apply_game(self.db, {'scoreboard': {'teams': [{'id': 1, 'name': 'Alpha', 'ip': 'team-alpha'}],
            'tasks': [{'id': 1, 'name': 'notes'}], 'state': {'round': 1, 'team_tasks': [
                {'team_id': 1, 'task_id': 1, 'status': 104, 'public_message': 'Service HTTP 503'}]}}})
        self.assertEqual(logic.our_sla(self.db)[0]['message'], 'Service HTTP 503')


class TrainingServiceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        (root / 'settings.py').write_text('DEBUG = True\n')
        self.server = Service(('127.0.0.1', 0), 'notes', root, root)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.base = 'http://127.0.0.1:%d' % self.server.server_address[1]

    def request(self, path, body=None, key=None):
        headers = {'Content-Type': 'application/json'}
        if key:
            headers['Authorization'] = 'Bearer ' + key
        req = urllib.request.Request(self.base + path, data=json.dumps(body).encode() if body else None, headers=headers)
        with urllib.request.urlopen(req, timeout=2) as res:
            return json.load(res)

    def test_owner_can_read_and_unauthorized_read_is_denied(self):
        record = self.request('/records', {'content': 'training-value'})
        path = '/records/' + record['id']
        self.assertEqual(self.request(path, key=record['capability'])['content'], 'training-value')
        with self.assertRaises(urllib.error.HTTPError) as error:
            self.request(path)
        self.assertEqual(error.exception.code, 404)

    def test_operator_fault_recovers_without_losing_data(self):
        record = self.request('/records', {'content': 'original'})
        path = Path(self.tmp.name) / 'fault.json'
        path.write_text('{"mode":"corrupt"}')
        self.assertEqual(self.request('/records/' + record['id'], key=record['capability'])['content'], 'training-corruption')
        path.write_text('{"mode":"normal"}')
        self.assertEqual(self.request('/records/' + record['id'], key=record['capability'])['content'], 'original')
