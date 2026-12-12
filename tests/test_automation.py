"""The automation path: startup scan, durable delivery, pause and scoped lab deployment."""
import json
import http.client
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from adkit.agent import farm, farm_cli, supervisor
from adkit.common.panel import PanelError
from adkit.server import auth, logic, observability
from adkit.server.db import DB, now
from lab import manage


class AutomationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = DB(self.root / 'panel.db')
        self.addCleanup(self.db.con().close)

    def test_documented_entry_point(self):
        result = subprocess.run([sys.executable, '-m', 'adkit.farm', '--help'], capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_training_leak_requires_explicit_mode_and_is_closed_by_patch(self):
        from lab.service import Service
        source = self.root / 'source'
        source.mkdir()
        settings = source / 'settings.py'
        settings.write_text('DEBUG = True\n')
        server = Service(('127.0.0.1', 0), 'notes', self.root / 'data', source)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with server.connection() as con:
            con.execute('INSERT INTO records VALUES(?,?,?,?)', ('id', 'capability-hash', 'training-data', now()))
        def get(path):
            client = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=5)
            try:
                client.request('GET', path)
                response = client.getresponse()
                return response.status, json.loads(response.read())
            finally:
                client.close()
        with patch.dict('os.environ', {'ADKIT_TRAINING_DEBUG': '0'}):
            self.assertEqual(get('/debug/records')[0], 404)
        with patch.dict('os.environ', {'ADKIT_TRAINING_DEBUG': '1'}):
            self.assertEqual(get('/records/id')[0], 404)
            self.assertEqual(get('/debug/records')[1]['records'], [{'content': 'training-data'}])
            settings.write_text('DEBUG = False\n')
            self.assertEqual(get('/debug/records')[0], 404)

    def test_unread_body_does_not_poison_next_request(self):
        from adkit.server.main import Panel
        server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        client = http.client.HTTPConnection('127.0.0.1', server.server_address[1], timeout=5)
        self.addCleanup(client.close)
        client.request('POST', '/api/logout', '{}', {'Content-Type': 'application/json'})
        response = client.getresponse()
        self.assertEqual(response.status, 200)
        self.assertEqual(response.getheader('Connection'), 'close')
        response.read()
        client.request('GET', '/')
        response = client.getresponse()
        self.assertEqual(response.status, 200)
        response.read()
        client.request('POST', '/api/login', headers={'Content-Length': '-1'})
        response = client.getresponse()
        self.assertEqual(response.status, 400)
        response.read()

    def test_report_survives_panel_outage_and_retries_without_running_again(self):
        with patch.object(farm, 'STATE', str(self.root / 'farm.json')):
            report = farm.run_round({}, [], {}, {}, 7)
            panel = Mock()
            panel.post.side_effect = PanelError('offline')
            with self.assertRaises(PanelError):
                farm_cli.deliver_report(panel)
            self.assertEqual(farm.load_state()['pending_report'], report)
            panel.post.side_effect = None
            farm_cli.deliver_report(panel)
            panel.post.assert_called_with('/farm/report', report)
            self.assertNotIn('pending_report', farm.load_state())

    def test_autoscan_runs_at_start_and_isolates_missing_service_root(self):
        stop = threading.Event()
        panel = Mock()
        good = self.root / 'good'
        good.mkdir()
        (good / 'settings.py').write_text('DEBUG = True\n')
        panel.get.return_value = [{'name': 'missing', 'path': str(self.root / 'missing')},
                                  {'name': 'notes', 'path': str(good)}]
        def post(path, body):
            if path == '/agent/scans' and body['service'] == 'notes':
                stop.set()
            return {'new': 1, 'total': 1}
        panel.post.side_effect = post
        supervisor.scan_loop(panel, 1, stop)
        reports = [c.args[1] for c in panel.post.call_args_list if c.args[0] == '/agent/scans']
        self.assertEqual([r['status'] for r in reports], ['error', 'completed'])
        self.assertGreater(reports[1]['findings'], 0)

    def test_settings_reject_invalid_batch_without_partial_write(self):
        with self.assertRaises(ValueError):
            logic.update_settings(self.db, {'our_name': 'changed', 'farm_workers': '0'}, 'test')
        self.assertEqual(logic.settings(self.db)['our_name'], '')

    def test_farm_readiness_excludes_own_team_and_secrets(self):
        token = auth.create_agent(self.db, 'farm', 'farm')
        auth.agent_by_token(self.db, token)
        logic.update_settings(self.db, {'our_ip': '10.1.0.1', 'allowed_cidrs': '10.1.0.0/24',
            'forcad_url': 'http://board', 'team_token': 'private-team-token'}, 'test')
        self.db.set_game('teams', [{'name': 'Alpha', 'ip': '10.1.0.1'}, {'name': 'Bravo', 'ip': '10.1.0.2'},
                                   {'name': 'Outside', 'ip': '192.0.2.1'}])
        self.db.set_game('round', {'round': 1, 'seen': now()})
        self.db.run("INSERT INTO exploits(name,enabled) VALUES('test',1)")
        status = observability.farm_status(self.db)
        self.assertEqual(status['state'], 'ready')
        self.assertEqual(status['targets'], [{'name': 'Bravo', 'ip': '10.1.0.2'}])
        self.assertNotIn('private-team-token', json.dumps(status))
        logic.update_settings(self.db, {'farm_enabled': '0'}, 'test')
        self.assertEqual(observability.farm_status(self.db)['state'], 'paused')

    def test_lab_farm_network_and_state_are_persistent_and_private(self):
        with patch.object(manage, 'STATE', self.root):
            manage.generate_compose({'forcad_password': 'test-only-password'})
        cfg = json.loads((self.root / 'compose.json').read_text())
        worker = cfg['services']['farm']
        self.assertEqual(worker['command'][2:4], ['adkit.farm', 'run'])
        self.assertIn('game', worker['networks'])
        self.assertNotIn('edge', worker['networks'])
        self.assertTrue(cfg['networks']['game']['internal'])
        self.assertIn('/state', ' '.join(worker['volumes']))
        self.assertIn('location /debug/ { return 404; }', (self.root / 'nginx.conf').read_text())

    def test_primary_panel_has_separate_patch_and_farm_state(self):
        (self.root / 'primary.json').write_text('{"panel":"https://ad.example.test"}')
        with patch.object(manage, 'STATE', self.root):
            manage.generate_compose({'forcad_password': 'test-only-password'}, 'example.test')
            self.assertEqual(manage.public_urls()['panel'], 'https://ad.example.test')
        services = json.loads((self.root / 'compose.json').read_text())['services']
        self.assertEqual(services['agent']['environment']['ADKIT_BACKUPS'], '/backups/primary')
        self.assertEqual(services['farm']['environment']['ADKIT_FARM_STATE'], '/state/primary-state.json')


if __name__ == '__main__':
    unittest.main()
