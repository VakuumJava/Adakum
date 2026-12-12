"""Real loopback health endpoints and isolated policy validation."""
import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from adkit.agent import patchcheck, patching, readiness, supervisor
from adkit.common import diffs


class ReadinessTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.root = self.base / 'web'
        self.root.mkdir()
        self.version = self.root / 'version.txt'
        self.version.write_text('1\n')
        self.config = self.base / 'policy.json'
        self.requests = []
        current = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                current.requests.append(self.path)
                body = json.dumps({'ready': True, 'details': [{'replicas': 1}],
                                   'version': int(current.version.read_text()), 'note': 'private'}).encode()
                if self.path == '/redirect':
                    self.send_response(302)
                    self.send_header('Location', '/status')
                else:
                    self.send_response(503 if self.path == '/down' else 200, 'private')
                if self.path == '/large':
                    body = b' ' * (readiness.MAX_BODY + 1)
                if self.path == '/invalid':
                    body = b'not json private'
                if self.path == '/duplicate':
                    body = b'{"ready":false,"ready":true}'
                if self.path == '/overflow':
                    body = b'{"ready":true,"score":1e9999}'
                if self.path == '/nan':
                    body = b'{"ready":true,"score":NaN}'
                if self.path == '/slow':
                    body = b' ' * 40 + body
                self.send_header('Content-Length', str(len(body) + (10 if self.path == '/short' else 0)))
                self.end_headers()
                try:
                    if self.path == '/slow':
                        for byte in body:
                            self.wfile.write(bytes([byte]))
                            time.sleep(.02)
                    else:
                        self.wfile.write(body)
                except OSError:
                    pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        self.url = 'http://127.0.0.1:%d' % server.server_address[1]
        self.rule = {'url': self.url + '/status', 'json_equals': {'ready': True},
                     'attempts': 1, 'interval_ms': 0, 'monitor': True}
        self.profile = {'root': str(self.root), 'health': self.rule}
        self.services = {'web': self.profile}
        self.save()
        env = patch.dict(os.environ, ADKIT_PATCH_POLICY=str(self.config))
        env.start()
        self.addCleanup(env.stop)

    def save(self):
        self.config.write_text(json.dumps({'services': self.services, 'require_health': True}))

    def task(self):
        return {'patch_id': 1, 'service': 'web', 'path': str(self.root),
                'diff': diffs.unified('version.txt', '1\n', '2\n'),
                'files': [{'path': 'version.txt', 'sha_before': patching.digest(b'1\n')}]}

    def command(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = patchcheck.main(['--json', *argv])
        return code, json.loads(out.getvalue())

    def test_health_json_output_mixed_result_and_no_commands(self):
        self.profile.update(checks=[['private']], record_check=['private'])
        self.services['other'] = dict(self.profile, health=dict(self.rule, url=self.url + '/down'))
        self.save()
        with patch.object(patching.process, 'run') as execute:
            self.assertEqual(self.command()[0], 0)
            self.assertFalse(self.requests)
            code, data = self.command('--health')
            self.assertEqual((code, data['mode'], data['ok']), (1, 'health', False))
            self.assertEqual([s['ok'] for s in data['services']], [False, True])
            self.assertNotIn('private', json.dumps(data))
            self.assertNotIn('127.0.0.1', json.dumps(data))
            self.assertEqual(self.command('--service', 'web', '--health')[0], 0)
            self.assertEqual(self.command('--service', 'missing', '--health')[0], 2)
            execute.assert_not_called()

    def test_cli_does_not_change_service_policy_environment(self):
        bad = self.base / 'other.json'
        bad.write_text('INVALID')
        self.assertEqual(self.command('--policy', str(bad))[0], 2)
        self.assertEqual(os.environ['ADKIT_PATCH_POLICY'], str(self.config))

    def test_nested_expectations_are_typed(self):
        self.rule['json_equals'] = {'details': [{'replicas': True}]}
        with self.assertRaisesRegex(readiness.CheckError, 'JSON'):
            patching.health(self.profile)
        self.rule['json_equals'] = {'details': [{'replicas': 1}]}
        self.assertIn('HTTP 200', patching.health(self.profile))

    def test_bad_answers_and_redirect_do_not_leak_text(self):
        for path in ('/invalid', '/redirect', '/large', '/short', '/down', '/duplicate', '/overflow', '/nan'):
            with self.subTest(path=path), self.assertRaises(readiness.CheckError) as error:
                readiness.probe(dict(self.rule, url=self.url + path))
            self.assertNotIn('private', str(error.exception))
        self.assertNotIn('/status', self.requests)

    def test_duplicate_profile_cannot_override_requirements(self):
        self.config.write_text('{"services":{},"require_health":true,"require_health":false}')
        with self.assertRaisesRegex(ValueError, 'JSON'):
            patching.read_policy()
        self.assertEqual(self.command()[0], 2)
        self.assertFalse(self.requests)

    def test_slow_trickle_has_a_total_budget(self):
        start = time.monotonic()
        with self.assertRaisesRegex(readiness.CheckError, 'время'):
            readiness.probe(dict(self.rule, url=self.url + '/slow', timeout_ms=150))
        self.assertLess(time.monotonic() - start, 1.5)

    def test_invalid_settings_rejected_before_record_or_file_changes(self):
        for key, value in (('url', 'file:///tmp/local'), ('url', 'http://user:private@localhost'),
                           ('url', 'http://localhost:99999'), ('url', 'http://localhost/ bad'),
                           ('attempts', 0), ('attempts', True), ('timeout_ms', False), ('interval_ms', -1),
                           ('status', 302), ('monitor', 1), ('baseline_json_equals', []),
                           ('url', 'http://localhost/\x01'), ('json_equals', {})):
            self.services['web'] = dict(self.profile, health=dict(self.rule, **{key: value}))
            self.save()
            with self.subTest(key=key, value=value):
                self.assertEqual(patching.apply(self.task(), self.base / 'backups')[0], 'failed')
                self.assertEqual(self.version.read_text(), '1\n')
        self.services.clear()
        self.save()
        self.assertEqual(patching.apply(self.task(), self.base / 'backups')[0], 'failed')
        self.assertFalse(self.requests)

    def test_baseline_is_distinct_and_rechecked_after_rollback(self):
        self.rule.update(baseline_json_equals={'version': 1}, json_equals={'version': 3})
        self.save()
        status, result = patching.apply(self.task(), self.base / 'backups')
        self.assertEqual(status, 'failed')
        self.assertIn('автоматически откачены', result)
        self.assertEqual(self.version.read_text(), '1\n')
        self.assertEqual(len(self.requests), 3)
        self.rule.update(json_equals={'version': 2})
        self.save()
        self.assertEqual(patching.apply(self.task(), self.base / 'backups')[0], 'done')
        self.assertEqual(patching.revert(self.task(), self.base / 'backups')[0], 'done')

    def test_wrong_baseline_stops_before_write(self):
        self.rule.update(baseline_json_equals={'version': 2})
        self.save()
        status, _ = patching.apply(self.task(), self.base / 'backups')
        self.assertEqual(status, 'failed')
        self.assertFalse((self.base / 'backups/1').exists())
        self.assertEqual(self.version.read_text(), '1\n')

    def test_live_monitor_does_not_execute_checks_or_retry_one_sample(self):
        self.rule.update(attempts=4, successes=2, json_equals={'ready': False})
        self.profile['record_check'] = ['private']
        self.save()
        services = [{'name': 'web', 'path': str(self.root)}, {'name': 'broken', 'port': 70000},
                    None, {'name': 'no-port'}]
        with patch.object(patching.process, 'run') as execute:
            report = supervisor.health_report(services, threading.Event())
            execute.assert_not_called()
        self.assertEqual([r['name'] for r in report], ['web', 'broken'])
        self.assertEqual([r['ok'] for r in report], [False, False])
        self.assertEqual(report[0]['patch_checks'], 'records')
        self.assertEqual(self.requests, ['/status'])
        self.assertNotIn('private', json.dumps(report))

    def test_monitor_is_opt_in(self):
        self.rule['monitor'] = False
        self.save()
        with patch.object(supervisor, 'check_service', return_value=(True, 'HTTP 200', 2)) as check:
            report = supervisor.health_report([dict(name='web', path=str(self.root), port=8000)], threading.Event())
        self.assertTrue(report[0]['ok'])
        self.assertFalse(self.requests)
        check.assert_called_once_with(8000, 'http')
