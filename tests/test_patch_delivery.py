"""Local HTTP and SQLite tests for approved patch delivery, replay and recovery."""
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adkit.agent import cli, delivery, patching, supervisor
from adkit.common import diffs
from adkit.common.panel import Panel as Client, PanelError
from adkit.server import auth, logic, observability, patch_review, routes
from adkit.server.db import DB
from adkit.server.main import Panel


class Interrupted(BaseException):
    """Simulate losing the process, outside a normal error/rollback path."""


class PatchDeliveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.root = base / 'service'
        self.root.mkdir()
        self.file = self.root / 'version.txt'
        self.file.write_text('one\n')
        self.backups = base / 'backups'
        self.manifest = self.backups / '1' / 'manifest.json'
        env = patch.dict(os.environ, ADKIT_BACKUPS=str(self.backups), ADKIT_PATCH_POLICY='')
        env.start()
        self.addCleanup(env.stop)
        self.db = DB(base / 'panel.db')
        self.addCleanup(self.db.con().close)
        server = Panel(('127.0.0.1', 0), self.db)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:%d' % server.server_address[1]
        self.client = Client(url, auth.create_agent(self.db, 'local', 'vulnbox'))
        self.other = Client(url, auth.create_agent(self.db, 'other', 'vulnbox'))
        sid = logic.service_id(self.db, 'web', path=str(self.root), forcad_task='notes')
        logic.store_sources(self.db, 'web', [{'path': self.file.name, 'content': 'one\n'}], True)
        self.pid = logic.create_patch(self.db, sid, 'version', diffs.unified(self.file.name, 'one\n', 'two\n'), 'op')
        logic.approve_patch(self.db, self.pid, 'op')

    def sync(self):
        return delivery.sync_once(self.client, log=lambda _: None)

    def status(self):
        return self.db.value('SELECT status FROM patches WHERE id=?', (self.pid,))

    def browser(self):
        return SimpleNamespace(app=SimpleNamespace(db=self.db), who='operator', body=lambda: {},
                               publish=lambda *args: None)

    def report_round(self, rnd, verdict):
        return self.client.post('/agent/game', {'scoreboard': {'teams': [{'id': 1, 'name': 'Home'}],
            'tasks': [{'id': 1, 'name': 'notes'}], 'state': {'round': rnd, 'team_tasks': [
                {'team_id': 1, 'task_id': 1, 'status': verdict}]}}})

    def live_service(self):
        from lab.service import Service
        (self.root / 'settings.py').write_text('DEBUG = False\n')
        service = Service(('127.0.0.1', 0), 'notes', self.root.parent / 'data', self.root)
        self.addCleanup(service.server_close)
        thread = threading.Thread(target=service.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(service.shutdown)
        return service.server_address[1]

    def agent_env(self, policy):
        return dict(os.environ, ADKIT_PATCH_POLICY=str(policy), ADKIT_PANEL=self.client.base,
                    ADKIT_TOKEN=self.client.token, ADKIT_CONFIG=str(self.root.parent / 'local.json'))

    def test_supervisor_finishes_active_patch_on_sigterm(self):
        port = self.live_service()
        script = self.root.parent / 'await_release.py'
        script.write_text(
            "import time, pathlib\n"
            "root = pathlib.Path(__file__).parent\n"
            "(root / 'checking').touch()\n"
            "while not (root / 'release').exists(): time.sleep(.02)\n")
        policy = self.root.parent / 'policy.json'
        policy.write_text(json.dumps({'require_health': True, 'services': {'web': {
            'root': str(self.root), 'checks': [[sys.executable, str(script)]], 'timeout': 10,
            'health': {'url': 'http://127.0.0.1:%d/health' % port, 'monitor': True,
                       'json_equals': {'service': 'notes', 'ok': True}}}}}))
        child = subprocess.Popen(
            [sys.executable, '-Bu', '-m', 'adkit.agent', 'run', '--scan-interval', '0',
             '--health-interval', '1', '--sync-interval', '1'],
            env=self.agent_env(policy), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        release = self.root.parent / 'release'
        try:
            deadline = time.monotonic() + 6
            while time.monotonic() < deadline and child.poll() is None:
                if (self.root.parent / 'checking').exists() and self.db.value('SELECT ok FROM health'):
                    break
                time.sleep(.02)
            self.assertEqual(self.status(), 'applying')
            self.assertTrue((self.root.parent / 'checking').exists())
            self.assertEqual(self.file.read_text(), 'two\n')
            self.assertTrue(self.db.value('SELECT ok FROM health'))
            child.terminate()
            release.touch()
            _, stderr = child.communicate(timeout=8)
            self.assertEqual(child.returncode, 0, stderr)
            self.assertEqual(self.status(), 'applied')
            self.assertEqual(json.loads(self.manifest.read_text())['state'], 'applied')
            self.assertFalse(list(self.backups.glob('.job-*')))
        finally:
            release.touch()
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=5)

    def test_live_record_survives_approved_change_and_sla_rollback(self):
        from lab import record_check
        port = self.live_service()
        original = record_check.request(port, '/records', {'content': 'surviving note'})
        original['content'] = 'surviving note'
        profile = record_check.profile('notes', port, self.root, Path(record_check.__file__).resolve())
        profile['health'].update(successes=2, interval_ms=0, monitor=True)
        policy = self.root.parent / 'policy.json'
        policy.write_text(json.dumps({'require_health': True, 'require_record_check': True,
                                      'services': {'web': profile}}))
        with patch.dict(os.environ, ADKIT_PATCH_POLICY=str(policy)):
            logic.update_settings(self.db, {'our_name': 'Home', 'auto_revert': '1'}, 'op')
            self.assertTrue(self.report_round(10, 101)['our_team'])
            report = supervisor.health_report(self.client.get('/agent/services-list'), threading.Event())
            self.assertTrue(report[0]['ok'])
            self.assertEqual(self.client.post('/agent/health', {'services': report})['accepted'], 1)
            self.assertEqual(patch_review.review(self.db, self.pid)['patch_checks'], 'records')
            self.assertEqual(self.sync(), 0)
            self.assertEqual(self.file.read_text(), 'two\n')
            record_check.verify(port, original)
            self.assertEqual(self.report_round(11, 104)['alerts'], 1)
            self.assertEqual(self.report_round(11, 104)['alerts'], 0)
            self.assertEqual(self.status(), 'revert_requested')
            self.assertFalse(self.other.get('/agent/tasks'))
            self.assertEqual(self.sync(), 0)
            self.assertEqual(self.status(), 'reverted')
            self.assertEqual(self.file.read_text(), 'one\n')
            record_check.verify(port, original)
            self.assertEqual(self.db.value("SELECT count(*) FROM tasks WHERE kind='revert_patch'"), 1)
            self.assertFalse(list(self.backups.glob('.check-*')))
            self.assertFalse(list(self.backups.glob('.job-*')))

    def test_idempotent_confirmation_after_panel_commit_and_lost_response(self):
        post = self.client.post

        def lose_ack(path, data):
            ack = post(path, data)
            if data['status'] == 'done':
                raise PanelError('reply lost after commit')
            return ack

        with patch.object(self.client, 'post', side_effect=lose_ack), self.assertRaises(PanelError):
            self.sync()
        self.assertEqual(self.status(), 'applied')
        before = self.db.one('SELECT * FROM patches')
        receipt, = self.backups.glob('.job-*.json')
        self.assertEqual(delivery.sync_once(self.other), 0)
        self.assertTrue(receipt.exists())
        with patch.object(cli, 'apply_patch') as action:
            self.assertEqual(self.sync(), 0)
            action.assert_not_called()
        self.assertFalse(receipt.exists())
        self.assertEqual(self.db.one('SELECT * FROM patches'), before)
        self.assertEqual(self.file.read_text(), 'two\n')
        for invalid in ('a', '0'*33, ','.join(['a'*32]*51)):
            with self.assertRaisesRegex(PanelError, '400'):
                self.client.get('/agent/tasks?resume=1&receipts=' + invalid)

    def test_failed_revert_can_retry_but_not_discard_or_reapply(self):
        self.assertEqual(self.sync(), 0)
        self.file.write_text('local edit\n')
        logic.request_revert(self.db, self.pid, 'op')
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status(), 'failed')
        self.assertEqual(self.file.read_text(), 'local edit\n')
        detail = patch_review.review(self.db, self.pid)
        self.assertEqual(detail['delivery_target']['path'], str(self.root))
        self.assertTrue(detail['applied_at'])
        with self.assertRaises(ValueError):
            logic.approve_patch(self.db, self.pid, 'op')
        with self.assertRaises(ValueError):
            routes.patch_action(self.browser(), self.pid, 'discard')
        self.file.write_text('two\n')
        routes.patch_action(self.browser(), self.pid, 'revert')
        with self.assertRaises(ValueError):
            routes.patch_action(self.browser(), self.pid, 'revert')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'reverted')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_interrupted_auto_recovery_stays_actionable_without_claiming_success(self):
        with patch.object(patching, 'restart', side_effect=ValueError('unavailable')):
            self.assertEqual(self.sync(), 1)
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(self.status(), 'recovery_required')
        detail = patch_review.review(self.db, self.pid)
        self.assertIsNone(detail['applied_at'])
        self.assertEqual(detail['delivery_target']['agent'], 'local')
        self.assertEqual(detail['target_id'], json.loads(self.manifest.read_text())['delivery'])
        report = observability.diagnostics(self.db)
        self.assertEqual(next(c for c in report['checks'] if c['id'] == 'patch-tasks')['state'], 'warn')
        with self.assertRaises(ValueError):
            logic.approve_patch(self.db, self.pid, 'op')
        with self.assertRaises(ValueError):
            routes.patch_action(self.browser(), self.pid, 'discard')
        with self.assertRaises(routes.HTTPError):
            routes.delete_service(self.browser(), detail['service_id'])
        self.db.run("UPDATE services SET path='/moved'")
        logic.request_revert(self.db, self.pid, 'op')
        self.assertFalse(self.other.get('/agent/tasks'))
        with patch.object(patching, 'restart', side_effect=ValueError('not ready')):
            self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status(), 'recovery_required')
        logic.request_revert(self.db, self.pid, 'op', detail['target_id'])
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'reverted')
        self.assertEqual(json.loads(self.manifest.read_text())['state'], 'rolled_back')

    def test_rollback_of_stale_application_rejected_after_reapproval(self):
        self.assertEqual(self.sync(), 0)
        first = patch_review.review(self.db, self.pid)['target_id']
        logic.request_revert(self.db, self.pid, 'op', first)
        self.assertEqual(self.sync(), 0)
        logic.approve_patch(self.db, self.pid, 'op')
        self.assertEqual(self.sync(), 0)
        browser = self.browser()
        browser.body = lambda: {'target_id': first}
        with self.assertRaises(ValueError):
            routes.patch_action(browser, self.pid, 'revert')
        self.assertEqual(self.status(), 'applied')
        self.assertFalse(self.client.get('/agent/tasks'))

    def test_sla_policy_state_is_public_to_the_team_and_audited(self):
        browser = self.browser()
        self.assertIsInstance(routes.patches(browser), list)
        browser.query = {'with_policy': '1'}
        self.assertFalse(routes.patches(browser)['auto_revert'])
        for value in ('1', True, '0', False):
            browser.body = lambda: {'auto_revert': value}
            self.assertEqual(routes.patch_settings(browser)['changed'], ['auto_revert'])
            report = routes.patches(browser)
            self.assertEqual(set(report), {'auto_revert', 'patches'})
            self.assertEqual(report['auto_revert'], bool(int(value)))
        changes = self.db.all("SELECT text FROM activity WHERE kind='settings' ORDER BY id")
        self.assertEqual([row['text'] for row in changes],
                         ['Автооткат по SLA включён', 'Автооткат по SLA выключен'])
        browser.body = lambda: {'auto_revert': 2}
        with self.assertRaises(ValueError):
            routes.patch_settings(browser)
        self.assertFalse(routes.patches(browser)['auto_revert'])

    def test_delete_waits_for_jobs_and_never_reuses_a_backup_number(self):
        sid = str(self.db.value('SELECT service_id FROM patches'))
        with self.assertRaises(routes.HTTPError) as exc:
            routes.delete_service(self.browser(), sid)
        self.assertEqual(exc.exception.code, 409)
        self.assertEqual(self.sync(), 0)
        logic.request_revert(self.db, self.pid, 'op')
        with self.assertRaises(routes.HTTPError):
            routes.delete_service(self.browser(), sid)
        self.assertEqual(self.sync(), 0)
        routes.delete_service(self.browser(), sid)
        new = logic.service_id(self.db, 'renamed', path=str(self.root))
        logic.store_sources(self.db, 'renamed', [{'path': self.file.name, 'content': 'one\n'}], True)
        pid = logic.create_patch(self.db, new, 'next', diffs.unified(self.file.name, 'one\n', 'three\n'), 'op')
        self.assertGreater(pid, self.pid)
        logic.approve_patch(self.db, pid, 'op')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'three\n')
        self.assertEqual(json.loads(self.manifest.read_text())['state'], 'rolled_back')

    def test_result_lost_before_delivery_retries_only_receipt(self):
        post = self.client.post

        def disconnect(path, data):
            if data['status'] == 'done':
                raise PanelError('disconnected')
            return post(path, data)

        with patch.object(self.client, 'post', side_effect=disconnect), self.assertRaises(PanelError):
            self.sync()
        self.assertEqual(self.status(), 'applying')
        self.assertEqual(self.file.read_text(), 'two\n')
        self.assertFalse(self.client.get('/agent/tasks'))
        self.assertFalse(self.other.get('/agent/tasks?resume=1'))
        self.assertEqual(len(self.client.get('/agent/tasks?resume=1')), 1)
        with patch.object(cli, 'apply_patch') as action:
            self.assertEqual(self.sync(), 0)
            action.assert_not_called()
        self.assertEqual(self.status(), 'applied')
        self.assertFalse(list(self.backups.glob('.job-*.json')))

    def test_lost_claim_response_retried_by_same_worker(self):
        post = self.client.post

        def disconnect(path, data):
            post(path, data)
            raise PanelError('lost acknowledgement')

        with patch.object(self.client, 'post', side_effect=disconnect), self.assertRaises(PanelError):
            self.sync()
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'applied')
        self.assertEqual(self.file.read_text(), 'two\n')

    def test_missing_receipt_does_not_reexecute_a_running_job(self):
        job, = self.client.get('/agent/tasks')
        self.client.post('/agent/tasks/%d' % job['id'], {
            'status': 'running', 'claim': 'a'*32, 'delivery': job['delivery']})
        with patch.object(cli, 'apply_patch') as action:
            self.assertEqual(self.sync(), 1)
            action.assert_not_called()
        self.assertEqual(self.status(), 'applying')
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertFalse(self.manifest.exists())
        self.assertFalse(list(self.backups.glob('.job-*')))
        self.assertEqual(self.db.value('SELECT status FROM tasks'), 'running')

    def enqueue_version(self, service, root, version):
        sid = logic.service_id(self.db, service, path=str(root))
        logic.store_sources(self.db, service, [{'path': self.file.name, 'content': 'one\n'}], True)
        diff = diffs.unified(self.file.name, 'one\n', version + '\n')
        pid = logic.create_patch(self.db, sid, 'new release', diff, 'op')
        logic.approve_patch(self.db, pid, 'op')
        return pid

    def test_recovery_pauses_only_its_own_queue_and_has_priority_when_retried(self):
        second = self.enqueue_version('web', self.root, 'three')
        first, = self.client.get('/agent/tasks')
        self.assertEqual(json.loads(first['payload'])['patch_id'], self.pid)
        with patch.object(patching, 'restart', side_effect=ValueError('restart failed')):
            self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status(), 'recovery_required')
        self.assertFalse(self.client.get('/agent/tasks'))
        unrelated = self.root.parent / 'unrelated'
        unrelated.mkdir()
        other_file = unrelated / self.file.name
        other_file.write_text('one\n')
        self.enqueue_version('unrelated', unrelated, 'other')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(other_file.read_text(), 'other\n')
        self.assertEqual(self.file.read_text(), 'one\n')
        logic.request_revert(self.db, self.pid, 'op')
        self.assertFalse(self.other.get('/agent/tasks'))
        retry, = self.client.get('/agent/tasks')
        self.assertEqual(retry['kind'], 'revert_patch')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'reverted')
        next_job, = self.client.get('/agent/tasks')
        self.assertEqual(json.loads(next_job['payload'])['patch_id'], second)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'three\n')

    def test_recheck_queue_on_claim_when_a_revert_arrived_after_polling(self):
        self.assertEqual(self.sync(), 0)
        self.enqueue_version('web', self.root, 'three')
        pending, = self.other.get('/agent/tasks')
        logic.request_revert(self.db, self.pid, 'op')
        with self.assertRaisesRegex(PanelError, '409'):
            self.other.post('/agent/tasks/%d' % pending['id'], {
                'status': 'running', 'delivery': pending['delivery'], 'claim': 'a'*32})
        self.assertFalse(self.other.get('/agent/tasks'))
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'three\n')

    def test_sync_once_exit_codes_distinguish_failed_patch_and_failed_delivery(self):
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()), \
                patch.dict(os.environ, self.agent_env(self.root.parent / 'missing.json')):
            with patch.object(Client, 'get', side_effect=PanelError('offline')):
                self.assertEqual(cli.main(['sync', '--once']), 2)
            self.assertEqual(self.status(), 'approved')
            self.assertEqual(cli.main(['sync', '--once']), 1)
            self.assertEqual(self.status(), 'failed')
            self.assertEqual(self.file.read_text(), 'one\n')
            self.assertEqual(cli.main(['sync', '--once']), 0)
            logic.approve_patch(self.db, self.pid, 'op')
            with patch.dict(os.environ, ADKIT_PATCH_POLICY=''):
                self.assertEqual(cli.main(['sync', '--once']), 0)
            self.assertEqual(self.status(), 'applied')
            self.assertEqual(self.file.read_text(), 'two\n')

    def test_incomplete_panel_reply_does_not_print_payload_or_start_patch(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), patch.dict(os.environ, self.agent_env('')), \
                patch('urllib.request.OpenerDirector.open') as send:
            response = send.return_value.__enter__.return_value
            response.read.side_effect = http.client.IncompleteRead(b'partial contents', 100)
            self.assertEqual(cli.main(['sync', '--once']), 2)
            send.return_value.__exit__.assert_called_once()
            send.assert_called_once()
        self.assertNotIn('partial contents', errors.getvalue())
        self.assertEqual(self.status(), 'approved')
        self.assertEqual(self.file.read_text(), 'one\n')

    def delay_result(self):
        logic.update_settings(self.db, {'our_name': 'Home', 'auto_revert': '1'}, 'op')

        post = self.client.post

        def lose_result(path, data):
            if data['status'] == 'done':
                raise PanelError('disconnected')
            return post(path, data)

        self.report_round(10, 101)
        with patch.object(self.client, 'post', side_effect=lose_result), self.assertRaises(PanelError):
            self.sync()

    def test_matching_fresh_sla_failure_before_result_is_reconciled_once(self):
        self.delay_result()
        self.report_round(11, 104)
        self.assertEqual(self.status(), 'applying')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'revert_requested')
        self.report_round(11, 104)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'reverted')
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(self.db.value("SELECT count(*) FROM tasks WHERE kind='revert_patch'"), 1)

    def test_old_sla_failure_is_not_automatically_replayed_on_delivery(self):
        self.delay_result()
        self.report_round(11, 104)
        self.db.run("UPDATE sla SET ts=ts-90 WHERE round=11")
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.status(), 'applied')
        self.assertFalse(self.client.get('/agent/tasks'))

    def test_late_receipt_keeps_the_original_sla_window(self):
        self.delay_result()
        for rnd in (11, 12, 13):
            self.report_round(rnd, 101)
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.db.value('SELECT applied_round FROM patches'), 10)
        self.report_round(14, 104)
        self.assertEqual(self.status(), 'applied')
        self.assertFalse(self.client.get('/agent/tasks'))

    def test_interrupt_after_replace_restores_before_new_approval(self):
        with patch.object(patching, 'restart', side_effect=Interrupted), self.assertRaises(Interrupted):
            self.sync()
        self.assertEqual(self.file.read_text(), 'two\n')
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(self.status(), 'failed')
        self.assertEqual(json.loads(self.manifest.read_text())['state'], 'rolled_back')
        logic.approve_patch(self.db, self.pid, 'op')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'two\n')

    def test_process_exit_recovers_same_record_and_cleans_private_state(self):
        phases = self.root.parent / 'phases.txt'
        script = self.root.parent / 'check.py'
        script.write_text(
            "import os, pathlib, sys\n"
            "phase = os.environ['ADKIT_CHECK_PHASE']\n"
            "marker = pathlib.Path(os.environ['ADKIT_CHECK_STATE'])\n"
            "if phase == 'before': marker.write_text('private fixture')\n"
            "else: assert marker.read_text() == 'private fixture'\n"
            "with open(sys.argv[1], 'a') as log: print(phase, file=log)\n")
        policy = self.root.parent / 'policy.json'
        policy.write_text(json.dumps({'require_record_check': True, 'services': {
            'web': {'root': str(self.root), 'record_check': [sys.executable, str(script), str(phases)]}}}))
        env = self.agent_env(policy)
        child = subprocess.run([sys.executable, '-B', '-c',
            "import os; from adkit.agent import cli, patching; "
            "patching.restart = lambda _: os._exit(23); cli.main(['sync', '--once'])"],
            env=env, timeout=10, capture_output=True)
        self.assertEqual(child.returncode, 23, child.stderr)
        self.assertEqual(self.file.read_text(), 'two\n')
        self.assertEqual(len(list(self.backups.glob('.check-*/record'))), 1)
        self.assertNotIn('private fixture', self.manifest.read_text())
        with patch.dict(os.environ, ADKIT_PATCH_POLICY=str(policy)):
            self.assertEqual(self.sync(), 1)
        self.assertEqual(self.file.read_text(), 'one\n')
        self.assertEqual(phases.read_text().splitlines(), ['before', 'restored'])
        self.assertFalse(list(self.backups.glob('.check-*')))
        self.assertNotIn('private fixture', self.db.value('SELECT result FROM tasks'))

    def test_interrupt_during_backup_can_be_reapproved(self):
        write = patching.atomic

        def interrupt(path, *args, **kwargs):
            write(path, *args, **kwargs)
            if path.parent.name == 'before':
                raise Interrupted

        with patch.object(patching, 'atomic', side_effect=interrupt), self.assertRaises(Interrupted):
            self.sync()
        self.assertEqual(json.loads(self.manifest.read_text())['state'], 'staging')
        self.assertEqual(self.sync(), 1)
        self.assertEqual(self.status(), 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')
        logic.approve_patch(self.db, self.pid, 'op')
        self.assertEqual(self.sync(), 0)
        self.assertEqual(self.file.read_text(), 'two\n')

    def test_unreadable_backup_stops_before_any_service_write(self):
        write = patching.atomic

        def damaged(path, *args, **kwargs):
            write(path, *args, **kwargs)
            if path.parent.name == 'before':
                path.write_bytes(b'incomplete')

        with patch.object(patching, 'atomic', side_effect=damaged), patch.object(patching, 'restart') as restart:
            self.assertEqual(self.sync(), 1)
            restart.assert_not_called()
        self.assertEqual(self.status(), 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_interrupt_after_rollback_never_reapplies(self):
        save = delivery._save

        def interrupt(path, state):
            if state['status'] == 'failed':
                raise Interrupted()
            save(path, state)

        with patch.object(delivery, '_save', side_effect=interrupt), patch.object(
                patching, 'restart', side_effect=[ValueError('failed'), None]), self.assertRaises(Interrupted):
            self.sync()
        self.assertEqual(self.file.read_text(), 'one\n')
        with patch.object(patching, 'restart') as restart:
            self.assertEqual(self.sync(), 1)
            restart.assert_not_called()
        self.assertEqual(self.status(), 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_interrupt_during_revert_rechecks_recovery(self):
        self.assertEqual(self.sync(), 0)
        logic.request_revert(self.db, self.pid, 'op')
        with patch.object(patching, 'restart', side_effect=Interrupted), self.assertRaises(Interrupted):
            self.sync()
        self.assertEqual(json.loads(self.manifest.read_text())['state'], 'rolling_back')
        with patch.object(patching, 'restart') as restart:
            self.assertEqual(self.sync(), 0)
            restart.assert_called_once()
        self.assertEqual(self.status(), 'reverted')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_revert_uses_original_owner_path_and_container(self):
        self.assertEqual(self.sync(), 0)
        self.db.run("UPDATE services SET name='moved', path='/not/the/service', container='changed'")
        logic.request_revert(self.db, self.pid, 'op')
        self.assertFalse(self.other.get('/agent/tasks'))
        job, = self.client.get('/agent/tasks')
        payload = json.loads(job['payload'])
        self.assertEqual((payload['path'], payload['service'], payload['container']), (str(self.root), 'web', ''))
        with patch.object(patching, 'restart') as restart:
            self.assertEqual(self.sync(), 0)
            restart.assert_called_once_with('')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_claim_conflicts_and_late_replies_cannot_rewrite_history(self):
        job, = self.client.get('/agent/tasks')
        path = '/agent/tasks/%d' % job['id']
        claim = dict(status='running', claim='a' * 32, delivery=job['delivery'])
        done = dict(claim, status='done', result='OK')
        with self.assertRaisesRegex(PanelError, '409'):
            self.client.post(path, done)
        self.client.post(path, claim)
        self.client.post(path, claim)
        for client, body in ((self.client, dict(claim, claim='b'*32)), (self.other, claim),
                             (self.other, done), (self.client, dict(done, delivery='0'*32))):
            with self.assertRaisesRegex(PanelError, '409'):
                client.post(path, body)
        self.client.post(path, done)
        self.db.set_game('round', {'round': 9})
        before = self.db.one('SELECT * FROM patches WHERE id=?', (self.pid,))
        self.client.post(path, done)
        self.assertEqual(self.db.one('SELECT * FROM patches WHERE id=?', (self.pid,)), before)
        logic.request_revert(self.db, self.pid, 'op')
        self.client.post(path, done)
        self.assertEqual(self.status(), 'revert_requested')
        for body in (claim, dict(done, result='different'), dict(done, status='failed')):
            with self.assertRaisesRegex(PanelError, '409'):
                self.client.post(path, body)
        self.assertEqual(self.status(), 'revert_requested')
