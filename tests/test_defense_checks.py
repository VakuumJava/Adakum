"""Regression checks for patch review, the local record contract and SLA follow-up."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from adkit.agent import autofix, patchcheck, patching
from adkit.common import diffs
from adkit.server import logic, observability, patch_review, routes
from adkit.server.db import DB, now
from lab import record_check
from lab.service import Service, read_settings


class SourceEditTests(unittest.TestCase):
    def edit(self, text, line=1):
        item = {'file': 'settings.py', 'line': line, 'autofix': 'py-debug-off'}
        result = autofix.autofix('.', item, text)
        return result['after'] if result else None

    def test_only_boolean_value_changes(self):
        original = "start('пример', debug=True, label='debug=True')  # debug=True\n"
        self.assertEqual(self.edit(original), original.replace('debug=True', 'debug=False', 1))
        self.assertEqual(self.edit('DEBUG: bool = True\r\n'), 'DEBUG: bool = False\r\n')
        self.assertEqual(self.edit('start(\n    debug = True\n)\n', 2), 'start(\n    debug = False\n)\n')

    def test_ambiguous_or_non_code_is_left_alone(self):
        for value in ("x = 'debug=True'", '# DEBUG = True', 'DEBUG = False', 'debug = 1',
                      'a(debug=True); b(debug=True)', 'DEBUG = True and fn()', 'invalid ('):
            with self.subTest(value=value):
                self.assertIsNone(self.edit(value))


class RecordTransactionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        base = Path(temporary.name)
        self.src = base / 'service'
        self.src.mkdir()
        self.data = base / 'db'
        self.backups = base / 'backups'
        self.config = base / 'policy.json'
        self.old = 'DEBUG = True\n'
        self.new = 'DEBUG = False\n'
        self.settings = self.src / 'settings.py'
        self.settings.write_text(self.old)
        self.task = {'patch_id': 1, 'service': 'notes', 'path': str(self.src),
                     'diff': diffs.unified('settings.py', self.old, self.new),
                     'files': [{'path': 'settings.py', 'sha_before': patching.digest(self.old.encode())}]}

        class Controlled(Service):
            # Only the new version has the injected failure.
            def mode(inner):
                if read_settings(inner.source / 'settings.py')['DEBUG']:
                    return 'normal'
                return super().mode()

        service = Controlled(('127.0.0.1', 0), 'notes', self.data, self.src)
        self.addCleanup(service.server_close)
        thread = threading.Thread(target=service.serve_forever, args=(.02,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(service.shutdown)
        self.port = service.server_address[1]
        self.profile = record_check.profile('notes', self.port, self.src, Path(record_check.__file__).resolve())
        self.profile['health']['attempts'] = 1
        self.save()
        env = patch.dict(os.environ, {'ADKIT_PATCH_POLICY': str(self.config)})
        env.start()
        self.addCleanup(env.stop)

    def save(self):
        self.config.write_text(json.dumps({'require_record_check': True, 'services': {'notes': self.profile}}))

    def test_preflight_default_does_not_write(self):
        import sqlite3
        with contextlib.closing(sqlite3.connect(self.data / 'records.db')) as db, contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(patchcheck.main([]), 0)
            self.assertEqual(db.execute('SELECT count(*) FROM records').fetchone()[0], 0)
            self.assertEqual(patchcheck.main(['--run']), 0)
            self.assertEqual(db.execute('SELECT count(*) FROM records').fetchone()[0], 2)

    def test_good_change_and_explicit_revert(self):
        self.assertEqual(patching.check_kind(dict(self.task, name='notes')), 'records')
        status, message = patching.apply(self.task, self.backups)
        self.assertEqual(status, 'done', message)
        self.assertIn('запись и чтение', message)
        self.assertEqual(self.settings.read_text(), self.new)
        self.assertFalse(list(self.backups.glob('.check-*')))
        self.assertEqual(patching.revert(self.task, self.backups)[0], 'done')
        self.assertEqual(self.settings.read_text(), self.old)

    def test_real_http_failures_restore_files_and_old_data(self):
        for mode in ('corrupt', 'degraded', 'unavailable'):
            with self.subTest(mode=mode):
                (self.data / 'fault.json').write_text(json.dumps({'mode': mode}))
                original = record_check.request(self.port, '/records', {'content': 'before'})
                status, message = patching.apply(self.task, self.backups)
                self.assertEqual(status, 'failed')
                self.assertIn('автоматически откачены', message)
                self.assertEqual(self.settings.read_text(), self.old)
                record_check.verify(self.port, dict(original, content='before'))
                self.assertFalse(list(self.backups.glob('.check-*')))

    def test_missing_or_invalid_record_check_in_strict_policy_cannot_write(self):
        for command in (None, [], [''], 'not a command'):
            self.profile['record_check'] = command
            self.save()
            self.assertEqual(patching.apply(self.task, self.backups)[0], 'failed')
            self.assertEqual(self.settings.read_text(), self.old)
        self.assertEqual(patching.apply(dict(self.task, service='unknown'), self.backups)[0], 'failed')
        self.assertEqual(self.settings.read_text(), self.old)

    def test_precondition_failure_is_reported_without_replacing_files(self):
        self.profile['record_check'] = [sys.executable, '-c', 'print("private"); raise SystemExit(7)']
        self.save()
        status, message = patching.apply(self.task, self.backups)
        self.assertEqual(status, 'failed')
        self.assertNotIn('private', message)
        self.assertIn('до патча', message)
        self.assertFalse((self.backups / '1').exists())
        self.assertEqual(self.settings.read_text(), self.old)

    def test_missing_state_fails_before_applying(self):
        self.profile['record_check'] = [sys.executable, '-c', 'pass']
        self.save()
        self.assertEqual(patching.apply(self.task, self.backups)[0], 'failed')
        self.assertEqual(self.settings.read_text(), self.old)

    def test_distinguishes_old_and_new_record_reads(self):
        # New records round-trip, but a marker read across the change no longer matches.
        script = self.src.parent / 'test.py'
        script.write_text("import os, pathlib, sys\np=pathlib.Path(os.environ['ADKIT_CHECK_STATE'])\n"
                          "phase=os.environ['ADKIT_CHECK_PHASE']\n"
                          "if phase=='before': p.write_text('original')\n"
                          "if phase=='after': sys.exit(4)\n"
                          "if phase=='restored': assert p.read_text()=='original'\n")
        self.profile['record_check'] = [sys.executable, str(script)]
        self.save()
        status, result = patching.apply(self.task, self.backups)
        self.assertEqual(status, 'failed')
        self.assertIn('автоматически откачены', result)
        self.assertEqual(self.settings.read_text(), self.old)


class PanelReviewTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = DB(Path(folder.name) / 'test.db')
        self.addCleanup(self.db.con().close)
        self.h = SimpleNamespace(app=SimpleNamespace(db=self.db), who='operator', publish=lambda *a: None,
                                 body=lambda: {}, agent={'name': 'defense', 'id': 1})
        logic.update_settings(self.db, {'our_name': 'Own'}, 'test')
        sid = logic.service_id(self.db, 'local', path='/srv/example', forcad_task='notes', port=6100)
        logic.store_sources(self.db, 'local', [{'path': 'name.txt', 'content': 'one\n'}], True)
        self.pid = logic.create_patch(self.db, sid, 'rename', diffs.unified('name.txt', 'one\n', 'two\n'), 'tester')
        self.assertEqual(self.pid, 1)

    def patch(self):
        return routes.patch_one(self.h, '1')

    def snapshot(self, n, code, start=None):
        logic.apply_game(self.db, {'round_start': start, 'scoreboard': {'teams': [{'id': 1, 'name': 'Own'}],
            'tasks': [{'id': 1, 'name': 'notes'}], 'state': {'round': n, 'team_tasks': [] if code is None else [
                {'team_id': 1, 'task_id': 1, 'status': code}]}}})

    def approve(self):
        rid = self.patch()['review_id']
        self.h.body = lambda: {'review_id': rid}
        routes.patch_action(self.h, '1', 'approve')
        self.assertEqual(self.patch()['status'], 'approved')
        task, = routes.agent_tasks(self.h)
        logic.task_result(self.db, self.h.agent, task['id'], 'running', '')
        logic.task_result(self.db, self.h.agent, task['id'], 'done', 'OK')

    def test_explicit_review_and_no_duplicate_apply(self):
        with patch.dict(os.environ, {'ADKIT_REQUIRE_PATCH_REVIEW': '1'}):
            with self.assertRaisesRegex(ValueError, 'подтвердите'):
                routes.patch_action(self.h, '1', 'approve')
            self.assertFalse(routes.agent_tasks(self.h))
            self.approve()
            with self.assertRaises(ValueError):
                routes.patch_action(self.h, '1', 'approve')
            self.assertEqual(self.db.value('SELECT COUNT(*) FROM tasks'), 1)
            routes.patch_action(self.h, '1', 'revert')
            with self.assertRaises(ValueError):
                routes.patch_action(self.h, '1', 'revert')
            self.assertEqual(len(routes.agent_tasks(self.h)), 1)

    def test_changed_destination_or_patch_requires_new_review(self):
        for sql in ("UPDATE services SET path='/srv/moved'", "UPDATE services SET container='other'",
                    "UPDATE patches SET diff=diff||char(10)"):
            rid = self.patch()['review_id']
            self.db.run(sql)
            with self.assertRaisesRegex(ValueError, 'изменились'):
                logic.approve_patch(self.db, 1, 'tester', rid)
            self.assertFalse(routes.agent_tasks(self.h))

    def test_capability_report_is_bounded_and_expires(self):
        for kind in ('http', 'records', 'secret text must not persist'):
            self.h.body = lambda: {'services': [{'name': 'local', 'ok': True, 'patch_checks': kind}]}
            routes.agent_health(self.h)
            self.assertEqual(self.patch()['patch_checks'], kind if kind in patch_review.CHECK_KINDS else 'unknown')
            self.assertNotIn('secret text', json.dumps(self.db.game('patch_checks:local')))
        self.db.set_game('patch_checks:local', dict(kind='records', ts=now() - 61))
        self.assertEqual(self.patch()['patch_checks'], 'stale')
        self.assertIn('сведения о проверках патча устарели', next(
            c['detail'] for c in observability.diagnostics(self.db)['checks'] if c['id']=='service-1'))

    def test_two_rounds_same_round_is_not_counted_twice(self):
        self.snapshot(42, 101)
        self.approve()
        self.assertFalse(self.patch()['auto_revert'])
        self.snapshot(43, 101)
        self.snapshot(43, 101)
        self.assertEqual(self.patch()['watch']['state'], 'waiting')
        self.snapshot(44, 110)
        self.assertEqual(self.patch()['watch']['state'], 'incomplete')
        self.snapshot(44, 101)
        self.assertEqual(self.patch()['watch']['state'], 'ok')
        self.assertEqual([r['round'] for r in self.patch()['watch']['rounds']], [43, 44])
        self.assertEqual(routes.patches(self.h)[0]['watch'], self.patch()['watch'])
        self.snapshot(45, 104)
        self.assertEqual(self.patch()['watch']['state'], 'ok')
        self.assertFalse(routes.agent_tasks(self.h))

    def test_unobserved_round_stays_missing(self):
        self.snapshot(12, 101)
        self.approve()
        self.snapshot(13, None)
        self.assertIsNone(logic.our_sla(self.db)[0]['current'])
        self.snapshot(14, 101)
        self.snapshot(15, 101)
        watch = self.patch()['watch']
        self.assertEqual(watch['state'], 'incomplete')
        self.assertEqual([v['state'] for v in watch['rounds']], ['missing', 'up'])

    def test_apply_before_first_valid_snapshot(self):
        self.approve()
        self.assertEqual(self.patch()['watch']['rounds'], [])
        self.snapshot(71, 101)
        self.snapshot(72, 103)
        watch = self.patch()['watch']
        self.assertEqual([r['round'] for r in watch['rounds']], [71,72])
        self.assertEqual(watch['state'], 'failed')
        self.assertFalse(routes.agent_tasks(self.h))

    def test_unknown_verdict_does_not_revert_or_reduce_availability(self):
        logic.update_settings(self.db, {'auto_revert': '1'}, 'tester')
        self.snapshot(1, 101)
        self.approve()
        self.snapshot(2, 110)
        self.assertFalse(routes.agent_tasks(self.h))
        self.assertFalse(self.patch()['suspect'])
        self.assertEqual(logic.our_sla(self.db)[0]['sla'],100.0)
        self.snapshot(2, 101)
        self.snapshot(3, 104)
        self.assertEqual(routes.agent_tasks(self.h)[0]['kind'], 'revert_patch')
        self.assertEqual(len(routes.agent_tasks(self.h)), 1)

    def test_live_round_takes_priority_over_historical_max(self):
        self.snapshot(1260, 101, start=100)
        self.snapshot(1, 103, start=200)
        self.assertEqual(observability.sla_report(self.db, {})['end'],1)
        self.assertEqual(logic.our_sla(self.db)[0]['current'],103)
        self.assertEqual(self.db.value("SELECT round FROM sla WHERE source LIKE 'forcad:%'"), 1260)


if __name__ == '__main__':
    unittest.main()
