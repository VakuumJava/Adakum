import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from adkit.agent import patching, autofix, scanner
from adkit.common import diffs
from adkit.server import logic
from adkit.server.db import DB


class PatchTransactions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'service'
        self.root.mkdir()
        self.backups = self.base / 'backups'
        self.env = patch.dict(os.environ, {'ADKIT_PATCH_POLICY': ''})
        self.env.start()
        self.addCleanup(self.env.stop)

    def task(self, edits):
        pieces, files = [], []
        for name, before, after in edits:
            if before is not None:
                path = self.root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(before.encode())
            pieces.append(diffs.unified(name, before, after))
            files.append({'path': name, 'sha_before': patching.digest(before.encode()) if before is not None else ''})
        return {'patch_id': 1, 'service': 'web', 'path': str(self.root), 'diff': ''.join(pieces), 'files': files}

    def test_creation_deletion_crlf_and_no_final_newline_roundtrip(self):
        task = self.task([('config.py', 'DEBUG = True\r\n', 'DEBUG = False\r\n'),
                          ('new.json', None, '{"ok":true}'), ('old.txt', 'old', None)])
        status, message = patching.apply(task, self.backups)
        self.assertEqual(status, 'done', message)
        self.assertEqual((self.root / 'config.py').read_bytes(), b'DEBUG = False\r\n')
        self.assertFalse((self.root / 'old.txt').exists())
        self.assertEqual((self.root / 'new.json').read_text(), '{"ok":true}')
        self.assertEqual(patching.revert(task, self.backups)[0], 'done')
        self.assertEqual((self.root / 'old.txt').read_text(), 'old')
        self.assertFalse((self.root / 'new.json').exists())
        self.assertEqual((self.root / 'config.py').read_bytes(), b'DEBUG = True\r\n')

    def test_invalid_syntax_leaves_all_files_unchanged(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n'), ('b.py', 'b=1\n', 'def broken(:\n')])
        self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')
        self.assertEqual((self.root / 'b.py').read_text(), 'b=1\n')

    def test_changed_or_missing_original_rejected(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        (self.root / 'a.py').unlink()
        self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertFalse((self.root / 'a.py').exists())

    def test_file_list_cannot_hide_a_diff_target(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        task['files'] = []
        self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')

    def test_failure_after_first_commit_restores_first_file(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n'), ('b.py', 'b=1\n', 'b=2\n')])
        original, failures = patching.atomic, []
        def fail_once(path, *args, **kwargs):
            if path == self.root / 'b.py' and not failures:
                failures.append(True)
                raise OSError('simulated write error')
            return original(path, *args, **kwargs)
        with patch.object(patching, 'atomic', side_effect=fail_once):
            status, message = patching.apply(task, self.backups)
        self.assertEqual(status, 'failed', message)
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')
        self.assertEqual((self.root / 'b.py').read_text(), 'b=1\n')

    def test_failed_local_check_rolls_back(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        file = self.base / 'policy.json'
        file.write_text(json.dumps({'services': {'web': {'root': str(self.root),
            'checks': [[sys.executable, '-c', 'raise SystemExit(2)']]}}}))
        with patch.dict(os.environ, {'ADKIT_PATCH_POLICY': str(file)}):
            self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')

    def test_failed_restart_is_failure_and_restores_files(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        task['container'] = 'local-test'
        with patch.object(patching, 'restart', side_effect=ValueError('restart failed')):
            self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')

    def test_retry_is_idempotent_and_does_not_replace_backup(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        (self.root / 'a.py').chmod(0o640)
        self.assertEqual(patching.apply(task, self.backups)[0], 'done')
        self.assertEqual(patching.apply(task, self.backups)[0], 'done')
        self.assertEqual(patching.revert(task, self.backups)[0], 'done')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')
        self.assertEqual((self.root / 'a.py').stat().st_mode & 0o777, 0o640)

    def test_revert_preserves_later_manual_edits(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        self.assertEqual(patching.apply(task, self.backups)[0], 'done')
        (self.root / 'a.py').write_text('a=3\n')
        self.assertEqual(patching.revert(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=3\n')

    def test_interrupted_manifest_is_recovered_on_retry(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        self.assertEqual(patching.apply(task, self.backups)[0], 'done')
        file = self.backups / '1/manifest.json'
        manifest = json.loads(file.read_text())
        manifest['state'] = 'prepared'
        patching.save(file.parent, manifest)
        self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')
        self.assertEqual(patching.apply(task, self.backups)[0], 'done')

    def test_paths_and_symlinks_cannot_escape_service(self):
        with self.assertRaises(ValueError):
            diffs.parse('--- a/../x\n+++ b/../x\n@@ -1 +1 @@\n-a\n+b\n')
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        outside = self.base / 'outside.py'
        outside.write_text('a=1\n')
        (self.root / 'a.py').unlink()
        (self.root / 'a.py').symlink_to(outside)
        self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual(outside.read_text(), 'a=1\n')

    def test_service_lock_blocks_second_apply(self):
        task = self.task([('a.py', 'a=1\n', 'a=2\n')])
        root, backups, _ = patching.context(task, self.backups)
        with patching.locked(root, backups):
            self.assertEqual(patching.apply(task, self.backups)[0], 'failed')
        self.assertEqual((self.root / 'a.py').read_text(), 'a=1\n')


class CompleteAutofixTests(unittest.TestCase):
    def test_shell_fix_refuses_partial_interpolation_and_shadowed_builtins(self):
        for text, line in [('import os\nos.system(f"echo {host} {other()}")\n', 2),
                           ('import os\nstr = lambda x: x\nos.system(f"echo {host}")\n', 3),
                           ('import os\nfrom other import shlex\nos.system(f"echo {host}")\n', 3)]:
            finding = {'file': 'app.py', 'line': line, 'autofix': 'py-shell-quote'}
            self.assertIsNone(autofix.autofix('.', finding, text))

    def test_shell_fix_includes_import_after_future_and_bulk_keeps_it(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'test.db')
            self.addCleanup(db.con().close)
            text = '"""Example."""\nfrom __future__ import annotations\nimport os\nDEBUG = True\nos.system(f"ping {host}")\n'
            sid = logic.store_sources(db, 'web', [{'path': 'app.py', 'content': text}], True)
            findings = scanner.scan_text('app.py', text, 'python')
            for f in findings:
                fix = autofix.autofix('.', f, text)
                if fix:
                    f['autofix_diff'] = autofix.unified_diff('app.py', text, fix['after'])
            logic.upsert_findings(db, 'web', findings, 'scan', 'test')
            pid, _ = logic.bulk_autofix(db, sid, 'test')
            diff = db.one('SELECT diff FROM patches WHERE id=?', (pid,))['diff']
            after = diffs.apply(diffs.parse(diff)[0], text)
            self.assertIn('import shlex\n', after)
            self.assertLess(after.index('from __future__'), after.index('import shlex'))
            self.assertIn('DEBUG = False', after)
            self.assertIn('shlex.quote(str(host))', after)
            diffs.validate('app.py', after)

    def test_stale_finding_does_not_overwrite_refreshed_source(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'test.db')
            self.addCleanup(db.con().close)
            sid = logic.store_sources(db, 'web', [{'path': 'a.py', 'content': 'x=2\n'}], True)
            finding = {'file': 'a.py', 'line': 1, 'fingerprint': 'old',
                       'autofix_diff': diffs.unified('a.py', 'x=1\n', 'x=0\n')}
            logic.upsert_findings(db, 'web', [finding], 'scan', 'test')
            with self.assertRaises(ValueError):
                logic.bulk_autofix(db, sid, 'test')
            self.assertEqual(db.value('SELECT COUNT(*) FROM patches'), 0)


if __name__ == '__main__':
    unittest.main()
