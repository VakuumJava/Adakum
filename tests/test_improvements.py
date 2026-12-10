"""Массовый автофикс сервиса (один патч из всех исправлений) и discover по docker ps."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import autofix, scanner  # noqa: E402
from adkit.server import logic  # noqa: E402
from adkit.server.db import DB  # noqa: E402


class BulkAutofixTests(unittest.TestCase):
    def setUp(self):
        self.db = DB(Path(tempfile.mkdtemp()) / 'b.db')

    def push(self, service, files):
        sid = logic.service_id(self.db, service)
        logic.store_sources(self.db, service, [{'path': p, 'content': c} for p, c in files.items()], True)
        all_findings = []
        for path, content in files.items():
            for f in scanner.scan_text(path, content, scanner.language(path)):
                if f.get('autofix') is None:
                    name = autofix.available('.', f, content)
                    f['autofix'] = name
                if f['autofix']:
                    fix = autofix.autofix('.', f, content)
                    f['autofix_diff'] = logic.make_diff(f['file'], fix['before'], fix['after'])
                all_findings.append(f)
        logic.upsert_findings(self.db, service, all_findings, 'scan', 'tester')
        return sid

    def test_one_patch_covers_all_fixable_findings(self):
        files = {
            'settings.py': 'DEBUG = True\nX = 1\n',
            'load.py': 'import yaml\nd = yaml.load(s)\n',
        }
        sid = self.push('web', files)
        pid, applied = logic.bulk_autofix(self.db, sid, 'cap')
        self.assertGreaterEqual(applied, 2)
        patch = self.db.one('SELECT diff FROM patches WHERE id=?', (pid,))
        self.assertIn('yaml.safe_load(s)', patch['diff'])
        self.assertIn('DEBUG = False', patch['diff'])
        # оба файла в diff
        self.assertIn('settings.py', patch['diff'])
        self.assertIn('load.py', patch['diff'])

    def test_no_fixable_findings_raises(self):
        sid = self.push('empty', {'ok.py': 'x = 1\n'})
        with self.assertRaises(ValueError):
            logic.bulk_autofix(self.db, sid, 'cap')

    def test_added_line_parser(self):
        diff = logic.make_diff('a.py', 'a = yaml.load(s)\n', 'a = yaml.safe_load(s)\n')
        self.assertEqual(logic._added_line(diff), 'a = yaml.safe_load(s)')


class DiscoverParsingTests(unittest.TestCase):
    """Разбор строки docker ps в сервис (логика cmd_discover без самого docker)."""

    def parse(self, line):
        import re
        parts = line.split('\t')
        name, image, ports, workdir = (parts + ['', '', '', ''])[:4]
        port = None
        for chunk in ports.split(','):
            m = re.search(r':(\d+)->(\d+)', chunk) or re.search(r'(\d+)/tcp', chunk)
            if m:
                port = int(m.group(1))
                break
        return {'name': name, 'port': port, 'path': workdir}

    def test_published_and_internal_ports(self):
        self.assertEqual(self.parse('web\timg\t0.0.0.0:8080->3000/tcp\t/srv/web')['port'], 8080)
        self.assertEqual(self.parse('api\timg\t8000/tcp\t')['port'], 8000)
        self.assertIsNone(self.parse('db\tpg\t\t')['port'])
        self.assertEqual(self.parse('web\timg\t0.0.0.0:8080->3000/tcp\t/srv/web')['path'], '/srv/web')


if __name__ == '__main__':
    unittest.main()
