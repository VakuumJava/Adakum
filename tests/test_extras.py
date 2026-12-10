"""CodeQL (разбор SARIF) и защита nginx (журнал + WAF, применение с бэкапом и nginx -t)."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import codeql, nginxguard  # noqa: E402


class CodeqlTests(unittest.TestCase):
    def test_sarif_maps_to_adkit_findings(self):
        sarif = {'runs': [{'tool': {'driver': {'rules': [
            {'id': 'py/command-line-injection', 'properties': {'problem.severity': 'error'},
             'shortDescription': {'text': 'Command built from input'}}]}},
            'results': [{'ruleId': 'py/command-line-injection', 'level': 'error', 'message': {'text': 'bad'},
                         'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'a.py'},
                          'region': {'startLine': 9, 'startColumn': 3, 'snippet': {'text': 'os.system(x)'}}}}]}]}]}
        path = tempfile.mktemp(suffix='.sarif')
        with open(path, 'w') as handle:
            json.dump(sarif, handle)
        try:
            findings = codeql.parse_sarif(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f['rule'], 'codeql:py/command-line-injection')
        self.assertEqual(f['vclass'], 'cmdi')
        self.assertEqual(f['severity'], 'high')
        self.assertEqual((f['file'], f['line']), ('a.py', 9))
        self.assertTrue(f['fingerprint'])

    def test_vclass_mapping(self):
        self.assertEqual(codeql._vclass('js/sql-injection'), 'sqli')
        self.assertEqual(codeql._vclass('java/xxe'), 'xxe')
        self.assertEqual(codeql._vclass('go/unknown-thing'), 'misc')


class NginxTests(unittest.TestCase):
    def test_logging_always_present_waf_optional(self):
        self.assertIn('log_format adkit_json', nginxguard.render())
        self.assertNotIn('adkit_block', nginxguard.render())
        self.assertIn('adkit_block', nginxguard.render(waf=True))
        self.assertIn('limit_req_zone', nginxguard.render(waf=True))

    def test_apply_writes_and_backs_up(self):
        d = tempfile.mkdtemp()
        dest = os.path.join(d, 'guard.conf')
        with open(dest, 'w') as handle:
            handle.write('# старый конфиг\n')
        ok, msg = nginxguard.apply(dest, binary='/no/such/nginx')
        self.assertTrue(ok, msg)
        self.assertIn('adkit_json', Path(dest).read_text())
        backups = [n for n in os.listdir(d) if 'adkit-bak' in n]
        self.assertEqual(len(backups), 1)
        self.assertIn('старый конфиг', Path(d, backups[0]).read_text())

    def test_apply_rolls_back_when_nginx_test_fails(self):
        d = tempfile.mkdtemp()
        dest = os.path.join(d, 'guard.conf')
        with open(dest, 'w') as handle:
            handle.write('# исходный\n')
        # поддельный nginx, который всегда возвращает ошибку на -t
        fake = os.path.join(d, 'nginx')
        with open(fake, 'w') as handle:
            handle.write('#!/bin/sh\necho "bad config" >&2\nexit 1\n')
        os.chmod(fake, 0o755)
        ok, msg = nginxguard.apply(dest, binary=fake)
        self.assertFalse(ok)
        self.assertIn('откат', msg)
        self.assertEqual(Path(dest).read_text(), '# исходный\n')


if __name__ == '__main__':
    unittest.main()
