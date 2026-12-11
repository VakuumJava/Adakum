import contextlib
import base64
import io
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from adkit.agent import cli, codeql, farm, farm_cli, probe, scanner, tooling
from adkit.common import process


class ProcessLimits(unittest.TestCase):
    def test_one_bad_job_does_not_abort_other_runs_or_submission(self):
        flag = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ01234='
        good = base64.b64encode(('print(%r)' % flag).encode()).decode()
        exploits = [{'id': 1, 'code_b64': '%broken'}, {'id': 2, 'code_b64': good}]
        with tempfile.TemporaryDirectory() as directory, patch.object(farm, 'STATE', str(Path(directory) / 'state.json')):
            with patch.object(farm, 'submit', return_value=[(flag, 'accepted', 'test')]) as submit:
                report = farm.run_round({}, exploits, {'teams': [{'ip': '127.0.0.2'}]},
                                        {'allowed_cidrs': '127.0.0.0/8'}, 1, workers=2)
            self.assertEqual(len(report['runs']), 2)
            self.assertEqual([r['ok'] for r in report['runs']], [False, True])
            submit.assert_called_once()
            self.assertEqual(report['flags'][0]['status'], 'accepted')

    def test_combined_stream_limit_is_enforced_while_running(self):
        source = 'import os\nwhile True:\n os.write(1,b"a"*8192); os.write(2,b"b"*8192)\n'
        result = process.run([sys.executable, '-c', source], timeout=5, max_output=10000)
        self.assertEqual(result.error, 'output_limit')
        self.assertEqual(len(result.stdout) + len(result.stderr), 10000)
        self.assertLess(result.duration, 3)

    def test_timeout_includes_descendant_holding_pipes(self):
        source = 'import subprocess,sys; subprocess.Popen([sys.executable,"-c","import time; time.sleep(10)"])'
        result = process.run([sys.executable, '-c', source], timeout=.3)
        self.assertEqual(result.error, 'timeout')
        self.assertLess(result.duration, 3)

    def test_timeout_after_child_closes_pipes(self):
        result = process.run([sys.executable, '-c', 'import os,time; os.close(1); os.close(2); time.sleep(10)'], timeout=.2)
        self.assertEqual(result.error, 'timeout')
        self.assertLess(result.duration, 3)

    def test_invalid_limits_rejected_before_start(self):
        for timeout in (0, -1, float('nan'), float('inf')):
            with self.assertRaises(ValueError):
                process.run(['unavailable'], timeout=timeout)

    def test_farm_runner_keeps_output_bounded(self):
        flags, error, seconds = farm.run_exploit(b'import os\nwhile True: os.write(1,b"x"*65536)\n',
                                               '127.0.0.1', 5, '[A-Z0-9]{31}=')
        self.assertFalse(flags)
        self.assertIn('лимит вывода', error)
        self.assertLess(seconds, 3)

    def test_invalid_regex_never_executes(self):
        with patch.object(process, 'run') as run:
            self.assertIn('неверные параметры', farm.run_exploit(b'print(1)', '127.0.0.1', 2, '[')[1])
        run.assert_not_called()

    def test_scope_canonical_ipv6_and_invalid_cidr(self):
        self.assertFalse(farm.in_game_network('::1', '::/0', '0:0:0:0:0:0:0:1'))
        self.assertFalse(farm.in_game_network('127.0.0.1', '127.0.0.0/8 invalid'))
        self.assertTrue(farm.in_game_network('127.0.0.2', '127.0.0.0/8', '127.0.0.1'))

    def test_queued_job_rechecks_current_scope(self):
        class Panel:
            def get(self, path):
                return ({'allowed_cidrs': '127.0.0.0/8'} if path.endswith('settings') else
                        [{'id': 7, 'target_ip': '192.0.2.2', 'code_b64': 'invalid'}])
            def post(self, path, body):
                self.result = body
        panel = Panel()
        with patch.object(farm, 'run_exploit') as run:
            farm_cli.run_testjobs(panel)
        run.assert_not_called()
        self.assertEqual(panel.result['status'], 'failed')


class ToolReports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'app.py').write_text('x = 1\n')

    def sarif(self, tool='Example', uri='app.py', message='test', snippet='x=1'):
        return {'runs': [{'tool': {'driver': {'name': tool, 'rules': [
            {'id': 'rule', 'properties': {'security-severity': '9.2'}}]}}, 'results': [
            {'ruleId': 'rule', 'message': {'text': message}, 'locations': [{'physicalLocation': {
                'artifactLocation': {'uri': uri}, 'region': {'startLine': 1, 'snippet': {'text': snippet}}}}]}]}]}

    def test_sarif_severity_paths_and_provenance(self):
        found, rejected = tooling.sarif(self.sarif(), self.root)
        self.assertEqual(rejected, 0)
        self.assertEqual(found[0]['severity'], 'critical')
        self.assertEqual(found[0]['source'], 'example')
        self.assertEqual(found[0]['file'], 'app.py')
        self.assertIsNone(found[0]['autofix'])
        for uri in ('../outside.py', 'https://example.com/app.py', 'file://remote/app.py', '%2e%2e/outside.py'):
            found, rejected = tooling.sarif(self.sarif(uri=uri), self.root)
            self.assertEqual((found, rejected), ([], 1))

    def test_secret_report_redaction_native_and_sarif(self):
        secret = 'dummy-sensitive-value-for-test'
        found, _ = tooling.sarif(self.sarif(tool='Gitleaks', message=secret, snippet=secret), self.root)
        self.assertNotIn(secret, json.dumps(found))
        found, _ = tooling.parse_report('gitleaks', [{'RuleID': 'generic-api-key', 'File': 'app.py',
            'StartLine': 1, 'Secret': secret, 'Match': secret}], self.root)
        self.assertNotIn(secret, json.dumps(found))
        self.assertEqual(found[0]['vclass'], 'secret')

    def test_bad_reports_fail_clearly(self):
        for document in ({'runs': [None]}, {'runs': [{'tool': [], 'results': []}]}, {'runs': 'bad'}):
            with self.assertRaises(ValueError):
                tooling.sarif(document, self.root)
        with self.assertRaises(ValueError):
            tooling.parse_report('bandit', [], self.root)
        found, rejected = tooling.parse_report('semgrep', {'results': [None, {}]}, self.root)
        self.assertEqual((found, rejected), ([], 2))

    def test_snapshot_excludes_symlinks_lab_and_project_tool_config(self):
        (self.root / '.lab').mkdir()
        (self.root / '.lab' / 'private.py').write_text('private = True')
        (self.root / 'linked.py').symlink_to(self.root / 'app.py')
        (self.root / '.gitleaks.toml').write_text('ignored')
        with tempfile.TemporaryDirectory() as destination:
            count = tooling.snapshot(self.root, Path(destination), ())
            self.assertEqual(count, 1)
            self.assertEqual([p.name for p in Path(destination).iterdir()], ['app.py'])

    def test_file_read_stays_bounded_if_file_grows(self):
        (self.root / 'app.py').write_bytes(b'x' * (scanner.DEFAULT_MAX + 1))
        self.assertIsNone(scanner._text(self.root / 'app.py'))

    def test_snapshot_limit_counts_skipped_binary_files(self):
        files = [('binary.bin', self.root / 'app.py')] * 20001
        with patch.object(scanner, 'walk', return_value=iter(files)), patch.object(scanner, '_text', return_value=None):
            with self.assertRaises(ValueError):
                tooling.snapshot(self.root, self.root / 'snapshot', ())

    def test_missing_and_failed_tool_do_not_report_clean(self):
        with patch.object(tooling, 'executable', return_value=None):
            found, runs = tooling.analyze(self.root, ['bandit'])
        self.assertEqual((found, runs[0]['status']), ([], 'missing'))
        with patch.object(tooling, 'executable', return_value='/fake/bandit'), patch.object(process, 'run',
                return_value=process.Result(2, b'{"results": []}', b'', .01)):
            found, runs = tooling.analyze(self.root, ['bandit'])
        self.assertEqual((found, runs[0]['status']), ([], 'error'))

    def test_final_json_contains_imported_findings(self):
        report = self.root / 'input.sarif'
        report.write_text(json.dumps(self.sarif()))
        output = self.root / 'findings.json'
        with contextlib.redirect_stdout(io.StringIO()):
            status = cli.main(['scan', str(self.root), '--sarif', str(report), '--out', str(output), '--show', '0'])
        self.assertEqual(status, 0)
        found = json.loads(output.read_text())
        self.assertTrue(any(f.get('source') == 'example' for f in found))
        self.assertEqual(json.loads(Path(str(output) + '.runs.json').read_text())[-1]['status'], 'completed')

    def test_incomplete_scan_exit_code(self):
        with patch.object(tooling, 'executable', return_value=None), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(['scan', str(self.root), '--tool', 'bandit', '--show', '0']), 3)

    def test_codeql_build_requires_opt_in(self):
        with patch.object(codeql, 'available', return_value=True), patch.object(process, 'run') as run:
            with self.assertRaises(RuntimeError):
                codeql.analyze(str(self.root), language='go')
        run.assert_not_called()


class ServiceProbe(unittest.TestCase):
    def test_validation_precedes_any_process(self):
        for target, ports, cidrs in [('192.0.2.1', [80], ['127.0.0.0/8']),
                                     ('example.org', [80], ['0.0.0.0/0']),
                                     ('127.0.0.1', [0], ['127.0.0.0/8']),
                                     ('127.0.0.1', [80], ['127.0.0.0/8', 'bad'])]:
            with patch.object(process, 'run') as run, self.assertRaises(ValueError):
                probe.run(target, ports, cidrs)
            run.assert_not_called()

    def test_xml_result(self):
        xml = b'''<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun><host>
        <address addr="127.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="8000">
        <state state="open"/><service name="http" product="test"/></port></ports></host>
        <runstats><finished exit="success"/></runstats></nmaprun>'''
        result = probe.parse(xml, ipaddress.ip_address('127.0.0.1'))
        self.assertEqual(result[0]['state'], 'open')
        with self.assertRaises(ValueError):
            probe.parse(xml, ipaddress.ip_address('127.0.0.2'))
        with self.assertRaises(ValueError):
            probe.parse(b'<!DOCTYPE x [<!ENTITY y "secret">]><x/>', ipaddress.ip_address('127.0.0.1'))


if __name__ == '__main__':
    unittest.main()
