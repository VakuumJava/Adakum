"""Сетевой скан: только разрешённые подсети, наша команда исключается, лимиты и разбор портов."""
import contextlib
import io
import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import netscan  # noqa: E402

CIDRS = '10.60.0.0/16'


class PlanTests(unittest.TestCase):
    def test_only_allowed_hosts_and_not_our_team(self):
        accepted, skipped = netscan.plan(['10.60.3.2', '8.8.8.8', '10.60.0.1', '10.61.0.5'], CIDRS, our_ip='10.60.0.1')
        self.assertEqual(accepted, ['10.60.3.2'])
        self.assertEqual({item['ip'] for item in skipped}, {'8.8.8.8', '10.60.0.1', '10.61.0.5'})

    def test_empty_scope_scans_nothing(self):
        accepted, skipped = netscan.plan(['10.60.3.2'], '', '')
        self.assertEqual(accepted, [])
        self.assertEqual(len(skipped), 1)

    def test_host_limit_and_duplicates(self):
        hosts = ['10.60.0.%d' % (i + 1) for i in range(netscan.MAX_HOSTS + 5)]
        accepted, skipped = netscan.plan(hosts + hosts[:3], CIDRS)
        self.assertEqual(len(accepted), netscan.MAX_HOSTS)
        self.assertEqual(len(skipped), 5)


class PortTests(unittest.TestCase):
    def test_defaults_and_normalisation(self):
        self.assertEqual(netscan.parse_ports(''), list(netscan.DEFAULT_PORTS))
        self.assertEqual(netscan.parse_ports('443, 22,22'), [22, 443])

    def test_rejects_bad_port_lists(self):
        for bad in ('0', '70000', 'abc', ','.join(str(p) for p in range(1, 40))):
            with self.subTest(bad=bad[:20]):
                with self.assertRaises(ValueError):
                    netscan.parse_ports(bad)


class ScanTests(unittest.TestCase):
    def test_only_allowed_hosts_reach_probe(self):
        calls = []

        def fake_run(target, ports, networks):
            calls.append(target)
            return {'ports': [
                {'port': 80, 'protocol': 'tcp', 'state': 'open',
                 'service': {'name': 'http', 'product': 'nginx', 'version': '1.25'}},
                {'port': 22, 'protocol': 'tcp', 'state': 'closed', 'service': {}},
            ]}

        with patch.object(netscan.probe, 'run', side_effect=fake_run):
            report = netscan.scan(['10.60.3.2', '8.8.8.8'], CIDRS, '10.60.0.1', [80, 22])
        self.assertEqual(calls, ['10.60.3.2'])
        self.assertEqual(report['scanned'], 1)
        self.assertEqual(report['results'][0]['open'],
                         [{'port': 80, 'proto': 'tcp', 'service': 'http', 'product': 'nginx', 'version': '1.25'}])
        self.assertEqual({item['ip'] for item in report['skipped']}, {'8.8.8.8'})

    def test_probe_error_is_reported_not_raised(self):
        with patch.object(netscan.probe, 'run', side_effect=ValueError('nmap не установлен')):
            report = netscan.scan(['10.60.3.2'], CIDRS, '', [80])
        self.assertEqual(report['results'][0]['error'], 'nmap не установлен')
        self.assertEqual(report['results'][0]['open'], [])

    def test_cli_rejects_bad_input(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(netscan.main(['--allowed-cidr', 'not-a-cidr', '--host', '10.60.3.2']), 2)
            self.assertEqual(netscan.main(['--allowed-cidr', CIDRS]), 2)
            self.assertEqual(netscan.main(['--allowed-cidr', CIDRS, '--host', '10.60.3.2', '--ports', 'x']), 2)


class FakePanel:
    def __init__(self):
        self.posts = []

    def post(self, path, body):
        self.posts.append((path, body))


class FarmLoopTests(unittest.TestCase):
    TEAMS = {'teams': [{'ip': '10.60.3.2'}, {'ip': '8.8.8.8'}]}

    def test_disabled_by_default_runs_nothing(self):
        from adkit.agent import farm_cli
        panel = FakePanel()
        with patch.object(netscan.probe, 'run') as run:
            farm_cli.run_netscan(panel, {'netscan_enabled': '0', 'allowed_cidrs': CIDRS}, self.TEAMS, 7)
        run.assert_not_called()
        self.assertEqual(panel.posts, [])

    def test_enabled_posts_only_allowed_results(self):
        from adkit.agent import farm_cli
        panel = FakePanel()
        cfg = {'netscan_enabled': '1', 'netscan_ports': '80', 'allowed_cidrs': CIDRS, 'our_ip': '10.60.0.1'}
        with patch.object(netscan.probe, 'run', return_value={'ports': []}) as run:
            farm_cli.run_netscan(panel, cfg, self.TEAMS, 7)
        self.assertEqual([c.args[0] for c in run.call_args_list], ['10.60.3.2'])
        self.assertEqual(panel.posts[0][0], '/farm/netscan')
        self.assertEqual(panel.posts[0][1]['round'], 7)
        self.assertEqual([r['ip'] for r in panel.posts[0][1]['results']], ['10.60.3.2'])


if __name__ == '__main__':
    unittest.main()
