"""Ферма A/D: цели ограничены игровыми подсетями, запуск изолирован, флаги сдаются и помечаются."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import farm, traffic  # noqa: E402

FLAG = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ01234='
PRINT_FLAG = ('#!/usr/bin/env python3\nimport sys\nprint("%s")\n' % FLAG).encode()
ECHO_TARGET = b'#!/usr/bin/env python3\nimport sys\nprint("target", sys.argv[1])\n'
HANG = b'#!/usr/bin/env python3\nimport time\ntime.sleep(60)\n'
READ_ATTACK = b'#!/usr/bin/env python3\nimport os, sys\nprint("AD:", os.environ.get("ATTACK_DATA"))\n'


class NetworkScopeTests(unittest.TestCase):
    def test_only_game_subnets_and_not_our_team(self):
        cidrs = '10.60.0.0/16, 10.70.0.0/16'
        self.assertTrue(farm.in_game_network('10.60.3.2', cidrs))
        self.assertTrue(farm.in_game_network('10.70.1.1', cidrs))
        self.assertFalse(farm.in_game_network('8.8.8.8', cidrs))
        self.assertFalse(farm.in_game_network('192.168.1.1', cidrs))
        self.assertFalse(farm.in_game_network('10.60.3.9', cidrs, our_ip='10.60.3.9'))
        self.assertFalse(farm.in_game_network('not-an-ip', cidrs))


class RunExploitTests(unittest.TestCase):
    def test_extracts_flag_from_stdout(self):
        flags, error, seconds = farm.run_exploit(PRINT_FLAG, '10.60.3.2', 10, traffic.FLAG_RE_DEFAULT)
        self.assertEqual(flags, [FLAG])
        self.assertEqual(error, '')
        self.assertLess(seconds, 10)

    def test_timeout_is_enforced(self):
        flags, error, seconds = farm.run_exploit(HANG, '10.60.3.2', 2, traffic.FLAG_RE_DEFAULT)
        self.assertEqual(flags, [])
        self.assertIn('таймаут', error)
        self.assertLess(seconds, 8)

    def test_target_ip_is_passed_as_argv(self):
        flags, error, _ = farm.run_exploit(ECHO_TARGET, '10.70.9.9', 10, r'target 10\.70\.9\.9')
        self.assertEqual(flags, ['target 10.70.9.9'])

    def test_attack_data_available_in_env(self):
        flags, error, _ = farm.run_exploit(READ_ATTACK, '10.60.3.2', 10, r'AD: \{.*\}', attack_data={'id': 'abc'})
        self.assertTrue(flags and 'abc' in flags[0])


class RoundTests(unittest.TestCase):
    def setUp(self):
        self.state = tempfile.NamedTemporaryFile(suffix='.json', delete=False)
        self.state.close()
        os.unlink(self.state.name)
        self._old = os.environ.get('ADKIT_FARM_STATE')
        os.environ['ADKIT_FARM_STATE'] = self.state.name
        farm.STATE = self.state.name
        self.submitted = []

    def tearDown(self):
        if self._old is None:
            os.environ.pop('ADKIT_FARM_STATE', None)
        else:
            os.environ['ADKIT_FARM_STATE'] = self._old
        try:
            os.unlink(self.state.name)
        except OSError:
            pass

    def fake_submit(self, settings, flags):
        self.submitted.append(list(flags))
        return [(f, 'accepted', 'Flag accepted! +10') for f in flags]

    def test_round_runs_only_allowed_targets_and_submits_once(self):
        import base64
        exploits = [{'id': 1, 'name': 'e', 'service': 'web', 'timeout': 10,
                     'code_b64': base64.b64encode(PRINT_FLAG).decode()}]
        targets = {'teams': [{'id': 1, 'name': 'a', 'ip': '10.60.3.2'}, {'id': 2, 'name': 'b', 'ip': '8.8.8.8'},
                             {'id': 3, 'name': 'us', 'ip': '10.60.0.1'}], 'round': 5, 'attack_data': {}}
        settings = {'allowed_cidrs': '10.60.0.0/16', 'our_ip': '10.60.0.1', 'flag_regex': traffic.FLAG_RE_DEFAULT}
        orig, farm.forcad.submit = farm.forcad.submit, self.fake_submit
        try:
            report = farm.run_round({'timeout': 10}, exploits, targets, settings, 5, workers=4)
        finally:
            farm.forcad.submit = orig
        ips = {r['team_ip'] for r in report['runs']}
        self.assertEqual(ips, {'10.60.3.2'})          # 8.8.8.8 вне подсети, 10.60.0.1 — мы
        self.assertEqual(len(report['flags']), 1)
        self.assertEqual(report['flags'][0]['status'], 'accepted')
        # второй раунд: тот же флаг уже сдан, повторно не сдаём
        self.submitted.clear()
        orig, farm.forcad.submit = farm.forcad.submit, self.fake_submit
        try:
            report2 = farm.run_round({'timeout': 10}, exploits, targets, settings, 6, workers=4)
        finally:
            farm.forcad.submit = orig
        self.assertEqual(self.submitted, [])
        self.assertEqual(report2['flags'], [])


if __name__ == '__main__':
    unittest.main()
