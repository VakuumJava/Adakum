"""Regression tests for the defensive dashboard and the team's SLA history."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from adkit.server import logic, observability, routes
from adkit.server.db import DB


class DashboardTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 'panel.db')
        self.addCleanup(self.db.con().close)
        self.db.set_meta('s.our_name', 'Own')
        self.db.set_meta('s.farm_enabled', '0')
        self.sid = logic.service_id(self.db, 'notes')
        self.h = SimpleNamespace(app=SimpleNamespace(db=self.db), query={}, publish=Mock(),
                                 agent={'kind': 'vulnbox', 'name': 'local', 'id': 1})

    def sample(self, number, code=101, start=None, stamp=1000):
        self.h.body = lambda: {'source': 'irrelevant', 'scoreboard': {
            'teams': [{'id': 1, 'name': 'Own'}], 'tasks': [{'id': 2, 'name': 'notes'}],
            'state': {'round': number, 'round_start': start,
                      'team_tasks': [{'team_id': 1, 'task_id': 2, 'status': code}]}}}
        with patch.object(logic, 'now', return_value=stamp):
            return routes.agent_game(self.h)

    def test_source_is_the_reporting_agent_kind(self):
        self.sample(7)
        self.assertEqual(routes.game(self.h)['round']['source'], 'vulnbox')
        self.assertEqual(routes.overview(self.h)['round']['source'], 'vulnbox')

    def test_fresh_midgame_snapshot_survives_late_first_round(self):
        self.sample(10, start=500)
        self.sample(11, start=560, stamp=1060)
        before = routes.game(self.h)
        self.h.publish.reset_mock()
        for start in (None, 0, 'invalid', '500', 560, False):
            with self.subTest(start=start):
                self.assertTrue(self.sample(1, 104, start, 1240)['ignored'])
        self.h.publish.assert_not_called()
        self.assertEqual(routes.game(self.h), before)
        self.assertIsNone(self.db.game('sla_reset_at'))
        self.assertEqual([r['round'] for r in routes.sla(self.h)[0]['history']], [10, 11])
        self.assertEqual(self.db.value("SELECT COUNT(*) FROM sla WHERE source!='forcad'"), 0)

    def test_long_game_with_live_reports_does_not_restart(self):
        self.sample(1)
        self.sample(24, stamp=2400)
        self.assertTrue(self.sample(1, 104, stamp=2401)['ignored'])
        self.assertEqual(self.db.game('round')['round'], 24)
        self.assertEqual(self.db.value('SELECT status FROM sla WHERE round=1'), 101)

    def test_restart_horizon_matches_diagnostics_even_for_short_rounds(self):
        self.db.set_meta('s.round_time', '8')
        self.sample(7)
        self.assertTrue(self.sample(1, stamp=1060)['ignored'])
        self.assertEqual(observability.freshness(self.db, 1061)['state'], 'stale')
        self.assertEqual(self.sample(1, stamp=1061)['round'], 1)
        self.assertEqual(self.db.value("SELECT COUNT(*) FROM sla WHERE source LIKE 'forcad:%'"), 1)
        self.assertEqual(routes.sla(self.h)[0]['history'][0]['round'], 1)

    def test_newer_timed_restart_and_old_responses(self):
        self.sample(37, start='900.25')
        self.sample(37, start='unknown')
        self.assertEqual(self.db.game('round')['round_start'], 900.25)
        self.assertEqual(self.sample(1, start='999.25')['round'], 1)
        self.assertTrue(self.sample(38, 104, start=915)['ignored'])
        self.assertEqual(routes.sla_report(self.h)['services'][0]['current'], 101)
        self.assertEqual(self.db.value("SELECT COUNT(*) FROM sla WHERE source LIKE 'forcad:%'"), 1)

    def test_empty_snapshot_cannot_clear_a_live_catalog(self):
        self.sample(8)
        before = routes.game(self.h)
        self.h.body = lambda: {'scoreboard': {}}
        self.assertTrue(routes.agent_game(self.h)['ignored'])
        self.assertEqual(routes.game(self.h), before)

    def test_disabled_optional_component_not_consulted_for_dashboard(self):
        self.sample(4)
        self.db.set_meta('s.farm_timeout', '')
        with patch.object(observability, 'farm_status', side_effect=AssertionError):
            self.assertEqual(routes.overview(self.h)['services'][0]['sla']['current'], 101)
            checks = {c['id'] for c in routes.diagnostics(self.h)['checks']}
            self.assertIn('service-%d' % self.sid, checks)
            self.assertNotIn('farm', checks)

    def test_legacy_settings_do_not_hide_service_diagnostics(self):
        self.db.run("DELETE FROM meta WHERE key='s.farm_enabled'")
        self.sample(4, 104)
        for old in ('', '30.0', 'OLD-VALUE'):
            with self.subTest(old=old):
                self.db.set_meta('s.farm_timeout', old)
                self.assertEqual(routes.overview(self.h)['services'][0]['sla']['current'], 104)
                result = routes.diagnostics(self.h)
                self.assertNotIn('OLD-VALUE', json.dumps(result))
                self.assertIn('service-%d' % self.sid, {c['id'] for c in result['checks']})
                self.assertEqual(self.db.meta('s.farm_timeout'), old)

    def test_missing_or_invalid_timestamps_do_not_count_as_fresh(self):
        for stamp, expected in [(None, 0), ('bad', 0), (1001, 0), (99, 0), (100, 1), (999, 1)]:
            with self.subTest(stamp=stamp), patch.object(observability, 'now', return_value=1000):
                self.db.set_game('scan:%d' % self.sid, {'status': 'completed', 'ts': stamp})
                checks = routes.diagnostics(self.h)['checks']
                report = next(c for c in checks if c['id'] == 'scans')
                self.assertEqual(report['state'], 'ok' if expected else 'warn')
