"""Local history is bounded, independent of ForcAD and safe to export."""
import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from adkit.agent import supervisor
from adkit.server import local_health, logic, observability, routes
from adkit.server.db import DB, now


class HistoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 'panel.db')
        self.addCleanup(self.db.con().close)
        self.sid = logic.service_id(self.db, 'web', port=8000, path='/srv/web')
        self.h = SimpleNamespace(app=SimpleNamespace(db=self.db), who='operator', publish=lambda *a: None,
                                 agent={'name': 'local', 'id': 1})

    def record(self, index, ok, **extra):
        body = {'services': [dict(name='web', ok=ok, detail='private', **extra)], 'batch': '%032x' % index}
        self.h.body = lambda: body
        return routes.agent_health(self.h)

    def test_retry_does_not_overwrite_newer_sample_or_create_alerts(self):
        self.record(1, True, patch_checks='records')
        self.record(2, False, patch_checks='records')
        self.record(3, False, patch_checks='records')
        self.assertEqual(self.record(1, True, patch_checks='none')['duplicates'], 1)
        self.assertEqual(self.db.value('SELECT ok FROM health'), 0)
        self.assertEqual(self.db.game('patch_checks:web')['kind'], 'records')
        self.record(4, True)
        self.record(5, True)
        self.assertEqual(self.db.value('SELECT count(*) FROM health_samples'), 5)
        events = self.db.all("SELECT level FROM activity WHERE kind='service' ORDER BY id")
        self.assertEqual([e['level'] for e in events], ['warn', 'ok'])
        self.assertFalse(logic.our_sla(self.db))
        self.assertFalse(self.db.value('SELECT count(*) FROM tasks'))

    def test_rolling_window_percentile_and_export(self):
        for i in range(1, 101):
            self.record(i, i <= 94, latency=i)
        self.assertEqual(self.db.value('SELECT count(*) FROM health_samples'), 60)
        report = observability.diagnostics(self.db)
        summary, = report['local_health']
        self.assertEqual(summary['latency_p95_ms'], 97)
        self.assertEqual(summary['consecutive_failures'], 6)
        self.assertEqual(summary['success_percent'], 90)
        self.assertNotIn('private', json.dumps(report))
        self.assertFalse(summary['stale'])
        self.assertTrue(local_health.summaries(self.db, now() + 61)[0]['stale'])

    def test_bad_rows_do_not_poison_valid_reports_or_create_unknown_services(self):
        self.h.body = lambda: {'services': [None, {'name': 'web', 'ok': 'false'},
            {'name': 'web', 'ok': True, 'latency': float('nan')}, {'name': 'deleted', 'ok': True},
            {'name': 'web', 'ok': True}, {'name': 'web', 'ok': False}]}
        result = routes.agent_health(self.h)
        self.assertEqual((result['accepted'], result['rejected']), (1, 5))
        summary, = local_health.summaries(self.db, now())
        self.assertIsNone(summary['latency_p95_ms'])
        self.assertTrue(self.db.value('SELECT ok FROM health'))

    def test_service_edit_resets_only_when_destination_changes(self):
        self.record(1, True)
        self.h.body = lambda: {'owner': 'Ada', 'port': '8000'}
        routes.update_service(self.h, str(self.sid))
        self.assertTrue(local_health.summaries(self.db, now()))
        self.h.body = lambda: {'port': '8001'}
        routes.update_service(self.h, str(self.sid))
        self.assertFalse(local_health.summaries(self.db, now()))
        self.assertIsNone(self.db.game('patch_checks:web'))
        self.record(2, True)
        routes.delete_service(self.h, str(self.sid))
        self.assertFalse(self.db.value('SELECT count(*) FROM health_samples'))
        self.assertFalse(self.db.value('SELECT count(*) FROM health'))

    def test_late_health_sample_cannot_repopulate_a_changed_destination(self):
        def sample():
            catalog = routes.agent_services_list(self.h)
            with patch.object(supervisor, 'check_service', return_value=(True, 'HTTP 200', 1)):
                result, = supervisor.health_report(catalog, threading.Event())
            return result['revision']

        old = sample()
        self.assertEqual(self.record(1, True, revision=old)['accepted'], 1)
        self.h.body = lambda: {'owner': 'Ada'}
        routes.update_service(self.h, str(self.sid))
        self.assertEqual(sample(), old)
        logic.upsert_services(self.db, [{'name': 'web', 'port': 8001}], 'operator')
        self.assertEqual(self.record(2, False, revision=old)['rejected'], 1)
        self.assertFalse(local_health.summaries(self.db, now()))
        self.assertIsNone(self.db.game('patch_checks:web'))
        new = sample()
        self.assertNotEqual(new, old)
        self.assertEqual(self.record(3, True, revision=new)['accepted'], 1)
        self.h.body = lambda: {'name': 'renamed'}
        routes.update_service(self.h, str(self.sid))
        self.assertFalse(local_health.summaries(self.db, now()))
        self.assertEqual(self.record(4, True, revision=new)['rejected'], 1)

    def test_parallel_checks_keep_order_and_use_one_config_snapshot(self):
        gate = threading.Barrier(4, timeout=2)

        def probe(*args):
            gate.wait()
            return True, 'HTTP 200', 10

        services = [{'name': 'service%d' % i, 'port': 1000 + i} for i in range(4)]
        with patch.object(supervisor.patching, 'read_policy', return_value={'services': {}}) as load, \
                patch.object(supervisor, 'check_service', side_effect=probe):
            results = supervisor.health_report(services, threading.Event())
            load.assert_called_once()
        self.assertEqual([r['name'] for r in results], [s['name'] for s in services])
