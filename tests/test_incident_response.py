"""Metadata-only tests on temporary files and an isolated local panel."""
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from adkit.agent import delivery, patching
from adkit.agent.monitor import Monitor, ReportBuffer
from adkit.common import diffs, incidents
from adkit.common.panel import Panel as Client, PanelError
from adkit.server import auth, incident_response, local_health, logic, monitoring, observability, patch_review, routes
from adkit.server.db import DB, now
from adkit.server.main import Panel


class MonitorTest(unittest.TestCase):
    def test_reports_waiting_for_reconnection_are_history_only(self):
        state = Monitor(True, 30)
        outbox = ReportBuffer(state)
        fake = Mock()
        fake.post.side_effect = [PanelError('lost'), {}, {}]
        outbox.add([{'ts': now(), 'flags_out': ['never store'], 'signature': 'never store'}])
        self.assertNotIn('never store', json.dumps(list(outbox.pending)))
        batch = outbox.pending[0]['batch']
        self.assertFalse(outbox.flush(fake))
        outbox.add([{'ts': now(), 'match_count': 1, 'signature': 'a'}])
        self.assertEqual(state.snapshot()['pending'], 2)
        self.assertEqual(state.snapshot()['state'], 'delivery_error')
        self.assertTrue(all(not payload['live'] for payload in outbox.pending))
        self.assertTrue(outbox.flush(fake))
        self.assertEqual(fake.post.call_args_list[1][0][1]['batch'], batch)
        self.assertEqual(outbox.size, 0)
        self.assertNotIn('pending', state.snapshot())

    def test_report_buffer_evicts_oldest_and_counts_lost_observations(self):
        state = Monitor(True, 30)
        outbox = ReportBuffer(state)
        outbox.add([{'ts': float(i), 'match_count': 1, 'signature': 'x'} for i in range(1, 4501)])
        self.assertEqual(outbox.size, 4000)
        self.assertEqual(outbox.pending[0]['events'][0]['ts'], 501)
        self.assertEqual(state.snapshot()['dropped'], 500)

    def test_connected_panel_receives_large_series_without_buffer_loss(self):
        state = Monitor(True, 30)
        outbox, panel = ReportBuffer(state), Mock()
        series = ({'ts': i, 'signature': 'local'} for i in range(1, 4502))
        self.assertTrue(outbox.add(series, panel=panel))
        sent = [c[0][1] for c in panel.post.call_args_list]
        self.assertEqual([len(r['events']) for r in sent], [500] * 9 + [1])
        self.assertTrue(all(r['live'] for r in sent))
        self.assertEqual((outbox.size, outbox.dropped), (0, 0))

    def test_mid_series_failure_only_retries_backlog_as_history(self):
        state = Monitor(True, 30)
        outbox, panel = ReportBuffer(state), Mock()
        panel.post.side_effect = [{}, PanelError('connection lost')]
        self.assertFalse(outbox.add(({'signature': 'test'} for _ in range(1700)), panel=panel))
        self.assertFalse(outbox.add([{'signature': 'more'}], panel=panel))
        self.assertEqual(panel.post.call_count, 2)
        self.assertEqual(state.snapshot()['pending'], 1201)
        self.assertTrue(all(not r['live'] for r in outbox.pending))
        panel.post.side_effect = None
        self.assertTrue(outbox.flush(panel))
        self.assertEqual((outbox.size, outbox.dropped), (0, 0))

    def test_stalled_monitor_is_distinct_from_idle_and_disabled(self):
        with patch('adkit.agent.monitor.time.monotonic') as clock:
            clock.return_value = 1
            state = Monitor(True, 10)
            disabled = Monitor(False, 10)
            self.assertEqual(state.snapshot()['state'], 'starting')
            state.update('waiting')
            self.assertEqual(state.snapshot()['state'], 'waiting')
            state.update('active')
            self.assertEqual(state.snapshot()['processed_age'], 0)
            clock.return_value = 65
            self.assertEqual(state.snapshot()['state'], 'stalled')
            self.assertEqual(disabled.snapshot()['state'], 'disabled')
            state.update()
            self.assertEqual(state.snapshot()['state'], 'waiting')
            state.update('processing_error')
            clock.return_value = 130
            self.assertEqual(state.snapshot()['state'], 'processing_error')
            state.update('active')
            self.assertEqual(state.snapshot()['state'], 'active')

    def test_monitor_can_report_without_samples(self):
        state = Monitor(False, 30)
        panel, stop, log = Mock(), Mock(), Mock()
        stop.is_set.side_effect = [False, False, True]
        panel.post.side_effect = [PanelError('unreachable'), {'ok': True}]
        state.run(panel, stop, log)
        self.assertEqual(panel.post.call_count, 2)
        panel.post.assert_called_with('/agent/monitor', {'state': 'disabled', 'processed_age': None}, retries=0)
        log.assert_called_once()

    def test_reports_never_send_raw_fields_or_source_text(self):
        private = 'DO-NOT-SEND'
        raw = dict(signature=private, src_ip='::ffff:192.0.2.31', port=8111,
                   service=private, endpoint=private, summary=private, severity=private,
                   flags_out=[private], ts=now(), requests=[{'headers': {'X': private}, 'body': private}],
                   responses=[{'body_excerpt': private}], server_excerpt=private, client_excerpt=private)
        output = list(incidents.reports([raw] * 502 + [None, {}]))
        self.assertEqual([len(x['events']) for x in output], [500, 2])
        self.assertFalse(output[0]['live'])
        self.assertNotEqual(output[0]['batch'], output[1]['batch'])
        self.assertNotIn(private, json.dumps(output))
        self.assertEqual(output[0]['events'][0]['match_count'], 1)
        self.assertEqual(output[0]['events'][0]['src_ip'], '192.0.2.31')


class IncidentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.top = Path(tmp.name)
        self.root = self.top / 'service'
        self.root.mkdir()
        self.file = self.root / 'release.txt'
        self.file.write_text('one\n')
        self.db = DB(self.top / 'panel.db')
        self.addCleanup(self.db.close)
        self.token = auth.create_agent(self.db, 'worker', 'vulnbox')
        self.agent = {'id': 1, 'name': 'worker'}
        self.other = auth.create_agent(self.db, 'other', 'vulnbox')
        self.browser = SimpleNamespace(app=SimpleNamespace(db=self.db), agent=self.agent, who='operator',
                                       query={}, publish=Mock())
        self.sid = logic.service_id(self.db, 'notes', port=8111, path=str(self.root))
        logic.store_sources(self.db, 'notes', [{'path': self.file.name, 'content': 'one\n'}], True)
        self.pid = logic.create_patch(self.db, self.sid, 'new release',
                                      diffs.unified(self.file.name, 'one\n', 'two\n'), 'QA')
        self.checkers('192.0.2.1, 2001:db8::5')
        self.heartbeat()
        self.health()

    def checkers(self, value):
        logic.update_settings(self.db, {'checker_ips': value}, 'operator')

    def heartbeat(self, state='active'):
        self.browser.body = lambda: {'state': state, 'processed_age': 1 if state == 'active' else None}
        return routes.agent_monitor(self.browser)

    def health(self, **extra):
        row = next(s for s in routes.agent_services_list(self.browser) if s['name'] == 'notes')
        service = dict(name='notes', ok=True, patch_checks='tests', revision=row['revision'])
        service.update(extra)
        local_health.record(self.db, self.agent, {'services': [service]})

    def event(self, **extra):
        item = dict(signature='existing-group', match_count=1, ts=now(), src_ip='192.0.2.30', port=8111, proto='http')
        item.update(extra)
        return item

    def send(self, row=None, **extra):
        body = dict(batch='b'*32, live=True, events=[row if row is not None else self.event()])
        body.update(extra)
        self.browser.body = lambda: body
        return routes.agent_attacks(self.browser)

    def count(self):
        return self.db.value('SELECT count(*) FROM tasks')

    def review(self):
        return routes.patch_one(self.browser, str(self.pid))

    def arm(self, first=True):
        if first:
            self.send()
        data = dict(incident_id=1, review_id=self.review()['review_id'])
        self.browser.body = lambda: data
        routes.patch_action(self.browser, self.pid, 'arm')
        return self.review()['response']['approval']

    def test_checker_addresses_come_from_the_team_and_cannot_be_claimed_in_event(self):
        self.checkers('192.0.2.1  ::ffff:192.0.2.1, 2001:0db8:0:0::5')
        self.assertEqual(monitoring.summary(self.db)['checker_count'], 2)
        for ip in ('192.0.2.1', '::ffff:192.0.2.1', '2001:db8::5'):
            result = self.send(self.event(src_ip=ip, is_checker=False))
            self.assertEqual((result['excluded'], result['flag_alerts'], result['new']), (1, 0, 0))
        self.assertEqual(monitoring.summary(self.db)['excluded'], 3)
        self.assertEqual(self.db.value('SELECT count(*) FROM attacks'), 0)
        self.assertEqual(self.db.value("SELECT count(*) FROM activity WHERE kind IN ('attack','incident')"), 0)
        result = self.send(self.event(is_checker=True, headers={'X-Forwarded-For': '192.0.2.1'}))
        self.assertEqual((result['accepted'], result['flag_alerts']), (1, 1))
        self.assertEqual(len(observability.journal(self.db, {'kind': 'incident'})['items']), 1)
        self.assertEqual(self.count(), 0)

    def test_invalid_checker_config_cannot_hide_alerts(self):
        old = self.db.meta('s.checker_ips')
        for invalid in ('127.0.0.1 0.0.0.0/0', 'example.invalid', '::', '192.0.2.1:80',
                        'ff00::1', 'fe80::1%eth0', '0.0.0.0', ['192.0.2.1'], 'a'*2001):
            with self.subTest(invalid=str(invalid)[:30]), self.assertRaises(ValueError):
                self.checkers(invalid)
        self.assertEqual(self.db.meta('s.checker_ips'), old)
        self.db.set_meta('s.checker_ips', 'invalid')
        self.assertFalse(monitoring.summary(self.db)['valid'])
        self.assertEqual(self.send()['accepted'], 1)
        self.assertFalse(self.review()['response']['options'])
        with self.assertRaises(ValueError):
            self.arm(False)

    def test_panel_discards_all_legacy_bodies_before_persistence(self):
        text = 'PRIVATE-MARKER'
        legacy = self.event(signature=text, service=text, endpoint=text, summary=text,
                            flags_out=[text, text], requests=[{'path': text, 'body': text, 'headers': {'X': text}}],
                            responses=[{'body_excerpt': text}], server_excerpt=text, rules=[text], vclasses=[text])
        del legacy['match_count']
        self.send(legacy, live=False, batch=None)
        info = routes.attack(self.browser, '1')
        self.assertEqual(info['flags_out'], 2)
        self.assertEqual(info['sample'], {'schema': 2, 'proto': 'http', 'port': 8111})
        self.assertEqual(info['service'], 'notes')
        self.assertNotIn(text, json.dumps(info))
        self.assertNotIn('192.0.2.30', json.dumps(info))
        self.assertNotIn(text, '\n'.join(self.db.con().iterdump()))
        self.assertFalse(self.review()['response']['options'])

    def test_monitor_export_redacts_peers_and_distinguishes_idle_stale_and_off(self):
        for state in ('disabled', 'waiting', 'unavailable', 'stopped', 'processing_error', 'active'):
            self.heartbeat(state)
            view = observability.diagnostics(self.db)
            self.assertEqual(view['monitor']['agents'][0]['state'], state)
            self.assertEqual(view['monitor']['agents'][1]['state'], 'unknown')
            self.assertNotIn('192.0.2.1', json.dumps(view))
        seen = monitoring.summary(self.db)['agents'][0]['seen']
        self.assertEqual(monitoring.summary(self.db, seen+61)['agents'][0]['state'], 'stale')
        for invalid in ({'state': 'active'}, {'state': 'fake'}, {'state': []},
                        {'state': 'active', 'processed_age': float('nan')}):
            with self.assertRaises(ValueError):
                monitoring.heartbeat(self.db, self.agent, invalid)
        self.assertEqual(monitoring.summary(self.db)['active'], 1)

    def test_overflow_is_visible_once_and_queue_statistics_are_bounded(self):
        data = dict(state='delivery_error', pending=4000, dropped=3)
        for _ in range(2):
            monitoring.heartbeat(self.db, self.agent, data)
        self.assertEqual(self.db.value("SELECT count(*) FROM activity WHERE kind='agent' AND level='alert'"), 1)
        details = observability.diagnostics(self.db)
        self.assertIn('потеряно 3', next(r['detail'] for r in details['checks'] if r['id'] == 'traffic-monitor'))
        self.assertEqual(details['monitor']['agents'][0]['pending'], 4000)
        with self.assertRaises(ValueError):
            monitoring.heartbeat(self.db, self.agent, dict(data, pending=4001))
        with self.assertRaises(ValueError):
            monitoring.heartbeat(self.db, self.agent, dict(data, dropped=-1))

    def test_duplicate_reports_and_foreign_events_never_activate_an_approval(self):
        first = self.event()
        self.send(first)
        self.arm(False)
        self.assertEqual(self.send(first, batch='c'*32)['duplicates'], 1)
        self.assertEqual(self.db.value('SELECT flags_out FROM attacks'), 1)
        self.send(self.event(src_ip='192.0.2.1'))
        self.send(self.event(ts=now()-3600))
        self.send(self.event(ts=now()+20))
        self.send(self.event(match_count=0))
        self.send(self.event(port=8999))
        self.send(self.event(src_ip='unknown'))
        self.send(self.event(signature='different'))
        self.send(live=False)
        self.send(batch=None)
        self.assertEqual(self.count(), 0)
        self.assertTrue(self.review()['response']['approval'])
        self.assertEqual(self.send()['triggered'], 1)
        self.assertEqual(self.send()['triggered'], 0)
        self.assertEqual(self.count(), 1)

    def test_malformed_input_is_not_an_alert(self):
        result = self.send(events=[None, {}, self.event(match_count=True), self.event(match_count=-1),
                                   self.event(match_count='1'), self.event(match_count=[])])
        self.assertEqual(result['rejected'], 6)
        self.assertFalse(self.db.value('SELECT count(*) FROM attacks'))
        for extra in ({'batch': 'bad'}, {'live': '1'}, {'events': [None]*2001}):
            with self.assertRaises(ValueError):
                self.send(**extra)

    def test_cancellation_stale_review_and_new_checkers(self):
        self.send()
        self.browser.body = lambda: {'incident_id': 1, 'review_id': 'old'}
        with self.assertRaises(ValueError):
            routes.patch_action(self.browser, self.pid, 'arm')
        first = self.arm(False)
        with self.assertRaises(ValueError):
            self.arm(False)
        self.browser.body = lambda: first
        routes.patch_action(self.browser, self.pid, 'disarm')
        self.assertFalse(self.review()['response']['approval'])
        new = self.arm(False)
        with self.assertRaises(ValueError):
            incident_response.cancel(self.db, self.pid, 'operator', first['approval_id'])
        self.assertEqual(new, self.review()['response']['approval'])
        self.checkers('192.0.2.6')
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.review()['response']['options'])
        self.assertEqual(self.send()['triggered'], 0)
        self.assertFalse(self.count())

    def test_arm_requires_a_unique_destination_and_a_verified_agent(self):
        self.send()
        sid = logic.service_id(self.db, 'another', port=8111)
        self.assertFalse(self.review()['response']['options'])
        with self.assertRaisesRegex(ValueError, 'Порт'):
            self.arm(False)
        self.db.run('UPDATE services SET port=8300 WHERE id=?', (sid,))
        self.health(ok=False)
        with self.assertRaisesRegex(ValueError, 'успешная'):
            self.arm(False)
        self.health(patch_checks='none')
        with self.assertRaisesRegex(ValueError, 'проверка'):
            self.arm(False)
        self.health()
        self.heartbeat('disabled')
        with self.assertRaisesRegex(ValueError, 'мониторинга'):
            self.arm(False)
        self.heartbeat()
        self.arm(False)
        self.db.run("UPDATE services SET path='/new/location' WHERE id=?", (self.sid,))
        self.assertEqual(self.send()['triggered'], 0)
        self.assertFalse(self.count())

    def test_change_of_reviewed_patch_consumes_approval_without_delivery(self):
        self.arm()
        self.db.run("UPDATE patches SET title='revision 2'")
        self.assertEqual(self.send()['triggered'], 0)
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.count())
        self.assertEqual(self.db.value("SELECT level FROM activity WHERE kind='patch' ORDER BY id DESC"), 'warn')

    def test_new_game_expires_old_approval_and_separates_old_event(self):
        logic.apply_game(self.db, {'round': 5, 'round_start': 500})
        self.arm()
        delayed = self.event()
        late = logic.apply_game(self.db, {'round': 1, 'round_start': 100})
        self.assertTrue(late['ignored'])
        self.assertIsNotNone(self.review()['response']['approval'])
        logic.apply_game(self.db, {'round': 1, 'round_start': 600})
        self.assertIsNone(self.review()['response']['approval'])
        self.assertFalse(self.review()['response']['options'])
        self.assertFalse(self.send(delayed)['triggered'])
        self.assertFalse(self.review()['response']['options'])
        self.assertFalse(self.send()['triggered'])
        self.assertEqual(self.review()['response']['options'][0]['incident_id'], 2)
        self.assertIsNone(self.db.value('SELECT last_live FROM incident_links WHERE incident_id=1'))
        self.assertEqual(self.count(), 0)

    def test_immediate_approval_replaces_only_the_decision_seen_by_operator(self):
        pid = logic.create_patch(self.db, self.sid, 'alternate release',
                                 diffs.unified(self.file.name, 'one\n', 'three\n'), 'QA')
        data = dict(review_id=patch_review.review(self.db, pid)['review_id'])
        waiting = self.arm()
        self.browser.body = lambda: data
        with self.assertRaisesRegex(ValueError, 'Ожидание'):
            routes.patch_action(self.browser, pid, 'approve')
        data['replace_approval'] = waiting['approval_id']
        incident_response.cancel(self.db, self.pid, 'QA', waiting['approval_id'])
        active = self.arm(False)
        self.browser.body = lambda: data
        with self.assertRaisesRegex(ValueError, 'Ожидание'):
            routes.patch_action(self.browser, pid, 'approve')
        self.assertFalse(self.count())
        self.assertEqual(self.review()['response']['approval'], active)
        data['replace_approval'] = active['approval_id']
        routes.patch_action(self.browser, pid, 'approve')
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.send()['triggered'])
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.db.value('SELECT patch_id FROM patch_jobs'), pid)

    def test_new_game_cancels_only_unclaimed_conditional_jobs(self):
        logic.apply_game(self.db, {'round': 4, 'round_start': 400})
        self.arm()
        self.send()
        job, = routes.agent_tasks(self.browser)
        logic.apply_game(self.db, {'round': 1, 'round_start': 500})
        with self.assertRaises(logic.TaskConflict):
            logic.task_result(self.db, self.agent, job['id'], 'running', '', 'a'*32, job['delivery'])
        self.assertIn('новая игра', self.review()['result'])
        self.assertFalse(routes.agent_tasks(self.browser))
        logic.approve_patch(self.db, self.pid, 'operator')
        logic.apply_game(self.db, {'round': 2, 'round_start': 600})
        logic.apply_game(self.db, {'round': 1, 'round_start': 700})
        self.assertEqual(len(routes.agent_tasks(self.browser)), 1)
        self.assertEqual(self.review()['status'], 'approved')

    def test_restoring_checker_list_never_reactivates_an_old_job(self):
        self.arm()
        self.send()
        delayed = self.event()
        for peers in ['192.0.2.9', '192.0.2.1, 2001:db8::5']:
            self.checkers(peers)
        self.send(delayed)
        self.assertIsNone(self.db.value('SELECT last_live FROM incident_links WHERE incident_id=1'))
        self.send()
        self.assertFalse(routes.agent_tasks(self.browser))
        self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_reopening_cannot_revive_an_unclaimed_delivery(self):
        self.arm()
        self.send()
        for status in ('ignored', 'new'):
            self.browser.body = lambda: {'status': status}
            routes.update_attack(self.browser, 1)
        self.assertFalse(self.send()['triggered'])
        self.assertFalse(routes.agent_tasks(self.browser))
        self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_claim_after_monitor_failure_is_blocked_but_running_delivery_can_finish(self):
        self.arm()
        self.send()
        job, = routes.agent_tasks(self.browser)
        self.heartbeat('stopped')
        with self.assertRaises(logic.TaskConflict):
            logic.task_result(self.db, self.agent, job['id'], 'running', '')
        self.assertFalse(routes.agent_tasks(self.browser))
        self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_fresh_report_after_idle_can_trigger_but_never_revives_offline_monitor(self):
        self.arm()
        self.heartbeat('waiting')
        self.assertEqual(self.send()['triggered'], 1)
        self.assertTrue(monitoring.active(self.db, 1, now()))
        self.heartbeat('stopped')
        self.assertEqual(self.send()['triggered'], 0)
        self.assertFalse(monitoring.active(self.db, 1, now()))
        self.assertEqual(self.review()['status'], 'failed')

    def test_closed_event_reopens_on_new_live_match_and_ignored_event_stays_ignored(self):
        self.arm()
        self.browser.body = lambda: {'status': 'patched'}
        routes.update_attack(self.browser, 1)
        self.assertFalse(self.send(live=False)['flag_alerts'])
        self.assertEqual(self.send()['flag_alerts'], 1)
        self.assertEqual(routes.attack(self.browser, 1)['status'], 'new')
        self.assertEqual(self.count(), 0)
        self.browser.body = lambda: {'status': 'ignored'}
        routes.update_attack(self.browser, 1)
        self.assertFalse(self.send()['flag_alerts'])
        self.assertEqual(routes.attack(self.browser, 1)['status'], 'ignored')
        self.assertEqual(self.count(), 0)

    def test_operator_can_see_expiration_when_no_agent_is_polling(self):
        self.arm()
        self.send()
        self.assertEqual(self.review()['status'], 'approved')
        with patch('adkit.server.incident_response.now', return_value=now()+121):
            self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.review()['response']['triggered_by'], 1)
        self.assertEqual(routes.attack(self.browser, 1)['incident']['last_job']['status'], 'failed')
        self.assertFalse(routes.agent_tasks(self.browser))

    def test_conditional_application_rejects_legacy_claim(self):
        self.arm()
        self.send()
        job, = routes.agent_tasks(self.browser)
        with self.assertRaises(logic.TaskConflict):
            logic.task_result(self.db, self.agent, job['id'], 'running', '')
        self.assertEqual(self.review()['status'], 'approved')

    def test_overlapping_checker_edits_keep_the_first_change(self):
        version = routes.get_checkers(self.browser)['version']
        self.browser.body = lambda: {'version': version, 'checker_ips': '192.0.2.20'}
        self.assertTrue(routes.save_checkers(self.browser)['ok'])
        self.browser.body = lambda: {'version': version, 'checker_ips': '192.0.2.30'}
        with self.assertRaisesRegex(ValueError, 'уже изменился'):
            routes.save_checkers(self.browser)
        self.assertEqual(routes.get_checkers(self.browser)['checker_ips'], '192.0.2.20')

    def test_expired_approval_never_schedules_and_expired_claim_is_retired(self):
        self.arm()
        self.db.run('UPDATE incident_approvals SET expires=?', (now()-1,))
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.send()['triggered'])
        self.assertFalse(self.count())
        self.arm(False)
        self.assertEqual(self.send()['triggered'], 1)
        with patch('adkit.server.incident_response.now', return_value=now()+121):
            self.assertFalse(routes.agent_tasks(self.browser))
        self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.db.value('SELECT status FROM tasks'), 'failed')

    def test_approved_task_must_keep_local_functional_check(self):
        self.arm()
        self.send()
        job, = routes.agent_tasks(self.browser)
        with patch.dict(os.environ, ADKIT_PATCH_POLICY=''):
            status, message = patching.apply(json.loads(job['payload']), self.top / 'backups')
        self.assertEqual(status, 'failed')
        self.assertIn('изменились локальные проверки', message)
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_concurrent_recurrences_schedule_just_one_task(self):
        self.arm()
        start = threading.Barrier(5, timeout=5)
        results, errors = [], []
        events = [self.event(src_ip='192.0.2.%d' % (i+40)) for i in range(5)]

        def worker(row):
            try:
                start.wait()
                results.append(logic.upsert_attacks(self.db, [row], self.agent['name'],
                                                    agent_id=1, batch='a'*32, live=True))
            except Exception as exc:
                errors.append(str(exc))
            finally:
                self.db.close()

        threads = [threading.Thread(target=worker, args=(r,)) for r in events]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(6)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors)
        self.assertEqual(len(results), 5)
        self.assertEqual(sum(r['triggered'] for r in results), 1)
        self.assertEqual(self.count(), 1)
        self.assertEqual(self.db.value('SELECT count FROM attacks'), 6)
        self.assertFalse(self.review()['response']['approval'])
        self.assertEqual(self.db.value('PRAGMA integrity_check'), 'ok')

    def test_failed_enqueue_rolls_back_incident_and_approval_together(self):
        decision = self.arm()
        repeat = self.event()
        with patch.object(logic, '_issue_patch', side_effect=RuntimeError('disk')), self.assertRaises(RuntimeError):
            self.send(repeat)
        self.assertEqual(self.count(), 0)
        self.assertEqual(self.db.value('SELECT count FROM attacks'), 1)
        self.assertEqual(self.review()['response']['approval'], decision)
        self.assertTrue(self.send(repeat)['triggered'])
        self.assertEqual(self.count(), 1)

    def test_closed_event_and_revoked_agent_cancel_conditional_approval(self):
        self.arm()
        self.browser.body = lambda: {'status': 'ignored'}
        routes.update_attack(self.browser, 1)
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.review()['response']['options'])
        self.send()
        self.browser.body = lambda: {'status': 'known'}
        routes.update_attack(self.browser, 1)
        self.assertFalse(self.review()['response']['options'])
        with self.assertRaises(ValueError):
            self.arm(False)
        self.arm()
        routes.revoke_agent(self.browser, '1')
        self.assertFalse(self.review()['response']['approval'])
        self.assertFalse(self.review()['response']['options'])
        self.assertFalse(self.count())

    def clients(self):
        server = Panel(('127.0.0.1', 0), self.db)
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, args=(.01,), daemon=True)
        thread.start()
        self.addCleanup(thread.join, 3)
        self.addCleanup(server.shutdown)
        url = 'http://127.0.0.1:%d' % server.server_address[1]
        return Client(url, self.token), Client(url, self.other)

    def test_preclaim_cancellation_removes_only_the_matching_receipt(self):
        client, _ = self.clients()
        self.arm()
        self.send()
        job, = client.get('/agent/tasks')
        backups = self.top / 'backups'
        backups.mkdir()
        other = backups / ('.job-' + 'f'*32 + '.json')
        other.write_text('{}')
        self.heartbeat('stopped')
        with self.assertRaises(PanelError):
            delivery._deliver(client, job, backups)
        self.assertTrue((backups / ('.job-' + job['delivery'] + '.json')).exists())
        self.assertFalse(list(delivery._poll(client, backups)))
        self.assertEqual(list(backups.iterdir()), [other])
        self.assertEqual(self.review()['status'], 'failed')
        self.assertEqual(self.file.read_text(), 'one\n')

    def test_failed_local_test_restores_files_and_never_reuses_the_approval(self):
        client, _ = self.clients()
        self.arm()
        self.assertTrue(self.send()['triggered'])
        policy = self.top / 'policy.json'
        check = "from pathlib import Path; assert Path('release.txt').read_text().strip()=='one'"
        policy.write_text(json.dumps({'services': {'notes': {'root': str(self.root),
            'checks': [[sys.executable, '-c', check]]}}}))
        with patch.dict(os.environ, ADKIT_PATCH_POLICY=str(policy), ADKIT_BACKUPS=str(self.top / 'backups')):
            self.assertEqual(delivery.sync_once(client, log=lambda _: None), 1)
            self.assertIn('автоматически откачены', self.review()['result'])
            self.assertEqual(self.file.read_text(), 'one\n')
            self.assertFalse(self.send()['triggered'])
            self.assertEqual(delivery.sync_once(client, log=lambda _: None), 0)
            self.assertEqual(self.review()['status'], 'failed')
            self.assertEqual(self.count(), 1)

    def test_heartbeat_and_fresh_incident_deliver_only_to_original_agent_over_http(self):
        client, other = self.clients()
        monitor = Monitor(True, 30)
        monitor.update('active')
        client.post('/agent/monitor', monitor.snapshot())
        def report():
            data, = incidents.reports([self.event()], live=True)
            return client.post('/agent/attacks', data)
        self.assertEqual(report()['new'], 1)
        self.arm(False)
        self.assertEqual(report()['triggered'], 1)
        self.assertFalse(other.get('/agent/tasks'))
        policy = self.top / 'policy.json'
        policy.write_text(json.dumps({'services': {'notes': {'root': str(self.root),
            'checks': [[sys.executable, '-c', "from pathlib import Path; assert Path('release.txt').read_text().strip()=='two'"]]}}}))
        with patch.dict(os.environ, ADKIT_PATCH_POLICY=str(policy), ADKIT_BACKUPS=str(self.top / 'backups')):
            self.assertEqual(delivery.sync_once(client, log=lambda _: None), 0)
            self.assertEqual(self.review()['status'], 'applied')
            self.assertEqual(self.file.read_text(), 'two\n')
            self.assertFalse(report()['triggered'])
            self.assertEqual(self.count(), 1)
            logic.request_revert(self.db, self.pid, 'operator')
            self.assertEqual(delivery.sync_once(client, log=lambda _: None), 0)
            self.assertEqual(self.review()['status'], 'reverted')
            self.assertEqual(self.file.read_text(), 'one\n')

    def test_inflight_action_is_not_retried_after_monitor_goes_offline(self):
        logic.apply_game(self.db, {'round': 7, 'round_start': 700})
        self.arm()
        self.send()
        job, = routes.agent_tasks(self.browser)
        identity = dict(claim='c'*32, delivery=job['delivery'])
        logic.task_result(self.db, self.agent, job['id'], 'running', '', **identity)
        logic.apply_game(self.db, {'round': 1, 'round_start': 800})
        self.heartbeat('disabled')
        with patch('adkit.server.incident_response.now', return_value=now()+200):
            incident_response.retire_expired(self.db)
            logic.task_result(self.db, self.agent, job['id'], 'done', 'ok', **identity)
        self.assertEqual(self.review()['status'], 'applied')
        self.assertEqual(self.count(), 1)
