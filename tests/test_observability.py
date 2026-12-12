"""Availability semantics, bounded reads, diagnostics privacy and HTTP access."""
import csv
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from unittest.mock import patch

from adkit.server import auth, logic, observability as obs
from adkit.server.db import DB
from adkit.server.main import Panel


class ObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = DB(Path(self.tmp.name) / 'panel.db')
        self.addCleanup(self.db.con().close)

    def rows(self, service, values):
        with self.db.write() as con:
            con.executemany('INSERT INTO sla(service,round,status,message,source,ts) VALUES(?,?,?,?,?,?)',
                            [(service, rnd, status, message, 'forcad', 100 + rnd) for rnd, status, message in values])

    def test_empty_report_is_not_zero_percent_availability(self):
        logic.service_id(self.db, 'notes')
        report = obs.sla_report(self.db, {})
        self.assertEqual(report['expected'], 0)
        self.assertIsNone(report['services'][0]['availability'])
        self.assertIsNone(report['services'][0]['coverage'])
        self.assertEqual(report['freshness']['state'], 'missing')

    def test_more_than_twenty_services_receive_complete_history(self):
        for i in range(31):
            self.rows('service-%02d' % i, [(r, 101, '') for r in range(1, 6)])
        result = logic.our_sla(self.db, 3)
        self.assertEqual(len(result), 31)
        self.assertTrue(all([h['round'] for h in s['history']] == [3, 4, 5] for s in result))

    def test_missing_and_checker_failure_are_not_known_verdicts(self):
        self.rows('notes', [(1, 101, ''), (2, 104, ''), (4, 110, ''), (5, -1, ''), (6, 101, '')])
        result = obs.sla_report(self.db, {'window': '6'})['services'][0]
        self.assertEqual((result['availability'], result['coverage']), (66.7, 50.0))
        self.assertEqual((result['missing'], result['unknown']), (1, 2))
        self.assertEqual(result['incidents'][0]['end_reason'], 'gap')

    def test_unknown_only_window_has_no_incident_or_availability(self):
        self.rows('notes', [(1, 110, 'checker error'), (2, -1, 'pending')])
        s = obs.sla_report(self.db, {})['services'][0]
        self.assertIsNone(s['availability'])
        self.assertEqual(s['incidents'], [])
        self.assertEqual(s['coverage'], 0)

    def test_gap_after_last_observation_does_not_imply_current_up(self):
        self.rows('notes', [(1, 101, '')])
        self.db.set_game('round', {'round': 4, 'seen': 100})
        s = obs.sla_report(self.db, {})['services'][0]
        self.assertIsNone(s['current'])
        self.assertEqual(s['missing'], 3)

    def test_incidents_stop_at_gaps_unknown_and_actual_recovery(self):
        history = [{'round': r, 'status': s} for r, s in [(1, 104), (2, 103), (3, 101),
                     (4, 102), (6, 104), (7, 110), (8, 104)]]
        incidents = obs.incident_intervals(history, 1, 9)
        self.assertEqual([i['end_reason'] for i in incidents], ['recovered', 'gap', 'unknown', 'gap'])
        self.assertEqual(incidents[0]['statuses'], [104, 103])
        self.assertEqual(incidents[0]['recovery_round'], 3)
        self.assertTrue(incidents[0]['left_boundary'])
        self.assertTrue(all(i['recovery_round'] is None for i in incidents[1:]))

    def test_end_boundary_is_distinct_from_recovery(self):
        result = obs.incident_intervals([{'round': 4, 'status': 104}], 1, 4)
        self.assertEqual(result[0]['end_reason'], 'window')
        self.assertIsNone(result[0]['recovery_round'])

    def test_round_and_service_filters_include_catalog_mapping(self):
        sid = logic.service_id(self.db, 'local-notes', forcad_task='notes')
        self.rows('notes', [(r, 101, '') for r in range(1, 7)])
        self.rows('vault', [(6, 104, '')])
        report = obs.sla_report(self.db, {'window': '2', 'end': '4', 'service': 'notes'})
        self.assertEqual((report['start'], report['end'], len(report['services'])), (3, 4, 1))
        self.assertEqual(report['services'][0]['service_id'], sid)
        self.assertEqual(report['service_names'], ['notes', 'vault'])

    def test_invalid_filters_rejected_before_unbounded_query(self):
        for query in [{'window': '0'}, {'window': '301'}, {'window': 'abc'}, {'end': '99'},
                      {'end': '-1'}, {'service': "' OR 1=1 --"}]:
            with self.subTest(query=query), self.assertRaises(ValueError):
                obs.sla_report(self.db, query)

    def test_csv_has_missing_rounds_and_neutralizes_formulas(self):
        self.rows('=SUM(A1)', [(1, 101, '\t=HYPERLINK("example")'), (3, 104, 'comma, quote"\nline')])
        text = obs.sla_csv(obs.sla_report(self.db, {}))
        records = list(csv.reader(io.StringIO(text.lstrip('\ufeff'))))
        self.assertEqual(len(records), 4)
        self.assertEqual(records[1][0], "'=SUM(A1)")
        self.assertTrue(records[1][4].startswith("'\t="))
        self.assertEqual(records[2][3], 'NO_DATA')
        self.assertEqual(records[3][4], 'comma, quote"\nline')

    def test_fresh_snapshots_do_not_hide_stalled_round(self):
        with patch('adkit.server.logic.now', return_value=100):
            logic.apply_game(self.db, {'round': 4})
        with patch('adkit.server.logic.now', return_value=400):
            logic.apply_game(self.db, {'round': 4})
        f = obs.freshness(self.db, 401)
        self.assertEqual((f['state'], f['age_seconds'], f['progress_age_seconds']), ('stalled', 1, 301))
        with patch('adkit.server.logic.now', return_value=410):
            logic.apply_game(self.db, {'round': 5})
        self.assertEqual(obs.freshness(self.db, 411)['state'], 'ok')
        self.assertEqual(obs.freshness(self.db, 900)['state'], 'stale')

    def test_old_round_metadata_is_compatible(self):
        self.db.set_game('round', {'round': 2, 'seen': 100})
        self.assertEqual(obs.freshness(self.db, 110)['state'], 'ok')

    def test_diagnostic_export_uses_allowlist(self):
        self.db.set_meta('password', 'PASSWORD-MUST-NOT-LEAK')
        self.db.set_meta('s.team_token', 'TOKEN-MUST-NOT-LEAK')
        token = auth.create_agent(self.db, 'operator-agent', 'vulnbox')
        self.db.run('UPDATE agents SET info=?', ('{"password":"INFO-MUST-NOT-LEAK"}',))
        self.db.run("INSERT INTO tasks(kind,status,payload,result,created,updated) VALUES('apply_patch','pending',?,?,1,1)",
                    ('PAYLOAD-MUST-NOT-LEAK', 'RESULT-MUST-NOT-LEAK'))
        result = obs.diagnostics(self.db)
        serialized = json.dumps(result)
        self.assertNotIn('MUST-NOT-LEAK', serialized)
        self.assertNotIn(token, serialized)
        self.assertTrue(any(c['id'] == 'patch-tasks' and c['state'] == 'warn' for c in result['checks']))

    def test_removed_team_and_stale_local_check_warn(self):
        logic.service_id(self.db, 'notes', port=8101, path='/services/notes')
        self.db.set_meta('s.our_name', 'Alpha')
        self.db.set_game('our_team', {'id': 1, 'name': 'Alpha'})
        self.db.set_game('teams', [])
        self.db.set_game('tasks', ['notes'])
        self.db.run("INSERT INTO health(service,ok,ts) VALUES('notes',1,1)")
        checks = {c['id']: c for c in obs.diagnostics(self.db)['checks']}
        self.assertEqual(checks['our-team']['state'], 'warn')
        self.assertIn('устарела', checks['service-1']['detail'])

    def test_journal_cursor_does_not_shift_when_new_events_arrive(self):
        for i in range(5):
            self.db.log('tester', 'service', str(i))
        first = obs.journal(self.db, {'limit': '2'})
        self.db.log('tester', 'service', 'new')
        second = obs.journal(self.db, {'limit': '2', 'before': str(first['next_before'])})
        self.assertEqual([r['text'] for r in first['items'] + second['items']], ['4', '3', '2', '1'])

    def test_journal_search_is_literal_unicode_case_insensitive(self):
        self.db.log('tester', 'patch', 'ПАТЧ исправляет 10% ошибок')
        self.db.log('tester', 'service', 'service')
        self.assertEqual(len(obs.journal(self.db, {'q': 'патч'})['items']), 1)
        self.assertEqual(len(obs.journal(self.db, {'q': '10%'})['items']), 1)
        self.assertEqual(obs.journal(self.db, {'q': '%_'} )['items'], [])

    def test_journal_optional_total_counts_matches_across_page_cursor(self):
        for text in ('ПАТЧ один', 'ПАТЧ два', 'другое событие', 'ПАТЧ три'):
            self.db.log('tester', 'patch', text)
        first = obs.journal(self.db, {'q': 'патч', 'limit': '1', 'include_total': '1'})
        second = obs.journal(self.db, {'q': 'патч', 'limit': '1', 'include_total': '1',
                                     'before': str(first['next_before'])})
        self.assertEqual((first['total'], second['total']), (3, 3))
        self.assertNotEqual(first['items'][0]['id'], second['items'][0]['id'])
        self.assertNotIn('total', obs.journal(self.db, {}))

    def test_journal_rejects_invalid_count_option(self):
        with self.assertRaises(ValueError):
            obs.journal(self.db, {'include_total': 'yes'})

    def test_journal_filters_and_cursor_validation(self):
        self.db.log('tester', 'patch', 'failed', level='alert')
        self.db.log('tester', 'patch', 'success', level='ok')
        self.db.log('tester', 'service', 'service', level='alert')
        report = obs.journal(self.db, {'kind': 'patch', 'level': 'alert'})
        self.assertEqual([r['text'] for r in report['items']], ['failed'])
        self.assertIsNone(report['next_before'])
        for query in [{'limit': '0'}, {'before': '-1'}, {'level': 'x'}, {'kind': 'x'}]:
            with self.subTest(query=query), self.assertRaises(ValueError):
                obs.journal(self.db, query)


class ObservabilityHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = DB(Path(self.tmp.name) / 'test.db')
        self.addCleanup(self.db.con().close)
        auth.ensure_password(self.db, 'test-password-for-observability')
        token, _ = auth.login(self.db, 'tester', 'test-password-for-observability', '127.0.0.1')
        self.cookie = 'adk_session=' + token
        self.server = Panel(('127.0.0.1', 0), self.db)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.url = 'http://127.0.0.1:%d' % self.server.server_address[1]
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, path, authenticated=True):
        req = urllib.request.Request(self.url + path, headers={'Cookie': self.cookie} if authenticated else {})
        return self.opener.open(req, timeout=3)

    def test_all_new_endpoints_require_browser_session(self):
        for path in ['/api/sla/report', '/api/sla/export.csv', '/api/diagnostics',
                     '/api/diagnostics/export.json', '/api/journal']:
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as error:
                self.request(path, False)
            error.exception.close()
            self.assertEqual(error.exception.code, 401)

    def test_invalid_input_is_400_not_500(self):
        for path in ['/api/sla/report?window=no', '/api/sla/export.csv?window=999999', '/api/journal?before=-1']:
            with self.subTest(path=path), self.assertRaises(urllib.error.HTTPError) as error:
                self.request(path)
            error.exception.close()
            self.assertEqual(error.exception.code, 400)

    def test_legacy_optional_settings_do_not_break_panel_http(self):
        logic.service_id(self.db, 'notes')
        for old, disabled in [('', True), ('30.0', False)]:
            self.db.set_meta('s.farm_timeout', old)
            if disabled:
                self.db.set_meta('s.farm_enabled', '0')
            else:
                self.db.run("DELETE FROM meta WHERE key='s.farm_enabled'")
            for path in ['/api/overview', '/api/diagnostics', '/api/diagnostics/export.json', '/api/sla/report']:
                with self.subTest(old=old, path=path), self.request(path) as response:
                    self.assertEqual(response.status, 200)
                    data = json.load(response)
                    self.assertIn('checks' if 'diagnostics' in path else 'services', data)

    def test_defensive_agent_reports_reach_dashboard_and_exports(self):
        logic.service_id(self.db, 'notes')
        self.db.set_meta('s.our_name', 'Own')
        self.db.set_meta('s.farm_enabled', '0')
        self.db.set_meta('s.farm_timeout', '')
        token = auth.create_agent(self.db, 'local-check', 'vulnbox')

        def report(number, code):
            data = {'scoreboard': {'teams': [{'id': 1, 'name': 'Own'}],
                                   'tasks': [{'id': 1, 'name': 'notes'}],
                                   'state': {'round': number, 'team_tasks': [
                                       {'team_id': 1, 'task_id': 1, 'status': code}]}}}
            req = urllib.request.Request(self.url + '/agent/game', data=json.dumps(data).encode(),
                                         headers={'Authorization': 'Bearer ' + token,
                                                  'Content-Type': 'application/json'})
            with self.opener.open(req, timeout=3) as response:
                return json.load(response)

        self.assertEqual(report(10, 101)['round'], 10)
        self.assertEqual(report(11, 104)['round'], 11)
        self.assertTrue(report(1, 101)['ignored'])
        with self.request('/api/overview') as response:
            overview = json.load(response)
            self.assertEqual(overview['round']['source'], 'vulnbox')
            self.assertEqual(overview['services'][0]['sla']['current'], 104)
        with self.request('/api/sla/report?window=2') as response:
            summary = json.load(response)
            self.assertEqual(summary['end'], 11)
            self.assertEqual(summary['services'][0]['availability'], 50)
        with self.request('/api/sla/export.csv?window=2') as response:
            records = list(csv.reader(io.StringIO(response.read().decode('utf-8-sig'))))
            self.assertEqual([row[3] for row in records[1:]], ['UP', 'DOWN'])

    def test_download_headers_and_json_allowlist(self):
        self.db.set_meta('s.team_token', 'private-team-token')
        for path, filename in [('/api/sla/export.csv', 'adkit-sla.csv'),
                               ('/api/diagnostics/export.json', 'adkit-diagnostics.json')]:
            with self.request(path) as response:
                body = response.read().decode()
                self.assertIn(filename, response.headers['Content-Disposition'])
                self.assertEqual(response.headers['Cache-Control'], 'no-store')
                self.assertNotIn('private-team-token', body)
                self.assertEqual(response.status, 200)


if __name__ == '__main__':
    unittest.main()
