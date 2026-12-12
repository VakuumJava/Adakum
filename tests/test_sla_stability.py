"""Local readiness checks use no network or external services."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from adkit.agent import patching, readiness, supervisor


class StabilityTests(unittest.TestCase):
    def probe(self, *chunks):
        with patch.object(supervisor.socket, 'create_connection') as connect:
            connect.return_value.__enter__.return_value.recv.side_effect = chunks
            return supervisor.check_service(8080)[0]

    def test_fragmented_status(self):
        self.assertTrue(self.probe(b'HT', b'TP/1.1 2', b'00 OK\r', b'\n'))

    def test_incomplete_or_malformed_status(self):
        self.assertFalse(self.probe(b'HTTP/1.1 200', b''))
        self.assertFalse(self.probe(b'HTTP/1.1 0200 OK\r\n'))
        self.assertFalse(self.probe(b'x' * 4096))

    def run_health(self, sequence, required):
        with patch.object(readiness, 'probe') as probe, patch.object(readiness.time, 'sleep'):
            probe.side_effect = ['HTTP 200' if ok else readiness.CheckError('broken') for ok in sequence]
            patching.health({'health': {'url': 'http://localhost/', 'attempts': len(sequence),
                                         'successes': required}})
            return probe.call_count

    def test_needs_consecutive_responses(self):
        self.assertEqual(self.run_health([True, False, True, True], 2), 4)
        with self.assertRaisesRegex(ValueError, 'health-check'):
            self.run_health([True, False, True], 2)

    def test_policy_rejects_impossible_threshold(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            policy = root / 'policy.json'
            for value in (True, 0, 3):
                profile = {'root': str(root), 'health': {'url': 'http://localhost/', 'attempts': 2, 'successes': value}}
                policy.write_text(json.dumps({'services': {'web': profile}}))
                with patch.dict(os.environ, {'ADKIT_PATCH_POLICY': str(policy)}), self.assertRaisesRegex(ValueError, 'successes'):
                    patching.policy(root, 'web')


class RollbackWindowTests(unittest.TestCase):
    def setUp(self):
        from adkit.common import diffs
        from adkit.server import logic
        from adkit.server.db import DB
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = DB(Path(tmp.name) / 'panel.db')
        self.addCleanup(self.db.con().close)
        logic.update_settings(self.db, {'our_name': 'Own', 'auto_revert': '1'}, 'operator')
        sid = logic.service_id(self.db, 'local', path='/srv/local', forcad_task='notes')
        logic.store_sources(self.db, 'local', [{'path': 'v.txt', 'content': 'old\n'}], True)
        self.pid = logic.create_patch(self.db, sid, 'test', diffs.unified('v.txt', 'old\n', 'new\n'), 'op')
        self.sample(10, 101)
        logic.approve_patch(self.db, self.pid, 'op')
        agent = {'id': 1, 'name': 'local'}
        logic.task_result(self.db, agent, 1, 'running', '')
        logic.task_result(self.db, agent, 1, 'done', 'OK')

    def sample(self, rnd, code, start=None):
        from adkit.server import logic
        return logic.apply_game(self.db, {'round_start': start, 'scoreboard': {'teams': [{'id': 1, 'name': 'Own'}],
            'tasks': [{'id': 1, 'name': 'notes'}], 'state': {'round': rnd, 'team_tasks': [
                {'team_id': 1, 'task_id': 1, 'status': code}]}}})

    def reverts(self):
        return self.db.value("SELECT count(*) FROM tasks WHERE kind='revert_patch'")

    def test_third_round_does_not_revert(self):
        self.sample(11, 101)
        self.sample(12, 101)
        self.sample(13, 104)
        self.assertEqual(self.reverts(), 0)
        self.assertFalse(self.db.value('SELECT suspect FROM patches'))

    def test_missing_or_unknown_round_is_not_evidence_of_up(self):
        self.sample(12, 104)
        self.assertEqual(self.reverts(), 0)
        self.sample(11, 110)
        self.sample(12, 110)
        self.sample(12, 103)
        self.assertEqual(self.reverts(), 0)

    def test_provisional_then_final_failure_in_same_round(self):
        self.sample(11, 110)
        self.sample(11, None)
        self.assertEqual(self.reverts(), 0)
        self.sample(11, '102')
        self.sample(11, 102)
        self.sample(12, 104)
        self.assertEqual(self.reverts(), 1)

    def test_late_snapshot_cannot_revert(self):
        self.sample(11, 101)
        self.sample(12, 101)
        current = self.db.game('round')
        result = self.sample(11, 104)
        self.sample(11, 101)
        self.sample(11, 104)
        self.assertTrue(result['ignored'])
        self.assertEqual((result['round'], result['alerts']), (12, 0))
        self.assertEqual(self.db.game('round'), current)
        self.assertEqual(self.db.game('teams')[0]['tasks']['notes']['status'], 101)
        self.assertEqual(self.db.value('SELECT status FROM sla WHERE round=11'), 101)
        self.assertEqual(self.reverts(), 0)

    def test_conflicting_entries_are_unknown_until_the_status_is_consistent(self):
        from adkit.server import logic
        entries = [{'team_id': 1, 'task_id': 1, 'status': v} for v in [101, '104', 104]]
        data = {'scoreboard': {'teams': [{'id': 1, 'name': 'Own'}], 'tasks': [{'id': 1, 'name': 'notes'}],
                               'state': {'round': '11', 'team_tasks': entries}}}
        logic.apply_game(self.db, data)
        self.assertIsNone(logic.our_sla(self.db)[0]['current'])
        self.assertIsNone(self.db.game('teams')[0]['tasks']['notes']['status'])
        self.assertEqual(self.reverts(), 0)
        del entries[0]
        logic.apply_game(self.db, data)
        self.assertEqual(logic.our_sla(self.db)[0]['current'], 104)
        self.assertEqual(self.reverts(), 1)

    def test_round_one_restart_isolated_from_old_verdicts_and_recent_patches(self):
        from adkit.server import logic, patch_review
        self.sample(10, 101, 100)
        self.assertTrue(self.sample(1, 104, 10)['ignored'])
        self.assertEqual(self.db.game('round')['round'], 10)
        self.assertEqual(self.sample(1, 101, 200)['round'], 1)
        self.assertTrue(self.sample(10, 104, 100)['ignored'])
        self.assertEqual(self.db.value("SELECT count(*) FROM sla WHERE source LIKE 'forcad:%'"), 1)
        self.sample(11, 104, 300)
        self.assertEqual([r['round'] for r in logic.our_sla(self.db)[0]['history']], [1, 11])
        self.assertIsNone(patch_review.watch(self.db, patch_review.review(self.db, self.pid), 11))
        self.assertEqual(self.reverts(), 0)

    def test_late_first_round_does_not_start_two_games(self):
        # The fixture starts in round 10. Simulate a real interruption before
        # accepting an untimed restart, then a late duplicate in a fresh game.
        stamp = self.db.game('round')['seen']
        with patch('adkit.server.logic.now', return_value=stamp + 181):
            self.assertEqual(self.sample(1, 101)['round'], 1)
            self.sample(2, 101)
            self.assertTrue(self.sample(1, 104)['ignored'])
        self.assertEqual(self.db.game('round')['round'], 2)
        self.assertEqual(self.db.value("SELECT status FROM sla WHERE source='forcad' AND round=1"), 101)
        self.assertEqual(self.db.value("SELECT count(*) FROM sla WHERE source LIKE 'forcad:%'"), 1)

    def test_bad_round_does_not_change_game_or_schedule_any_work(self):
        current = self.db.game('round')
        for number in (True, 10.6, -1, '11.0', 2**70):
            with self.subTest(number=number), self.assertRaises(ValueError):
                self.sample(number, 104)
        self.assertEqual(self.db.game('round'), current)
        self.assertEqual(self.reverts(), 0)

    def test_conflicting_team_identity_never_triggers_rollback(self):
        from adkit.server import logic
        logic.update_settings(self.db, {'our_ip': '127.0.0.2'}, 'op')
        result = logic.apply_game(self.db, {'scoreboard': {
            'teams': [{'id': 1, 'name': 'Own'}, {'id': 2, 'name': 'Duplicate', 'ip': '127.0.0.2'}],
            'tasks': [{'id': 1, 'name': 'notes'}], 'state': {'round': 11, 'team_tasks': [
                {'team_id': 2, 'task_id': 1, 'status': 104}]}}})
        self.assertFalse(result['our_team'])
        self.assertFalse(self.db.game('our_team'))
        self.assertEqual(self.reverts(), 0)

    def test_destination_change_requires_a_manual_decision(self):
        self.db.run("UPDATE services SET path='/srv/moved', container='new'")
        self.sample(11, 104)
        self.assertEqual(self.reverts(), 0)
        self.assertTrue(self.db.value('SELECT suspect FROM patches'))

    def test_newer_operation_on_same_service_blocks_automatic_rollback(self):
        from adkit.server import logic
        original = self.db.one('SELECT service_id,diff FROM patches')
        second = logic.create_patch(self.db, original['service_id'], 'second', original['diff'], 'op')
        logic.approve_patch(self.db, second, 'op')
        self.sample(11, 104)
        self.assertEqual(self.reverts(), 0)

    def test_changed_service_mapping_does_not_retarget_auto_revert(self):
        from adkit.server import patch_review
        self.db.run("UPDATE services SET forcad_task='other'")
        self.sample(11, 104)
        self.assertEqual(self.reverts(), 0)
        watch = patch_review.watch(self.db, patch_review.review(self.db, self.pid), 11)
        self.assertEqual((watch['service'], watch['state']), ('notes', 'failed'))

    def test_failure_to_enqueue_rolls_back_entire_observation(self):
        with patch('adkit.server.logic._enqueue_revert', side_effect=RuntimeError('write failed')):
            with self.assertRaises(RuntimeError):
                self.sample(11, 103)
        self.assertEqual(self.db.game('round')['round'], 10)
        self.assertFalse(self.db.value('SELECT suspect FROM patches'))
        self.sample(11, 103)
        self.assertEqual(self.reverts(), 1)
