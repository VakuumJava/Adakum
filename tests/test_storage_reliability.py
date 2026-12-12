"""Failure recovery for shared SQLite transactions."""
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from adkit.server.db import DB
from adkit.server.observability import journal


class StorageReliabilityTests(unittest.TestCase):
    def test_failed_commit_releases_sqlite_write_transaction(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'panel.db')
            try:
                con = db.con()
                con.executescript('PRAGMA foreign_keys=ON; CREATE TABLE parent(id INTEGER PRIMARY KEY);'
                                  'CREATE TABLE child(pid INTEGER REFERENCES parent(id) DEFERRABLE INITIALLY DEFERRED);')
                with self.assertRaises(sqlite3.IntegrityError):
                    with db.write() as writer:
                        writer.execute('INSERT INTO child VALUES(42)')
                        writer.execute("INSERT INTO meta VALUES('unfinished','yes')")
                        self.assertTrue(writer.in_transaction)
                self.assertFalse(con.in_transaction)
                self.assertIsNone(db.meta('unfinished'))
                db.set_meta('ready', 'yes')
                self.assertEqual(db.meta('ready'), 'yes')
                self.assertEqual(db.value('PRAGMA integrity_check'), 'ok')
            finally:
                db.close()

    def test_closing_thread_connection_does_not_close_other_workers(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'panel.db')
            main = db.con()
            connections = []

            def worker():
                connections.append(db.con())
                db.close()
                db.close()
                db.set_meta('worker', 'reconnected')
                connections.append(db.con())
                db.close()

            thread = threading.Thread(target=worker)
            thread.start()
            thread.join(3)
            try:
                self.assertFalse(thread.is_alive())
                self.assertEqual(len(connections), 2)
                self.assertIsNot(connections[0], connections[1])
                self.assertIs(db.con(), main)
                self.assertEqual(db.meta('worker'), 'reconnected')
                for old in connections:
                    with self.assertRaises(sqlite3.ProgrammingError):
                        old.execute('SELECT 1')
            finally:
                db.close()

    def test_failed_begin_does_not_block_next_thread_forever(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'panel.db'
            db = DB(path)
            other = sqlite3.connect(path, isolation_level=None)
            other.execute('BEGIN IMMEDIATE')
            db.con().execute('PRAGMA busy_timeout=1')
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    with db.write():
                        pass
            finally:
                other.execute('ROLLBACK')
                other.close()

            completed = threading.Event()
            errors = []

            def writer():
                try:
                    db.set_meta('recovered', 'yes')
                except Exception as exc:
                    errors.append(type(exc).__name__)
                finally:
                    db.con().close()
                    completed.set()

            thread = threading.Thread(target=writer, daemon=True)
            thread.start()
            try:
                self.assertTrue(completed.wait(2), 'Failed BEGIN kept the shared write lock')
                self.assertEqual(errors, [])
                self.assertEqual(db.meta('recovered'), 'yes')
            finally:
                # Release only if this test exposed the old bug, so a failed
                # assertion cannot leave a blocked thread in the test process.
                if not completed.is_set():
                    db.lock.release()
                thread.join(timeout=2)
                db.con().close()

    def test_failed_transaction_rolls_back_and_next_write_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'panel.db')
            try:
                with self.assertRaises(sqlite3.IntegrityError):
                    with db.write() as con:
                        con.execute("INSERT INTO meta VALUES('same','first')")
                        con.execute("INSERT INTO meta VALUES('same','second')")
                self.assertIsNone(db.meta('same'))
                db.set_meta('same', 'recovered')
                self.assertEqual(db.meta('same'), 'recovered')
                self.assertEqual(db.value('PRAGMA integrity_check'), 'ok')
            finally:
                db.con().close()

    def test_old_activity_migrates_without_changing_ids_or_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'panel.db'
            con = sqlite3.connect(path)
            con.execute('CREATE TABLE activity(id INTEGER PRIMARY KEY, ts REAL, user TEXT, kind TEXT, '
                        'text TEXT, ref TEXT, level TEXT)')
            con.execute("INSERT INTO activity VALUES(42, 1, 'old', 'service', ?, '', 'info')",
                        ('ПАТЧ Straße 10%_literal',))
            con.commit()
            con.close()
            for _ in range(2):
                db = DB(path)
                try:
                    for search in ('патч', 'STRASSE', '10%_'):
                        rows = journal(db, {'q': search, 'include_total': '1'})
                        self.assertEqual(rows['total'], 1)
                        self.assertEqual(rows['items'][0]['id'], 42)
                        self.assertEqual(rows['items'][0]['text'], 'ПАТЧ Straße 10%_literal')
                finally:
                    db.con().close()

    def test_search_tracks_sql_updates_and_deletes(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'panel.db')
            try:
                rid = db.log('tester', 'service', 'ПЕРВОЕ')
                db.run('UPDATE activity SET text=? WHERE id=?', ('ВТОРОЕ', rid))
                self.assertEqual(journal(db, {'q': 'первое'})['items'], [])
                self.assertEqual(journal(db, {'q': 'второе'})['items'][0]['id'], rid)
                db.run('DELETE FROM activity WHERE id=?', (rid,))
                self.assertEqual(journal(db, {'q': 'второе'})['items'], [])
                self.assertEqual(db.value('SELECT COUNT(*) FROM activity_search'), 0)
            finally:
                db.con().close()

    def test_rolled_back_event_is_not_left_in_search(self):
        with tempfile.TemporaryDirectory() as directory:
            db = DB(Path(directory) / 'panel.db')
            try:
                with self.assertRaises(RuntimeError):
                    with db.write() as con:
                        db.log('tester', 'service', 'rolled back', con=con)
                        raise RuntimeError('simulated interruption')
                self.assertEqual(journal(db, {'q': 'rolled'})['items'], [])
                self.assertEqual(db.value('SELECT COUNT(*) FROM activity_search'), 0)
                db.log('tester', 'service', 'committed')
                self.assertEqual(len(journal(db, {'q': 'COMMITTED'})['items']), 1)
            finally:
                db.con().close()


if __name__ == '__main__':
    unittest.main()
