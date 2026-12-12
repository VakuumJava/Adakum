"""SQLite-хранилище панели. Одно соединение на поток, WAL, запись под общей блокировкой."""
import json
import sqlite3
import threading
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, color TEXT,
    created REAL, last_seen REAL);
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER, csrf TEXT,
    created REAL, last_seen REAL, ip TEXT);
CREATE TABLE IF NOT EXISTS agents(id INTEGER PRIMARY KEY, name TEXT, kind TEXT, token_hash TEXT UNIQUE,
    created REAL, last_seen REAL, info TEXT, revoked INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS services(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, port INTEGER,
    proto TEXT DEFAULT 'http', kind TEXT DEFAULT 'web', path TEXT DEFAULT '', lang TEXT DEFAULT '',
    owner TEXT DEFAULT '', notes TEXT DEFAULT '', status TEXT DEFAULT 'todo', forcad_task TEXT DEFAULT '',
    compose TEXT DEFAULT '', container TEXT DEFAULT '', created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS checklist(id INTEGER PRIMARY KEY, service_id INTEGER, item TEXT, vclass TEXT,
    status TEXT DEFAULT 'todo', user TEXT DEFAULT '', note TEXT DEFAULT '', updated REAL,
    UNIQUE(service_id, item));
CREATE TABLE IF NOT EXISTS findings(id INTEGER PRIMARY KEY, service_id INTEGER, fingerprint TEXT,
    source TEXT, rule TEXT, vclass TEXT, severity TEXT, confidence TEXT, file TEXT, line INTEGER,
    snippet TEXT, message TEXT, fix TEXT, autofix TEXT, autofix_diff TEXT, status TEXT DEFAULT 'new',
    assignee TEXT DEFAULT '', note TEXT DEFAULT '', created REAL, updated REAL, seen REAL,
    UNIQUE(service_id, fingerprint));
CREATE TABLE IF NOT EXISTS patches(id INTEGER PRIMARY KEY, service_id INTEGER, finding_id INTEGER,
    title TEXT, author TEXT, diff TEXT, files TEXT, status TEXT DEFAULT 'draft', result TEXT DEFAULT '',
    created REAL, updated REAL, applied_at REAL, applied_round INTEGER, suspect TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS patches_service ON patches(service_id, status);
CREATE TABLE IF NOT EXISTS sources(service_id INTEGER, path TEXT, content TEXT, sha TEXT, updated REAL,
    PRIMARY KEY(service_id, path));
CREATE TABLE IF NOT EXISTS sla(id INTEGER PRIMARY KEY, round INTEGER, service TEXT, status INTEGER,
    message TEXT, source TEXT, ts REAL, UNIQUE(round, service, source));
CREATE INDEX IF NOT EXISTS sla_service_round ON sla(source, service, round DESC);
CREATE TABLE IF NOT EXISTS health(service TEXT PRIMARY KEY, ok INTEGER, detail TEXT, latency REAL, ts REAL);
CREATE TABLE IF NOT EXISTS health_samples(id INTEGER PRIMARY KEY, service_id INTEGER NOT NULL, batch TEXT,
    ok INTEGER NOT NULL, latency REAL, ts REAL NOT NULL, UNIQUE(service_id, batch));
CREATE INDEX IF NOT EXISTS health_recent ON health_samples(service_id, id DESC);
CREATE TABLE IF NOT EXISTS attacks(id INTEGER PRIMARY KEY, signature TEXT UNIQUE, service TEXT,
    endpoint TEXT, vclasses TEXT, rules TEXT, summary TEXT, severity TEXT, first_ts REAL, last_ts REAL,
    count INTEGER DEFAULT 0, flags_out INTEGER DEFAULT 0, sources TEXT DEFAULT '{}', sample TEXT,
    status TEXT DEFAULT 'new', note TEXT DEFAULT '', exploit_id INTEGER);
CREATE TABLE IF NOT EXISTS traffic_monitor(agent_id INTEGER PRIMARY KEY, state TEXT DEFAULT 'unknown',
    seen REAL, processed REAL, excluded INTEGER NOT NULL DEFAULT 0,
    pending INTEGER NOT NULL DEFAULT 0, dropped INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS incident_receipts(id INTEGER PRIMARY KEY, fingerprint TEXT NOT NULL UNIQUE, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS incident_receipts_time ON incident_receipts(ts);
CREATE TABLE IF NOT EXISTS incident_links(incident_id INTEGER PRIMARY KEY, agent_id INTEGER NOT NULL,
    service_id INTEGER, revision TEXT, port INTEGER, proto TEXT NOT NULL, last_live REAL);
CREATE INDEX IF NOT EXISTS incident_service ON incident_links(service_id, last_live DESC);
CREATE TABLE IF NOT EXISTS incident_approvals(service_id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL,
    patch_id INTEGER UNIQUE NOT NULL, review_id TEXT NOT NULL, approved_by TEXT NOT NULL,
    approval_id TEXT NOT NULL, armed REAL NOT NULL, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS incident_jobs(task_id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS incident_jobs_event ON incident_jobs(incident_id, task_id DESC);
CREATE TABLE IF NOT EXISTS exploits(id INTEGER PRIMARY KEY, name TEXT UNIQUE, service TEXT DEFAULT '',
    author TEXT DEFAULT '', filename TEXT, code BLOB, sha TEXT, enabled INTEGER DEFAULT 0,
    timeout INTEGER DEFAULT 30, notes TEXT DEFAULT '', created REAL, updated REAL,
    cve TEXT DEFAULT '', tags TEXT DEFAULT '', vuln_class TEXT DEFAULT '', source TEXT DEFAULT 'custom');
CREATE TABLE IF NOT EXISTS runs(exploit_id INTEGER, team_ip TEXT, round INTEGER, flags INTEGER,
    ok INTEGER, error TEXT, duration REAL, ts REAL, PRIMARY KEY(exploit_id, team_ip, round));
CREATE TABLE IF NOT EXISTS flags(flag TEXT PRIMARY KEY, exploit_id INTEGER, team_ip TEXT, service TEXT,
    round INTEGER, status TEXT, msg TEXT DEFAULT '', source TEXT DEFAULT 'farm', user TEXT DEFAULT '',
    created REAL, submitted REAL);
CREATE INDEX IF NOT EXISTS flags_status ON flags(status);
CREATE INDEX IF NOT EXISTS flags_created ON flags(created);
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY, ts REAL, user TEXT, color TEXT, text TEXT);
CREATE INDEX IF NOT EXISTS messages_id ON messages(id);
CREATE TABLE IF NOT EXISTS testjobs(id INTEGER PRIMARY KEY, exploit_id INTEGER, target_ip TEXT, status TEXT DEFAULT 'pending', flags INTEGER DEFAULT 0, result TEXT DEFAULT '', user TEXT, created REAL, updated REAL);
CREATE TABLE IF NOT EXISTS netscan(team_ip TEXT NOT NULL, round INTEGER NOT NULL, port INTEGER NOT NULL,
    proto TEXT DEFAULT 'tcp', service TEXT DEFAULT '', product TEXT DEFAULT '', version TEXT DEFAULT '',
    ts REAL, PRIMARY KEY(team_ip, round, port));
CREATE TABLE IF NOT EXISTS game(key TEXT PRIMARY KEY, value TEXT, updated REAL);
CREATE TABLE IF NOT EXISTS activity(id INTEGER PRIMARY KEY, ts REAL, user TEXT, kind TEXT, text TEXT,
    ref TEXT DEFAULT '', level TEXT DEFAULT 'info');
CREATE INDEX IF NOT EXISTS activity_kind_id ON activity(kind, id DESC);
CREATE TABLE IF NOT EXISTS activity_search(id INTEGER PRIMARY KEY, text_folded TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS activity_search_insert AFTER INSERT ON activity BEGIN
    INSERT OR REPLACE INTO activity_search(id, text_folded) VALUES(NEW.id, casefold(NEW.text));
END;
CREATE TRIGGER IF NOT EXISTS activity_search_update AFTER UPDATE OF id, text ON activity BEGIN
    DELETE FROM activity_search WHERE id=OLD.id;
    INSERT OR REPLACE INTO activity_search(id, text_folded) VALUES(NEW.id, casefold(NEW.text));
END;
CREATE TRIGGER IF NOT EXISTS activity_search_delete AFTER DELETE ON activity BEGIN
    DELETE FROM activity_search WHERE id=OLD.id;
END;
INSERT OR IGNORE INTO activity_search(id, text_folded)
    SELECT id, casefold(text) FROM activity
    WHERE NOT EXISTS(SELECT 1 FROM activity_search WHERE activity_search.id=activity.id);
CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY, ts REAL, user TEXT, service_id INTEGER, text TEXT);
CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY, target TEXT, kind TEXT, payload TEXT,
    status TEXT DEFAULT 'pending', result TEXT DEFAULT '', created REAL, updated REAL, agent_id INTEGER);
CREATE INDEX IF NOT EXISTS tasks_delivery ON tasks(target, status, id);
CREATE TABLE IF NOT EXISTS patch_jobs(task_id INTEGER PRIMARY KEY, patch_id INTEGER NOT NULL,
    forcad_task TEXT NOT NULL, delivery TEXT NOT NULL UNIQUE, claim TEXT NOT NULL DEFAULT '', started_round INTEGER);
CREATE INDEX IF NOT EXISTS patch_jobs_patch ON patch_jobs(patch_id, task_id DESC);
"""

# Чек-листы по типу сервиса: что проверить руками и чем закрыть.
CHECKLISTS = {
    'web': [('SQL-инъекции', 'sqli'), ('NoSQL-инъекции', 'nosqli'), ('Обход путей / LFI', 'lfi'),
            ('SSTI', 'ssti'), ('Внедрение команд', 'cmdi'), ('Десериализация', 'deser'),
            ('Авторизация, сессии, JWT', 'auth'), ('IDOR / доступ к чужим данным', 'idor'),
            ('Слабая криптография и случайные числа', 'crypto'), ('Загрузка файлов', 'upload'),
            ('SSRF', 'ssrf'), ('XXE', 'xxe'), ('XSS (если есть бот)', 'xss'),
            ('Гонки и бизнес-логика', 'race'), ('Секреты и пароли по умолчанию', 'secret'),
            ('Отладка и служебные ручки', 'debug')],
    'binary': [('Переполнение буфера на стеке', 'bof'), ('Форматная строка', 'fmt'),
               ('Куча: UAF, double free', 'bof'), ('Целочисленные переполнения', 'bof'),
               ('Off-by-one', 'bof'), ('Внедрение команд', 'cmdi'), ('Логика и авторизация', 'auth'),
               ('Харденинг: PIE, NX, canary, RELRO', 'misc'), ('Случайные числа и криптография', 'crypto')],
    'crypto': [('Слабая криптография', 'crypto'), ('Предсказуемые случайные числа', 'crypto'),
               ('Логика авторизации', 'auth'), ('IDOR', 'idor'), ('Бизнес-логика', 'race')],
}
CHECKLISTS['other'] = CHECKLISTS['web']


def now():
    return time.time()


class DB:
    def __init__(self, path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self.local = threading.local()
        self.lock = threading.RLock()
        self.con().executescript(SCHEMA)
        self._migrate()

    def _migrate(self):
        """Добавляет колонки каталога эксплойтов в базы, созданные до них (идемпотентно)."""
        con = self.con()
        have = {row[1] for row in con.execute('PRAGMA table_info(exploits)')}
        for column, ddl in (('cve', "TEXT DEFAULT ''"), ('tags', "TEXT DEFAULT ''"),
                            ('vuln_class', "TEXT DEFAULT ''"), ('source', "TEXT DEFAULT 'custom'")):
            if column not in have:
                con.execute('ALTER TABLE exploits ADD COLUMN %s %s' % (column, ddl))
        con.execute('CREATE INDEX IF NOT EXISTS exploits_service ON exploits(service)')
        con.execute('CREATE INDEX IF NOT EXISTS exploits_cve ON exploits(cve)')

    def con(self):
        con = getattr(self.local, 'con', None)
        if con is None:
            con = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=False)
            con.row_factory = sqlite3.Row
            con.create_function('casefold', 1, lambda value: str(value or '').casefold())
            con.execute('PRAGMA journal_mode=WAL')
            con.execute('PRAGMA synchronous=NORMAL')
            con.execute('PRAGMA foreign_keys=OFF')
            con.execute('PRAGMA busy_timeout=30000')
            self.local.con = con
        return con

    def close(self):
        """Release only this worker's connection, without opening a new one."""
        con = getattr(self.local, 'con', None)
        if con is not None:
            del self.local.con
            con.close()

    class _Tx:
        def __init__(self, db):
            self.db = db

        def __enter__(self):
            self.db.lock.acquire()
            try:
                self.con = self.db.con()
                self.con.execute('BEGIN IMMEDIATE')
            except BaseException:
                # __exit__ is not called when entering a context fails.
                self.db.lock.release()
                raise
            return self.con

        def __exit__(self, kind, value, tb):
            try:
                if self.con.in_transaction:
                    if kind:
                        self.con.execute('ROLLBACK')
                    else:
                        try:
                            self.con.execute('COMMIT')
                        except BaseException:
                            # SQLite may leave the write transaction open on
                            # a failed commit. Do not strand other workers.
                            if self.con.in_transaction:
                                self.con.execute('ROLLBACK')
                            raise
            finally:
                self.db.lock.release()
            return False

    def write(self):
        return DB._Tx(self)

    def all(self, sql, args=()):
        return [dict(row) for row in self.con().execute(sql, args).fetchall()]

    def one(self, sql, args=()):
        row = self.con().execute(sql, args).fetchone()
        return dict(row) if row else None

    def value(self, sql, args=(), default=None):
        row = self.con().execute(sql, args).fetchone()
        return row[0] if row and row[0] is not None else default

    def run(self, sql, args=()):
        with self.write() as con:
            cur = con.execute(sql, args)
            return cur.lastrowid

    # ---------------------------------------------------------- meta / game key-value

    def meta(self, key, default=None):
        value = self.value('SELECT value FROM meta WHERE key=?', (key,))
        return default if value is None else value

    def set_meta(self, key, value):
        self.run('INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                 (key, value))

    def game(self, key, default=None):
        value = self.value('SELECT value FROM game WHERE key=?', (key,))
        if value is None:
            return default
        try:
            return json.loads(value)
        except ValueError:
            return default

    def set_game(self, key, value, con=None):
        sql = ('INSERT INTO game(key, value, updated) VALUES(?, ?, ?) '
               'ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated=excluded.updated')
        args = (key, json.dumps(value, ensure_ascii=False), now())
        if con is not None:
            con.execute(sql, args)
        else:
            self.run(sql, args)

    # ---------------------------------------------------------- активность

    def log(self, user, kind, text, ref='', level='info', con=None):
        sql = 'INSERT INTO activity(ts, user, kind, text, ref, level) VALUES(?, ?, ?, ?, ?, ?)'
        args = (now(), user or '', kind, text[:2000], ref, level)
        if con is not None:
            return con.execute(sql, args).lastrowid
        return self.run(sql, args)

    def ensure_checklist(self, service_id, kind, con):
        for item, vclass in CHECKLISTS.get(kind or 'web', CHECKLISTS['web']):
            con.execute('INSERT OR IGNORE INTO checklist(service_id, item, vclass, status, updated) '
                        'VALUES(?, ?, ?, ?, ?)', (service_id, item, vclass, 'todo', now()))
