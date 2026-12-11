#!/usr/bin/env python3
"""Reproducible read API comparison; see docs/comparison-protocol.md.

Only disposable synthetic archives are opened. The live lab is never modified.
Requires the comparison venv, Docker and the pinned reference checkouts.
"""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import hashlib
import http.client
import importlib.metadata
import json
import math
import os
from pathlib import Path
import platform
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from adkit.server import auth  # noqa: E402
from adkit.server.db import DB  # noqa: E402

REVISIONS = {'s4d': ('S4DFarm', '3b8b057c95e0467c6afb3a47648e8b6befd1a815'),
             'destructive': ('DestructiveFarm', '54bacc9b14543126189e13b9a16792699911d0b8')}
PROJECTS = ('adkit', 's4d', 'destructive')
COUNT, PAGE = 100000, 30


def fixture(i):
    suffix = 'Needle патч УСПЕШНО 10%' if i % 1000 == 0 else 'ordinary operation'
    return (i, 'record:%06d service:%02d %s' % (i, i % 50, suffix))


def command(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.STDOUT).strip()


def fingerprint(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class Fixture:
    def __init__(self, state, references):
        self.state, self.references = state, references
        self.password = secrets.token_urlsafe(24)
        self.container = 'adkit-archive-comparison-' + secrets.token_hex(4)
        self.processes, self.logs, self.ports = {}, {}, {}
        self.db = self.pg = self.destructive = None
        self.cookie = ''
        self.adkit_root = self.state / 'source'
        shutil.copytree(ROOT / 'adkit', self.adkit_root / 'adkit',
                        ignore=shutil.ignore_patterns('__pycache__', '*.pyc'))

    def prepare(self):
        import psycopg2
        command('docker', 'run', '-d', '--rm', '--name', self.container,
                '-p', '127.0.0.1::5432', '--tmpfs', '/var/lib/postgresql/data',
                '-e', 'POSTGRES_PASSWORD=' + self.password, '-e', 'POSTGRES_DB=comparison',
                'postgres:17.12-alpine')
        port = int(command('docker', 'port', self.container, '5432/tcp').rsplit(':', 1)[1])
        self.dsn = 'host=127.0.0.1 port=%s user=postgres password=%s dbname=comparison' % (port, self.password)
        deadline = time.monotonic() + 45
        while True:
            try:
                self.pg = psycopg2.connect(self.dsn)
                break
            except psycopg2.OperationalError:
                if time.monotonic() > deadline:
                    raise RuntimeError('Fixture PostgreSQL did not become ready')
                time.sleep(.2)
        with self.pg, self.pg.cursor() as cur:
            cur.execute((self.references / 'S4DFarm/server/app/resources/schema.sql').read_text())
        self.db = DB(self.state / 'adkit.db')
        auth.ensure_password(self.db, self.password)
        token, _ = auth.login(self.db, 'comparison', self.password, '127.0.0.1')
        self.cookie = 'adk_session=' + token
        self.destructive = sqlite3.connect(self.state / 'destructive.db')
        self.destructive.executescript((self.references / 'DestructiveFarm/server/schema.sql').read_text())
        config = {'SERVER_PASSWORD': self.password, 'API_TOKEN': self.password, 'TEAMS': {},
                  'FLAG_FORMAT': 'synthetic-record-only', 'TICK_DURATION': 30,
                  'START_TIME': 1700000000, 'END_TIME': 1800000000}
        config_file = self.state / 'destructive_config.py'
        config_file.write_text('CONFIG = ' + repr(config) + '\n')
        config_file.chmod(0o600)
        self.insert(range(1, COUNT + 1))
        with self.pg, self.pg.cursor() as cur:
            cur.execute('ANALYZE flags')

    def insert(self, ids):
        from psycopg2.extras import execute_values
        rows = [fixture(i) for i in ids]
        common = [(str(i), 'service-%02d' % (i % 50), 'team-%02d' % (i % 50),
                   1700000000 + i, 'ACCEPTED', text) for i, text in rows]
        with self.pg, self.pg.cursor() as cur:
            execute_values(cur, 'INSERT INTO flags(flag,sploit,team,time,status,checksystem_response) VALUES %s', common)
        with self.destructive:
            self.destructive.executemany('INSERT INTO flags(flag,sploit,team,time,status,checksystem_response) VALUES(?,?,?,?,?,?)', common)
        with self.db.write() as con:
            con.executemany('INSERT INTO activity(id,ts,user,kind,text,ref,level) VALUES(?,?,?,?,?,?,?)',
                            [(i, 1700000000 + i, 'team-%02d' % (i % 50), 'service', text, str(i), 'info') for i, text in rows])

    def start(self, project):
        ready = self.state / (project + '-ready.json')
        ready.unlink(missing_ok=True)
        log = open(self.state / (project + '.log'), 'ab')
        self.logs[project] = log
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', POSTGRES_DSN=self.dsn,
                   SERVER_PASSWORD=self.password, DEBUG='0')
        process = subprocess.Popen([sys.executable, str(ROOT / 'lab/comparison_server.py'), project,
            '--state', str(self.state), '--references', str(self.references), '--adkit-root', str(self.adkit_root)],
            cwd=ROOT, env=env, stdout=log, stderr=log)
        self.processes[project] = process
        deadline = time.monotonic() + 30
        while not ready.exists():
            if process.poll() is not None:
                raise RuntimeError('%s failed to start; inspect its private fixture log' % project)
            if time.monotonic() > deadline:
                raise RuntimeError('%s startup timeout' % project)
            time.sleep(.05)
        self.ports[project] = json.loads(ready.read_text())['port']

    def stop(self, project):
        process = self.processes.pop(project, None)
        if process is not None:
            process.kill()
            process.wait(timeout=10)
        log = self.logs.pop(project, None)
        if log:
            log.close()

    def close(self):
        for name in list(self.processes):
            self.stop(name)
        for con in [self.pg, self.destructive, self.db.con() if self.db else None]:
            if con is not None:
                con.close()
        subprocess.run(['docker', 'rm', '-f', self.container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def connect(self, project):
        return http.client.HTTPConnection('127.0.0.1', self.ports[project], timeout=15)

    def request(self, project, search='', page=1, before=None, authenticated=True, invalid=None, con=None):
        headers = {}
        if authenticated:
            if project == 'adkit':
                headers['Cookie'] = self.cookie
            elif project == 's4d':
                headers['Authorization'] = self.password
            else:
                headers['Authorization'] = 'Basic ' + base64.b64encode(('comparison:' + self.password).encode()).decode()
        if project == 'adkit':
            query = {'limit': PAGE if invalid is None else invalid, 'q': search, 'include_total': '1'}
            if before is not None:
                query['before'] = before
            method, path, body = 'GET', '/api/journal?' + urllib.parse.urlencode(query), None
        elif project == 's4d':
            query = {'page': page if invalid is None else invalid, 'page_size': PAGE, 'checksystem_response': search}
            method, path, body = 'GET', '/api/filter_flags?' + urllib.parse.urlencode(query), None
        else:
            query = {k: '' for k in ('sploit', 'status', 'team', 'tick', 'flag', 'time-since', 'time-until')}
            query.update({'checksystem_response': search, 'page-number': page if invalid is None else invalid})
            method, path, body = 'POST', '/ui/show_flags', urllib.parse.urlencode(query)
            headers['Content-Type'] = 'application/x-www-form-urlencoded'
        owned = con is None
        con = con or self.connect(project)
        try:
            start = time.perf_counter()
            con.request(method, path, body, headers)
            response = con.getresponse()
            raw = response.read()
            try:
                data = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                data = {}
            return {'status': response.status, 'data': data, 'bytes': len(raw),
                    'ms': (time.perf_counter() - start) * 1000}
        finally:
            if owned:
                con.close()


def ids(project, result):
    key = {'adkit': 'items', 's4d': 'flags', 'destructive': 'rows'}[project]
    field = 'ref' if project == 'adkit' else 'flag'
    return [int(row[field]) for row in result['data'].get(key, [])]


def expected(search, count=COUNT):
    return [i for i in range(count, 0, -1) if search.casefold() in fixture(i)[1].casefold()][:PAGE]


def check(project, name, passed, **detail):
    return {'project': project, 'case': name, 'passed': bool(passed), **detail}


def correctness(fx):
    checks, first = [], {}
    for project in PROJECTS:
        r = fx.request(project, authenticated=False)
        checks.append(check(project, 'anonymous_denied', r['status'] in (401, 403), status=r['status']))
        for name, search in [('latest', ''), ('ascii_search', 'needle'), ('unicode_search', 'успешно'),
                             ('literal_percent', '%'), ('empty_result', 'never-present-text')]:
            r = fx.request(project, search=search)
            got, want = ids(project, r), expected(search)
            checks.append(check(project, name, r['status'] == 200 and got == want,
                                status=r['status'], got=got, expected=want))
            if name == 'latest':
                first[project] = r
                total = r['data'].get('total', r['data'].get('total_count'))
                checks.append(check(project, 'total_count_available', total == COUNT, actual=total, expected=COUNT))
        for value in ('0', '-1', 'abc'):
            r = fx.request(project, invalid=value)
            checks.append(check(project, 'invalid_pagination_' + value, 400 <= r['status'] < 500, status=r['status']))
        second = fx.request(project, page=2, before=first[project]['data'].get('next_before'))
        want = list(range(COUNT, COUNT - 2 * PAGE, -1))
        got = ids(project, first[project]) + ids(project, second)
        checks.append(check(project, 'stable_archive_pagination', got == want, got=got, expected=want))
    fx.insert(range(COUNT + 1, COUNT + 6))
    for project in PROJECTS:
        second = fx.request(project, page=2, before=first[project]['data'].get('next_before'))
        got = ids(project, first[project]) + ids(project, second)
        want = list(range(COUNT, COUNT - 2 * PAGE, -1))
        checks.append(check(project, 'pagination_with_new_records', got == want,
                            duplicates=len(got) - len(set(got)), got=got, expected=want))
        before = ids(project, fx.request(project))
        start = time.perf_counter()
        fx.stop(project)
        fx.start(project)
        after = ids(project, fx.request(project))
        checks.append(check(project, 'process_restart_persistence', before == after and len(after) == PAGE,
                            restart_ms=round((time.perf_counter() - start) * 1000, 2)))
    return checks


def measure(fx, project, name, search, clients, samples):
    want = expected(search, COUNT + 5)
    warmup_errors = []
    for _ in range(5):
        try:
            r = fx.request(project, search=search)
            if r['status'] != 200 or ids(project, r) != want:
                warmup_errors.append('status=%s or unexpected content' % r['status'])
        except (OSError, http.client.HTTPException) as exc:
            warmup_errors.append(type(exc).__name__)

    def worker(index):
        results = []
        with closing(fx.connect(project)) as con:
            for _ in range(index, samples, clients):
                start = time.perf_counter()
                try:
                    r = fx.request(project, search=search, con=con)
                    r['correct'] = r['status'] == 200 and ids(project, r) == want
                    r.pop('data')
                except (OSError, http.client.HTTPException) as exc:
                    r = {'status': 0, 'correct': False, 'bytes': 0,
                         'ms': (time.perf_counter() - start) * 1000, 'error': type(exc).__name__}
                    con.close()
                results.append(r)
        return results

    start = time.perf_counter()
    with ThreadPoolExecutor(max_workers=clients) as pool:
        results = [r for group in pool.map(worker, range(clients)) for r in group]
    elapsed = time.perf_counter() - start
    times = sorted(r['ms'] for r in results)
    good = sum(r['correct'] for r in results)
    return {'project': project, 'case': name, 'clients': clients, 'samples': samples,
            'median_ms': round((times[(samples - 1) // 2] + times[samples // 2]) / 2, 2),
            'p95_ms': round(times[math.ceil(samples * .95) - 1], 2), 'max_ms': round(times[-1], 2),
            'correct': good, 'correct_rps': round(good / elapsed, 2),
            'response_bytes': sorted(set(r['bytes'] for r in results)),
            'warmup_errors': warmup_errors, 'raw': results}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--references', type=Path, default=ROOT / '.lab/references')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=60)
    args = parser.parse_args()
    if args.samples < 20:
        parser.error('--samples must be at least 20')
    versions = {}
    for project, (directory, revision) in REVISIONS.items():
        actual = command('git', '-C', str(args.references / directory), 'rev-parse', 'HEAD')
        if actual != revision:
            raise RuntimeError('Unexpected reference revision: ' + project)
        if command('git', '-C', str(args.references / directory), 'status', '--porcelain'):
            raise RuntimeError('Reference checkout has local changes: ' + project)
        versions[project] = actual
    files = ['adkit/server/db.py', 'adkit/server/observability.py', 'adkit/server/app.py',
             'lab/comparison_server.py', 'lab/compare_archives.py', 'docs/comparison-protocol.md']
    result = {'schema': 1, 'completed': False, 'started_at': time.time(), 'scope': 'read-only archive APIs, not whole farms',
        'versions': versions, 'source_sha256': {p: fingerprint(ROOT / p) for p in files},
        'environment': {'python': platform.python_version(), 'platform': platform.platform(),
            'sqlite': sqlite3.sqlite_version, 'postgres_image': 'postgres:17.12-alpine',
            'dependencies': {d.metadata['Name']: d.version for d in importlib.metadata.distributions()}},
        'fixture': {'records_initial': COUNT, 'records_added': 5, 'services': 50, 'page_size': PAGE},
        'adaptations': ['Flask references use Waitress with 8 threads; adkit uses native ThreadingHTTPServer',
            'S4DFarm uses PostgreSQL 17.12 instead of upstream 14.1',
            'Only archive endpoints are exposed on ephemeral loopback ports',
            'Authentication is enabled; fixture creates adkit session before timing',
            'All archive queries request total count; adkit uses include_total=1',
            'App processes restart after each series so timed-out queries cannot contaminate later series',
            'adkit source is copied once per run so restarts cannot load edits made during measurement',
            'Different payloads preclude an overall speed ranking'],
        'checks': [], 'measurements': []}
    args.output.parent.mkdir(parents=True, exist_ok=True)

    def save():
        args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')

    with tempfile.TemporaryDirectory(prefix='adkit-archive-comparison-') as tmp:
        fx = Fixture(Path(tmp), args.references.resolve())
        try:
            print('Preparing disposable archives...', flush=True)
            fx.prepare()
            for project in PROJECTS:
                fx.start(project)
            print('Checking correctness and process restart...', flush=True)
            result['checks'] = correctness(fx)
            save()
            cases = [('latest', ''), ('search_matches', 'needle'), ('search_no_matches', 'never-present-text')]
            for n, (name, search) in enumerate(cases):
                for clients in (1, 8):
                    order = PROJECTS[n:] + PROJECTS[:n]
                    for project in order:
                        row = measure(fx, project, name, search, clients, args.samples)
                        result['measurements'].append(row)
                        fx.stop(project)
                        fx.start(project)
                        save()
                        print('%s %s clients=%s: p95=%sms correct=%s/%s' %
                              (project, name, clients, row['p95_ms'], row['correct'], args.samples), flush=True)
            result['completed'] = True
        except Exception as exc:
            result['error'] = type(exc).__name__ + ': ' + str(exc)
            # Keep only local diagnostic logs, separate from the public result.
            for project in PROJECTS:
                log = Path(tmp) / (project + '.log')
                if log.exists():
                    dest = args.output.with_name(args.output.stem + '-' + project + '.log')
                    dest.write_bytes(log.read_bytes())
                    dest.chmod(0o600)
            raise
        finally:
            fx.close()
            result['finished_at'] = time.time()
            save()
    print('Evidence: ' + str(args.output), flush=True)


if __name__ == '__main__':
    main()
