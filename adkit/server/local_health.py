"""Keep a bounded local readiness history separate from official round verdicts."""
import hashlib
import json
import math
import re

from . import patch_review
from .db import now


WINDOW = 60


def revision(row):
    """Identify the sampled destination. Edits to notes or ownership do not invalidate a probe."""
    values = [row[key] for key in ('id', 'created', 'name', 'port', 'proto', 'path', 'container')]
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def _sample(item):
    if not isinstance(item, dict) or not isinstance(item.get('name'), str):
        return None
    ok = item.get('ok')
    if type(ok) not in (bool, int) or ok not in (0, 1):
        return None
    latency = item.get('latency')
    if latency is not None:
        if type(latency) not in (float, int) or not 0 <= latency <= 86400000:
            return None
        latency = float(latency)
    return item['name'], int(ok), latency


def record(db, agent, body):
    items, batch = body.get('services', []), body.get('batch')
    if not isinstance(items, list) or len(items) > 500:
        raise ValueError('ожидается до 500 локальных проверок')
    if batch is not None and (not isinstance(batch, str) or not re.fullmatch('[0-9a-f]{32}', batch)):
        raise ValueError('некорректный идентификатор отчёта')
    accepted = duplicates = 0
    seen = set()
    with db.write() as con:
        stamp = now()
        for item in items:
            sample = _sample(item)
            if sample is None:
                continue
            name, ok, latency = sample
            if name in seen:
                continue
            row = con.execute('SELECT s.id,s.created,s.name,s.port,s.proto,s.path,s.container,h.ok '
                              'FROM services s LEFT JOIN health h ON h.service=s.name '
                              'WHERE s.name=?', (name,)).fetchone()
            if not row or ('revision' in item and item['revision'] != revision(row)):
                continue
            seen.add(name)
            sid, previous = row['id'], row['ok']
            inserted = con.execute('INSERT INTO health_samples(service_id,batch,ok,latency,ts) VALUES(?,?,?,?,?) '
                                   'ON CONFLICT(service_id,batch) DO NOTHING', (sid, batch, ok, latency, stamp))
            if not inserted.rowcount:
                duplicates += 1
                continue
            accepted += 1
            con.execute('DELETE FROM health_samples WHERE service_id=? AND id <= ('
                        'SELECT id FROM health_samples WHERE service_id=? ORDER BY id DESC LIMIT 1 OFFSET ?)',
                        (sid, sid, WINDOW))
            kind = item.get('patch_checks')
            db.set_game('patch_checks:' + name, {
                'kind': kind if kind in patch_review.CHECK_KINDS else 'unknown', 'ts': stamp,
                'agent_id': agent.get('id'), 'verified': 'revision' in item}, con)
            con.execute('INSERT INTO health(service,ok,detail,latency,ts) VALUES(?,?,?,?,?) '
                        'ON CONFLICT(service) DO UPDATE SET ok=excluded.ok,detail=excluded.detail,'
                        'latency=excluded.latency,ts=excluded.ts',
                        (name, ok, str(item.get('detail', ''))[:300], latency or 0, stamp))
            if (previous is None and not ok) or (previous is not None and previous != ok):
                text = 'Локальная проверка %s %s' % (name, 'снова проходит' if ok else 'не прошла')
                db.log(agent['name'], 'service', text, ref='service:%d' % sid,
                       level='ok' if ok else 'warn', con=con)
    return {'ok': True, 'accepted': accepted, 'duplicates': duplicates,
            'rejected': len(items) - accepted - duplicates}


def clear(con, sid, name):
    con.execute('DELETE FROM incident_approvals WHERE service_id=?', (sid,))
    con.execute('DELETE FROM health WHERE service=?', (name,))
    con.execute('DELETE FROM health_samples WHERE service_id=?', (sid,))
    con.execute('DELETE FROM game WHERE key=?', ('patch_checks:' + name,))


def summaries(db, stamp):
    groups = {}
    for row in db.all('SELECT s.id,s.name,h.ok,h.latency,h.ts FROM health_samples h '
                      'JOIN services s ON s.id=h.service_id ORDER BY s.name,h.id DESC'):
        groups.setdefault(row['name'], []).append(row)
    results = []
    for name, rows in groups.items():
        latencies = sorted(r['latency'] for r in rows if r['latency'] is not None)
        results.append({
            'service': name, 'service_id': rows[0]['id'], 'samples': len(rows),
            'recent': [bool(r['ok']) for r in reversed(rows[:20])],
            'oldest': rows[-1]['ts'], 'latest': rows[0]['ts'],
            'stale': stamp - rows[0]['ts'] > 60,
            'success_percent': round(100 * sum(r['ok'] for r in rows) / len(rows), 1),
            'consecutive_failures': next((i for i, r in enumerate(rows) if r['ok']), len(rows)),
            'latency_p95_ms': latencies[math.ceil(.95 * len(latencies)) - 1] if latencies else None})
    return results
