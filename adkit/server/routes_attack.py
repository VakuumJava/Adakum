"""Атакующая часть панели для санкционированной игры A/D: эксплойты команды, очередь флагов,
повтор перехваченной атаки и API фермы.

Ферма — отдельный агент (токен типа farm). Она берёт включённые эксплойты и допустимые цели,
запускает и сдаёт флаги у себя, а сюда присылает результаты. Панель сама ничего не запускает
и на табло не ходит: сеть и сдача флагов живут на машине фермы.
"""
import base64
import re

from . import logic
from .app import HTTPError, route
from .db import now

CODE_LIMIT = 1024 * 1024


@route('GET', '/api/exploits')
def exploits(h):
    db = h.app.db
    rows = db.all('SELECT id, name, service, author, filename, sha, enabled, timeout, notes, created, updated, '
                  'LENGTH(code) AS size FROM exploits ORDER BY name')
    stats = {r['exploit_id']: r for r in db.all(
        "SELECT exploit_id, COUNT(*) AS n, SUM(CASE WHEN status='accepted' THEN 1 ELSE 0 END) AS accepted "
        'FROM flags WHERE exploit_id IS NOT NULL GROUP BY exploit_id')}
    for row in rows:
        row['flags'] = stats.get(row['id'], {}).get('n', 0)
        row['accepted'] = stats.get(row['id'], {}).get('accepted', 0)
    return rows


@route('GET', r'/api/exploits/(\d+)')
def exploit(h, eid):
    db = h.app.db
    row = db.one('SELECT * FROM exploits WHERE id=?', (int(eid),))
    if not row:
        raise KeyError('эксплойт не найден')
    row['code'] = (row['code'] or b'').decode('utf-8', 'replace')
    row['runs'] = db.all('SELECT team_ip, round, flags, ok, error, duration FROM runs WHERE exploit_id=? '
                         'ORDER BY round DESC, team_ip LIMIT 300', (int(eid),))
    row['flag_log'] = db.all('SELECT flag, team_ip, round, status, msg, created FROM flags WHERE exploit_id=? '
                             'ORDER BY created DESC LIMIT 200', (int(eid),))
    return row


@route('POST', '/api/exploits')
def save_exploit(h):
    data = h.body()
    db = h.app.db
    code = str(data.get('code', ''))
    if not code.strip():
        raise ValueError('пустой код')
    if len(code.encode()) > CODE_LIMIT:
        raise ValueError('эксплойт больше 1 МБ')
    name = re.sub(r'[^\w.\-]', '-', str(data.get('name', '')).strip())[:60]
    if not name:
        raise ValueError('нужно имя')
    timeout = max(3, min(120, int(data.get('timeout') or 30)))
    eid = int(data.get('id') or 0)
    enabled = 1 if data.get('enabled') else 0
    service = str(data.get('service', ''))[:80]
    notes = str(data.get('notes', ''))[:2000]
    filename = str(data.get('filename') or name + '.py')[:100]
    if eid:
        db.run('UPDATE exploits SET name=?, service=?, filename=?, code=?, sha=?, enabled=?, timeout=?, notes=?, updated=? '
               'WHERE id=?', (name, service, filename, code.encode(), logic.sha(code), enabled, timeout, notes, now(), eid))
        db.log(h.who, 'exploit', 'эксплойт %s обновлён%s' % (name, ', включён' if enabled else ''), ref='exploit:%d' % eid)
    else:
        if db.one('SELECT id FROM exploits WHERE name=?', (name,)):
            raise ValueError('эксплойт с таким именем уже есть')
        eid = db.run('INSERT INTO exploits(name, service, filename, code, sha, enabled, timeout, notes, author, created, updated) '
                     'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                     (name, service, filename, code.encode(), logic.sha(code), enabled, timeout, notes, h.who, now(), now()))
        db.log(h.who, 'exploit', 'новый эксплойт %s' % name, ref='exploit:%d' % eid)
    h.publish('exploits')
    return {'id': eid}


@route('POST', r'/api/exploits/(\d+)/toggle')
def toggle_exploit(h, eid):
    db = h.app.db
    eid = int(eid)
    row = db.one('SELECT name, enabled FROM exploits WHERE id=?', (eid,))
    if not row:
        raise KeyError('эксплойт не найден')
    new = 0 if row['enabled'] else 1
    db.run('UPDATE exploits SET enabled=?, updated=? WHERE id=?', (new, now(), int(eid)))
    db.log(h.who, 'exploit', 'эксплойт %s %s' % (row['name'], 'включён' if new else 'выключен'), ref='exploit:%d' % eid)
    h.publish('exploits')
    return {'enabled': bool(new)}


@route('DELETE', r'/api/exploits/(\d+)')
def delete_exploit(h, eid):
    db = h.app.db
    eid = int(eid)
    row = db.one('SELECT name FROM exploits WHERE id=?', (eid,))
    if not row:
        raise KeyError('эксплойт не найден')
    db.run('UPDATE exploits SET enabled=0 WHERE id=?', (int(eid),))
    db.run('DELETE FROM exploits WHERE id=?', (int(eid),))
    db.log(h.who, 'exploit', 'эксплойт %s удалён' % row['name'], level='warn')
    h.publish('exploits')
    return {'ok': True}


# ============================================================ флаги (браузер)

@route('GET', '/api/flags')
def flags(h):
    db = h.app.db
    sql = ('SELECT flag, exploit_id, team_ip, service, round, status, msg, source, user, created, submitted '
           'FROM flags WHERE 1=1')
    args = []
    if h.query.get('status'):
        sql += ' AND status=?'
        args.append(h.query['status'])
    return {'stats': logic.flag_stats(db), 'rows': db.all(sql + ' ORDER BY created DESC LIMIT 500', args)}


@route('POST', '/api/flags')
def add_flags(h):
    """Ручная постановка флагов в очередь: ферма сдаст их в ближайшем раунде."""
    data = h.body()
    raw = str(data.get('flags', ''))
    regex = logic.settings(h.app.db, 'farm')['flag_regex']
    values = sorted(set(re.findall(regex, raw)) | set(re.findall(r'[A-Za-z0-9_\-]{1,32}\{[^\s{}]{1,200}\}', raw)))
    if not values:
        raise ValueError('флаги не найдены во вводе')
    logic.store_flags(h.app.db, [{'flag': v, 'status': 'queued', 'team_ip': str(data.get('team_ip', '')),
                                  'service': str(data.get('service', '')), 'source': 'manual'} for v in values],
                      user=h.who)
    h.publish('flags')
    return {'queued': len(values)}


# ============================================================ повтор перехваченной атаки

@route('POST', r'/api/attacks/(\d+)/exploit')
def attack_exploit(h, aid):
    from ..agent import traffic
    db = h.app.db
    row = db.one('SELECT * FROM attacks WHERE id=?', (int(aid),))
    if not row:
        raise KeyError('атака не найдена')
    if row['exploit_id']:
        return {'id': row['exploit_id']}
    name = 'replay-%s-%s' % (re.sub(r'\W+', '-', row['service'] or 'svc')[:30], row['signature'][:8])
    existing = db.one('SELECT id FROM exploits WHERE name=?', (name,))
    if existing:
        eid = existing['id']
    else:
        code = traffic.exploit_template(__import__('json').loads(row['sample'] or '{}'),
                                        logic.settings(db, 'farm')['flag_regex'], name=name)
        eid = db.run('INSERT INTO exploits(name, service, author, filename, code, sha, enabled, timeout, notes, created, updated) '
                     'VALUES(?, ?, ?, ?, ?, ?, 0, 30, ?, ?, ?)',
                     (name, row['service'], h.who, name + '.py', code.encode(), logic.sha(code),
                      'Сгенерирован из атаки #%s: %s. Выключен — проверьте и включите.' % (aid, row['summary']), now(), now()))
    db.run('UPDATE attacks SET exploit_id=? WHERE id=?', (eid, int(aid)))
    db.log(h.who, 'exploit', 'эксплойт %s из перехваченной атаки (выключен)' % name, ref='exploit:%d' % eid)
    h.publish('exploits')
    return {'id': eid}


# ============================================================ API фермы (токен farm)

@route('GET', '/farm/settings', 'farm')
def farm_settings(h):
    s = logic.settings(h.app.db, 'farm')
    s['timeout'] = int(s.get('farm_timeout') or 30)
    return s


@route('GET', '/farm/exploits', 'farm')
def farm_exploits(h):
    if logic.settings(h.app.db, 'farm')['farm_enabled'] != '1':
        return []
    rows = h.app.db.all('SELECT id, name, service, sha, timeout, code FROM exploits WHERE enabled=1 ORDER BY name')
    for row in rows:
        row['code_b64'] = base64.b64encode(row.pop('code') or b'').decode()
    return rows


@route('GET', '/farm/targets', 'farm')
def farm_targets(h):
    db = h.app.db
    cfg = logic.settings(db, 'farm')
    our_ip = cfg.get('our_ip') or (db.game('our_team') or {}).get('ip', '')
    our_name = cfg.get('our_name', '')
    teams = []
    for team in db.game('teams', []):
        if not team.get('ip') or not team.get('active', True) or team.get('kind') == 'npc':
            continue
        if (our_ip and team['ip'] == our_ip) or (our_name and team.get('name') == our_name):
            continue
        if logic.allowed(db, team['ip']):
            teams.append({'id': team.get('id'), 'name': team.get('name'), 'ip': team['ip']})
    return {'teams': teams, 'round': (db.game('round') or {}).get('round', 0),
            'attack_data': db.game('attack_data'), 'tasks': db.game('tasks', [])}


@route('POST', '/farm/netscan', 'farm')
def farm_netscan(h):
    """Итог сетевого скана: порты и версии только у команд из разрешённых подсетей."""
    data = h.body()
    db = h.app.db
    cfg = logic.settings(db, 'farm')
    rnd = int(data.get('round') or 0)
    results = data.get('results') or []
    if not isinstance(results, list) or len(results) > 64:
        raise ValueError('слишком много результатов скана')
    saved, ts = 0, now()
    for item in results:
        if not isinstance(item, dict):
            continue
        ip = str(item.get('ip', ''))
        if not logic.allowed(db, ip) or ip == cfg.get('our_ip', ''):
            continue
        for port in (item.get('open') or [])[:32]:
            if not isinstance(port, dict):
                continue
            try:
                number = int(port.get('port'))
            except (TypeError, ValueError):
                continue
            if not 1 <= number <= 65535:
                continue
            db.run('INSERT INTO netscan(team_ip, round, port, proto, service, product, version, ts) '
                   'VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(team_ip, round, port) DO UPDATE SET '
                   'proto=excluded.proto, service=excluded.service, product=excluded.product, '
                   'version=excluded.version, ts=excluded.ts',
                   (ip, rnd, number, str(port.get('proto', 'tcp'))[:8], str(port.get('service', ''))[:60],
                    str(port.get('product', ''))[:80], str(port.get('version', ''))[:80], ts))
            saved += 1
    h.publish('netscan')
    return {'saved': saved}


@route('GET', '/api/netscan')
def netscan_list(h):
    """Открытые порты по командам за последний раунд скана."""
    return h.app.db.all('SELECT team_ip, round, port, proto, service, product, version, ts FROM netscan '
                        'WHERE round=(SELECT MAX(round) FROM netscan) ORDER BY team_ip, port LIMIT 1000')


@route('GET', '/farm/queue', 'farm')
def farm_queue(h):
    return h.app.db.all("SELECT flag, exploit_id, team_ip, service, round, source FROM flags "
                        "WHERE status IN ('queued','retry') ORDER BY created LIMIT 500")


@route('POST', '/farm/report', 'farm')
def farm_report(h):
    """Итог раунда фермы: прогоны эксплойтов и статусы сданных флагов."""
    data = h.body()
    db = h.app.db
    logic.store_runs(db, int(data.get('round') or 0), data.get('runs') or [])
    counts = logic.store_flags(db, data.get('flags') or [], user='farm')
    db.set_game('farm_report', {'round': int(data.get('round') or 0), 'ts': now(),
        'runs': len(data.get('runs') or []), 'flags': len(data.get('flags') or []),
        'accepted': counts.get('accepted', 0), 'agent_id': h.agent['id']})
    h.publish('farm')
    h.publish('exploits')
    h.publish('flags')
    if counts.get('accepted'):
        h.publish('overview')
    return {'counts': counts}


# ============================================================ пробный прогон эксплойта (браузер → ферма)

@route('POST', r'/api/exploits/(\d+)/test')
def exploit_test(h, eid):
    """Поставить разовый прогон эксплойта по одному IP. Ферма выполнит и вернёт флаги."""
    data = h.body()
    db = h.app.db
    eid = int(eid)
    if not db.one('SELECT id FROM exploits WHERE id=?', (eid,)):
        raise KeyError('эксплойт не найден')
    target = str(data.get('target_ip', '')).strip()
    if not logic.allowed(db, target):
        raise ValueError('цель не из игровых подсетей (allowed_cidrs)')
    our_ip = logic.settings(db, 'farm')['our_ip'] or (db.game('our_team') or {}).get('ip')
    if target == our_ip:
        raise ValueError('нельзя запускать атаку на свою команду')
    jid = db.run('INSERT INTO testjobs(exploit_id, target_ip, status, user, created, updated) '
                 "VALUES(?, ?, 'pending', ?, ?, ?)", (eid, target, h.who, now(), now()))
    db.log(h.who, 'exploit', 'пробный прогон эксплойта #%d по %s' % (eid, target), ref='exploit:%d' % eid)
    h.publish('testjobs')
    return {'id': jid}


@route('GET', r'/api/exploits/(\d+)/tests')
def exploit_tests(h, eid):
    return h.app.db.all('SELECT id, target_ip, status, flags, result, user, created, updated FROM testjobs '
                        'WHERE exploit_id=? ORDER BY id DESC LIMIT 50', (int(eid),))


@route('GET', '/farm/testjobs', 'farm')
def farm_testjobs(h):
    db = h.app.db
    rows = db.all("SELECT t.id, t.exploit_id, t.target_ip, e.timeout, e.code FROM testjobs t "
                  "JOIN exploits e ON e.id=t.exploit_id WHERE t.status='pending' ORDER BY t.id LIMIT 20")
    for row in rows:
        row['code_b64'] = base64.b64encode(row.pop('code') or b'').decode()
    return rows


@route('POST', r'/farm/testjobs/(\d+)', 'farm')
def farm_testjob_result(h, jid):
    data = h.body()
    db = h.app.db
    status = str(data.get('status', 'done'))
    if status not in ('running', 'done', 'failed'):
        raise ValueError('статус: running, done или failed')
    db.run('UPDATE testjobs SET status=?, flags=?, result=?, updated=? WHERE id=?',
           (status, int(data.get('flags') or 0), str(data.get('result', ''))[:4000], now(), int(jid)))
    h.publish('testjobs')
    return {'ok': True}
