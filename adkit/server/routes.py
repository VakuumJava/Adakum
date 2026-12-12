"""Маршруты панели: браузер (вход, CSRF), агенты вулнбокса и фермы (Bearer)."""
import json
import os
import re
import time

from . import auth, incident_response, local_health, logic, monitoring, observability, patch_review
from .app import HTTPError, route
from .db import now


# ============================================================ вход и профиль

@route('POST', '/api/login', 'public')
def login(h):
    ip = h.client_ip()
    if h.app.limiter.blocked(ip):
        raise HTTPError(429, 'слишком много попыток, подождите 5 минут')
    data = h.body()
    name = re.sub(r'[^\w .\-]', '', str(data.get('name', '')))[:32].strip()
    if not name:
        raise HTTPError(400, 'введите ник')
    result = auth.login(h.app.db, name, str(data.get('password', '')), ip)
    if not result:
        h.app.limiter.fail(ip)
        time.sleep(0.5)
        raise HTTPError(403, 'неверный пароль команды')
    h.app.limiter.reset(ip)
    token, csrf = result
    secure = '; Secure' if h.app.secure_cookies else ''
    h.app.db.log(name, 'login', '%s вошёл' % name)
    h.send(200, {'name': name, 'csrf': csrf},
           headers={'Set-Cookie': 'adk_session=%s; Path=/; HttpOnly; SameSite=Strict; Max-Age=%d%s'
                    % (token, auth.SESSION_TTL, secure)})


@route('POST', '/api/logout', 'public')
def logout(h):
    auth.logout(h.app.db, h.cookie('adk_session'))
    h.send(200, {'ok': True}, headers={'Set-Cookie': 'adk_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict'})


@route('GET', '/api/me')
def me(h):
    return h.user


@route('POST', '/api/password')
def change_password(h):
    data = h.body()
    db = h.app.db
    if not auth.check_password(str(data.get('old', '')), db.meta('password', '')):
        raise HTTPError(403, 'старый пароль неверен')
    new = str(data.get('new', ''))
    if len(new) < 10:
        raise ValueError('новый пароль — от 10 символов')
    db.set_meta('password', auth.hash_password(new))
    db.run('DELETE FROM sessions WHERE user_id != ?', (h.user['id'],))
    db.log(h.who, 'settings', 'пароль команды изменён, остальные сессии закрыты', level='warn')
    return {'ok': True}


# ============================================================ обзор и поток

@route('GET', '/api/overview')
def overview(h):
    db = h.app.db
    sla = {row['service']: row for row in logic.our_sla(db, 30)}
    health = {row['service']: row for row in db.all('SELECT * FROM health')}
    services = db.all('SELECT id, name, port, kind, owner, status, forcad_task FROM services ORDER BY name')
    for s in services:
        s['sla'] = sla.get(s['forcad_task'] or s['name']) or sla.get(s['name'])
        s['health'] = health.get(s['name'])
        s['findings'] = db.value("SELECT COUNT(*) FROM findings WHERE service_id=? AND status='new' "
                                 "AND severity IN ('critical','high')", (s['id'],), 0)
        s['attacks'] = db.value('SELECT COUNT(*) FROM attacks WHERE service=? AND last_ts > ?',
                                (s['name'], now() - 1800), 0)
        s['patches'] = db.value("SELECT COUNT(*) FROM patches WHERE service_id=? AND status='applied'", (s['id'],), 0)
        s['checklist'] = db.all('SELECT status, COUNT(*) AS n FROM checklist WHERE service_id=? GROUP BY status', (s['id'],))
    return {
        'round': db.game('round') or {},
        'config': db.game('config', {}),
        'services': services,
        'attacks': db.all('SELECT id, service, endpoint, vclasses, summary, severity, count, flags_out, last_ts, status '
                          'FROM attacks ORDER BY last_ts DESC LIMIT 12'),
        'flags': logic.flag_stats(db),
        'agents': db.all('SELECT id, name, kind, last_seen FROM agents WHERE revoked=0 ORDER BY last_seen DESC'),
        'online': db.all('SELECT name, color, last_seen FROM users WHERE last_seen > ? ORDER BY name', (now() - 300,)),
        'activity': db.all('SELECT * FROM activity ORDER BY id DESC LIMIT 40'),
        'settings': logic.settings(db, 'browser'),
        'farm': observability.optional_status(db),
        'now': now(),
    }


@route('GET', '/api/stream')
def stream(h):
    q = h.app.hub.subscribe()
    try:
        h.send_response(200)
        h.send_header('Content-Type', 'text/event-stream; charset=utf-8')
        h.send_header('Cache-Control', 'no-store')
        h.send_header('X-Accel-Buffering', 'no')
        h.send_header('Connection', 'keep-alive')
        h.end_headers()
        h.wfile.write(b'retry: 3000\n\n')
        h.wfile.flush()
        deadline = time.time() + 3600
        while time.time() < deadline and not h.app.stopping.is_set():
            try:
                h.wfile.write(('data: %s\n\n' % q.get(timeout=15)).encode())
            except Exception as exc:
                if type(exc).__name__ != 'Empty':
                    raise
                h.wfile.write(b': ping\n\n')
            h.wfile.flush()
    except OSError:
        pass
    finally:
        h.app.hub.unsubscribe(q)
        h.close_connection = True


@route('GET', '/api/activity')
def activity(h):
    before = int(h.query.get('before') or 1 << 62)
    return h.app.db.all('SELECT * FROM activity WHERE id < ? ORDER BY id DESC LIMIT 200', (before,))


@route('GET', '/api/settings')
def get_settings(h):
    return logic.settings(h.app.db, 'browser')


@route('GET', '/api/monitor/checkers')
def get_checkers(h):
    value = h.app.db.meta('s.checker_ips', '')
    return {'checker_ips': value, 'version': logic.sha(value)}


@route('PATCH', '/api/monitor/checkers')
def save_checkers(h):
    data = h.body()
    if not isinstance(data.get('version'), str):
        raise ValueError('Обновите список чекеров.')
    logic.update_settings(h.app.db, {'checker_ips': data.get('checker_ips')}, h.who, data['version'])
    h.publish('settings')
    return {'ok': True}


@route('PATCH', '/api/settings')
def patch_settings(h):
    changed = logic.update_settings(h.app.db, h.body(), h.who)
    h.publish('settings')
    return {'changed': changed}


@route('GET', '/api/game')
def game(h):
    db = h.app.db
    return {'teams': db.game('teams', []), 'tasks': db.game('tasks', []), 'round': db.game('round') or {},
            'config': db.game('config', {}), 'our_team': db.game('our_team'), 'attack_data': db.game('attack_data')}


@route('GET', '/api/sla')
def sla(h):
    return logic.our_sla(h.app.db, 60)


@route('GET', '/api/sla/report')
def sla_report(h):
    return observability.sla_report(h.app.db, h.query)


@route('GET', '/api/sla/export.csv')
def sla_export(h):
    report = observability.sla_report(h.app.db, h.query)
    h.send(200, observability.sla_csv(report), 'text/csv; charset=utf-8',
           headers={'Content-Disposition': 'attachment; filename="adkit-sla.csv"'})


@route('GET', '/api/diagnostics')
def diagnostics(h):
    incident_response.retire_expired(h.app.db)
    return observability.diagnostics(h.app.db)


@route('GET', '/api/farm')
def farm_status(h):
    return observability.farm_status(h.app.db)


@route('POST', '/agent/scans', 'vulnbox')
def scan_report(h):
    data = h.body()
    service = h.app.db.one('SELECT id FROM services WHERE name=?', (str(data.get('service', '')),))
    if not service:
        raise ValueError('сервис не найден')
    status = data.get('status')
    if status not in ('completed', 'partial', 'error'):
        raise ValueError('неверный статус сканирования')
    report = {'service': str(data['service']), 'status': status, 'ts': now(),
              'findings': max(0, int(data.get('findings') or 0)),
              'error': str(data.get('error', ''))[:300], 'agent_id': h.agent['id']}
    h.app.db.set_game('scan:%d' % service['id'], report)
    h.publish('scans')
    return {'ok': True}


@route('GET', '/api/diagnostics/export.json')
def diagnostic_export(h):
    incident_response.retire_expired(h.app.db)
    h.send(200, observability.diagnostics(h.app.db),
           headers={'Content-Disposition': 'attachment; filename="adkit-diagnostics.json"'})


@route('GET', '/api/journal')
def journal(h):
    return observability.journal(h.app.db, h.query)


# ============================================================ агенты (токены команды)

@route('GET', '/api/agents')
def agents(h):
    return h.app.db.all('SELECT id, name, kind, created, last_seen, revoked FROM agents ORDER BY id DESC')


@route('POST', '/api/agents')
def create_agent(h):
    data = h.body()
    name = str(data.get('name', '')).strip()[:40] or 'agent'
    token = auth.create_agent(h.app.db, name, str(data.get('kind', 'vulnbox')))
    h.app.db.log(h.who, 'agent', 'выдан токен агента %s (%s)' % (name, data.get('kind')), level='warn')
    return {'token': token, 'note': 'Токен показывается один раз. Сохраните его в ~/.adkit.json вулнбокса.'}


@route('DELETE', r'/api/agents/(\d+)')
def revoke_agent(h, aid):
    with h.app.db.write() as con:
        con.execute('UPDATE agents SET revoked=1 WHERE id=?', (int(aid),))
        con.execute('DELETE FROM incident_approvals WHERE incident_id IN '
                    '(SELECT incident_id FROM incident_links WHERE agent_id=?)', (int(aid),))
    incident_response.retire_expired(h.app.db)
    h.app.db.log(h.who, 'agent', 'токен агента #%s отозван' % aid, level='warn')
    return {'ok': True}


# ============================================================ сервисы и чек-лист

@route('GET', '/api/services')
def services(h):
    return h.app.db.all('SELECT * FROM services ORDER BY name')


@route('POST', '/api/services')
def create_service(h):
    data = h.body()
    name = str(data.get('name', '')).strip()[:80]
    if not name:
        raise ValueError('имя сервиса обязательно')
    db = h.app.db
    if db.one('SELECT id FROM services WHERE name=?', (name,)):
        raise ValueError('сервис уже есть')
    sid = logic.service_id(db, name, kind=data.get('kind') or 'web', port=data.get('port') or None,
                           proto=data.get('proto') or 'http', path=data.get('path') or '')
    db.log(h.who, 'service', 'добавлен сервис %s' % name, ref='service:%d' % sid)
    h.publish('services')
    return {'id': sid}


@route('GET', r'/api/services/(\d+)')
def service(h, sid):
    db = h.app.db
    row = db.one('SELECT * FROM services WHERE id=?', (int(sid),))
    if not row:
        raise KeyError('сервис не найден')
    key = row['forcad_task'] or row['name']
    row['checklist'] = db.all('SELECT * FROM checklist WHERE service_id=? ORDER BY id', (row['id'],))
    row['findings'] = db.all('SELECT id, rule, vclass, severity, confidence, file, line, snippet, message, status, assignee, '
                             "autofix, CASE WHEN autofix_diff != '' THEN 1 ELSE 0 END AS has_fix "
                             'FROM findings WHERE service_id=? ORDER BY id', (row['id'],))
    row['patches'] = db.all('SELECT id, title, author, status, suspect, created, updated FROM patches '
                            'WHERE service_id=? ORDER BY id DESC', (row['id'],))
    row['attacks'] = db.all('SELECT id, endpoint, vclasses, summary, severity, count, flags_out, last_ts, status '
                            'FROM attacks WHERE service=? ORDER BY last_ts DESC LIMIT 100', (row['name'],))
    row['notes'] = db.all('SELECT * FROM notes WHERE service_id=? ORDER BY id DESC LIMIT 100', (row['id'],))
    row['sla'] = next((s for s in logic.our_sla(db, 60) if s['service'] in (key, row['name'])), None)
    row['health'] = db.one('SELECT * FROM health WHERE service=?', (row['name'],))
    row['files'] = db.value('SELECT COUNT(*) FROM sources WHERE service_id=?', (row['id'],), 0)
    return row


@route('PATCH', r'/api/services/(\d+)')
def update_service(h, sid):
    data = h.body()
    fields = {k: data[k] for k in ('name', 'port', 'proto', 'kind', 'path', 'lang', 'owner', 'notes', 'status',
                                   'forcad_task', 'compose', 'container') if k in data}
    if not fields:
        raise ValueError('нечего менять')
    db = h.app.db
    if not db.one('SELECT id FROM services WHERE id=?', (int(sid),)):
        raise KeyError('сервис не найден')
    if 'port' in fields:
        fields['port'] = int(fields['port']) if fields['port'] not in ('', None) else None
        if fields['port'] is not None and not 1 <= fields['port'] <= 65535:
            raise ValueError('порт должен быть от 1 до 65535')
    if 'proto' in fields and fields['proto'] not in ('http', 'tcp'):
        raise ValueError('протокол: http или tcp')
    if 'name' in fields:
        fields['name'] = str(fields['name']).strip()[:80]
        if not fields['name']:
            raise ValueError('имя сервиса обязательно')
        if db.one('SELECT id FROM services WHERE name=? AND id != ?', (fields['name'], int(sid))):
            raise ValueError('сервис с таким именем уже есть')
    for key in ('path', 'owner', 'forcad_task', 'container', 'compose'):
        if key in fields:
            fields[key] = str(fields[key]).strip()[:500]
    with db.write() as con:
        old = db.one('SELECT name,port,proto,path,container FROM services WHERE id=?', (int(sid),))
        if not old:
            raise KeyError('сервис не найден')
        if any(k in fields and fields[k] != value for k, value in old.items()):
            local_health.clear(con, int(sid), old['name'])
        con.execute('UPDATE services SET %s, updated=? WHERE id=?' % ', '.join('%s=?' % k for k in fields),
                    list(fields.values()) + [now(), int(sid)])
        if 'kind' in fields:
            db.ensure_checklist(int(sid), fields['kind'], con)
    db.log(h.who, 'service', 'сервис #%s: %s' % (sid, ', '.join('%s=%s' % (k, str(v)[:40]) for k, v in fields.items())),
           ref='service:%s' % sid)
    h.publish('services')
    return {'ok': True}


@route('DELETE', r'/api/services/(\d+)')
def delete_service(h, sid):
    db = h.app.db
    incident_response.retire_expired(db)
    with db.write() as con:
        if patch_review.unfinished(db, int(sid)):
            raise HTTPError(409, 'Завершите применение или восстановление патча перед удалением сервиса.')
        name = db.value('SELECT name FROM services WHERE id=?', (int(sid),))
        if name:
            local_health.clear(con, int(sid), name)
        for table in ('checklist', 'findings', 'sources', 'notes', 'patches'):
            con.execute('DELETE FROM %s WHERE service_id=?' % table, (int(sid),))
        con.execute('DELETE FROM services WHERE id=?', (int(sid),))
    db.log(h.who, 'service', 'сервис #%s удалён' % sid, level='warn')
    h.publish('services')
    return {'ok': True}


@route('PATCH', r'/api/checklist/(\d+)')
def update_checklist(h, cid):
    data = h.body()
    status = data.get('status')
    if status and status not in ('todo', 'checking', 'clean', 'vuln', 'patched', 'exploited'):
        raise ValueError('неизвестный статус')
    db = h.app.db
    item = db.one('SELECT * FROM checklist WHERE id=?', (int(cid),))
    if not item:
        raise KeyError('пункт не найден')
    db.run('UPDATE checklist SET status=?, note=?, user=?, updated=? WHERE id=?',
           (status or item['status'], str(data.get('note', item['note']))[:2000], h.who, now(), int(cid)))
    if status and status != item['status']:
        name = db.value('SELECT name FROM services WHERE id=?', (item['service_id'],), '')
        db.log(h.who, 'checklist', '%s · %s → %s' % (name, item['item'], status), ref='service:%d' % item['service_id'])
    h.publish('checklist', {'service_id': item['service_id']})
    return {'ok': True}


@route('POST', '/api/checklist')
def add_checklist(h):
    data = h.body()
    sid, item = int(data.get('service_id') or 0), str(data.get('item', '')).strip()[:120]
    if not sid or not item:
        raise ValueError('нужны service_id и item')
    h.app.db.run('INSERT OR IGNORE INTO checklist(service_id, item, vclass, status, user, updated) VALUES(?, ?, ?, ?, ?, ?)',
                 (sid, item, str(data.get('vclass', 'misc'))[:20], 'todo', h.who, now()))
    h.publish('checklist', {'service_id': sid})
    return {'ok': True}


@route('POST', '/api/notes')
def add_note(h):
    data = h.body()
    text = str(data.get('text', '')).strip()[:5000]
    if not text:
        raise ValueError('пустая заметка')
    sid = int(data.get('service_id') or 0) or None
    h.app.db.run('INSERT INTO notes(ts, user, service_id, text) VALUES(?, ?, ?, ?)', (now(), h.who, sid, text))
    h.app.db.log(h.who, 'note', text[:200], ref='service:%d' % sid if sid else '')
    h.publish('notes', {'service_id': sid})
    return {'ok': True}


@route('GET', '/api/notes')
def notes(h):
    return h.app.db.all('SELECT n.*, s.name AS service FROM notes n LEFT JOIN services s ON s.id=n.service_id '
                        'ORDER BY n.id DESC LIMIT 300')


# ---------------------------------------------------------- командный чат

@route('GET', '/api/chat')
def chat(h):
    """Сообщения по возрастанию id. before — отдать более старые (для прокрутки вверх)."""
    before = int(h.query.get('before') or 0)
    if before:
        rows = h.app.db.all('SELECT id, ts, user, color, text FROM messages WHERE id < ? ORDER BY id DESC LIMIT 50',
                            (before,))
    else:
        rows = h.app.db.all('SELECT id, ts, user, color, text FROM messages ORDER BY id DESC LIMIT 50')
    rows.reverse()
    return rows


@route('POST', '/api/chat')
def chat_send(h):
    text = str(h.body().get('text', '')).strip()[:4000]
    if not text:
        raise ValueError('пустое сообщение')
    jid = h.app.db.run('INSERT INTO messages(ts, user, color, text) VALUES(?, ?, ?, ?)',
                       (now(), h.who, h.user['color'] if h.user else '#7d8da3', text))
    h.publish('chat', {'id': jid})
    return {'id': jid}


# ============================================================ находки

@route('GET', '/api/findings')
def findings(h):
    sql = ('SELECT f.id, f.service_id, s.name AS service, f.source, f.rule, f.vclass, f.severity, f.confidence, f.file, '
           'f.line, f.snippet, f.message, f.fix, f.status, f.assignee, f.note, f.autofix, '
           "CASE WHEN f.autofix_diff != '' THEN 1 ELSE 0 END AS has_fix, f.created FROM findings f "
           'JOIN services s ON s.id=f.service_id WHERE 1=1')
    args = []
    for key, column in (('service', 's.name'), ('status', 'f.status'), ('vclass', 'f.vclass'), ('severity', 'f.severity')):
        if h.query.get(key):
            sql += ' AND %s=?' % column
            args.append(h.query[key])
    sql += (" ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
            "WHEN 'low' THEN 3 ELSE 4 END, s.name, f.file, f.line LIMIT 3000")
    return h.app.db.all(sql, args)


@route('GET', r'/api/findings/(\d+)')
def finding(h, fid):
    db = h.app.db
    row = db.one('SELECT f.*, s.name AS service FROM findings f JOIN services s ON s.id=f.service_id WHERE f.id=?', (int(fid),))
    if not row:
        raise KeyError('находка не найдена')
    src = db.one('SELECT content FROM sources WHERE service_id=? AND path=?', (row['service_id'], row['file']))
    if src:
        lines = src['content'].splitlines()
        start = max(0, row['line'] - 15)
        row['context'] = {'start': start + 1, 'lines': lines[start:row['line'] + 15]}
    return row


@route('PATCH', r'/api/findings/(\d+)')
def update_finding(h, fid):
    data = h.body()
    status = data.get('status')
    if status and status not in ('new', 'confirmed', 'false_positive', 'patched', 'wontfix'):
        raise ValueError('неизвестный статус')
    db = h.app.db
    row = db.one('SELECT * FROM findings WHERE id=?', (int(fid),))
    if not row:
        raise KeyError('находка не найдена')
    db.run('UPDATE findings SET status=?, assignee=?, note=?, updated=? WHERE id=?',
           (status or row['status'], str(data.get('assignee', row['assignee']))[:40],
            str(data.get('note', row['note']))[:2000], now(), int(fid)))
    if status and status != row['status']:
        db.log(h.who, 'finding', 'находка #%s (%s %s:%s) → %s' % (fid, row['rule'], row['file'], row['line'], status),
               ref='finding:%s' % fid)
    h.publish('findings')
    return {'ok': True}


@route('POST', r'/api/findings/(\d+)/patch')
def finding_patch(h, fid):
    db = h.app.db
    row = db.one('SELECT * FROM findings WHERE id=?', (int(fid),))
    if not row or not row['autofix_diff']:
        raise ValueError('для этой находки нет автоисправления')
    pid = logic.create_patch(db, row['service_id'], 'Автоисправление %s (%s:%s)' % (row['rule'], row['file'], row['line']),
                             row['autofix_diff'], h.who, row['id'])
    h.publish('patches')
    return {'id': pid}


@route('POST', r'/api/services/(\d+)/autofix')
def service_autofix(h, sid):
    pid, applied = logic.bulk_autofix(h.app.db, int(sid), h.who)
    h.app.db.log(h.who, 'patch', 'собран патч #%d из %d автоисправлений' % (pid, applied), ref='patch:%d' % pid)
    h.publish('patches')
    return {'id': pid, 'applied': applied}


# ============================================================ исходники и патчи

@route('GET', '/api/sources')
def sources(h):
    return h.app.db.all('SELECT path, sha, LENGTH(content) AS size, updated FROM sources WHERE service_id=? ORDER BY path',
                        (int(h.query.get('service') or 0),))


@route('GET', '/api/sources/file')
def source_file(h):
    sid = int(h.query.get('service') or 0)
    db = h.app.db
    row = db.one('SELECT path, content, sha FROM sources WHERE service_id=? AND path=?', (sid, h.query.get('path', '')))
    if not row:
        raise KeyError('файл не найден')
    row['findings'] = db.all('SELECT id, line, rule, severity, message FROM findings WHERE service_id=? AND file=?',
                             (sid, row['path']))
    return row


@route('POST', '/api/sources/edit')
def source_edit(h):
    data = h.body()
    db = h.app.db
    sid, path = int(data.get('service_id') or 0), str(data.get('path', ''))
    row = db.one('SELECT content FROM sources WHERE service_id=? AND path=?', (sid, path))
    if not row:
        raise KeyError('файл не найден')
    diff = logic.make_diff(path, row['content'], str(data.get('content', '')))
    if not diff:
        raise ValueError('изменений нет')
    pid = logic.create_patch(db, sid, str(data.get('title') or 'Правка %s' % path), diff, h.who)
    h.publish('patches')
    return {'id': pid, 'diff': diff}


@route('GET', '/api/patches')
def patches(h):
    db = h.app.db
    incident_response.retire_expired(db)
    rows = db.all('SELECT p.id, p.service_id, s.name AS service, p.finding_id, p.title, p.author, p.status, '
                  'p.suspect, p.created, p.updated, p.applied_at, p.applied_round, s.forcad_task '
                  'FROM patches p JOIN services s ON s.id=p.service_id ORDER BY p.id DESC LIMIT 500')
    current = (db.game('round') or {}).get('round') or 0
    armed = {row['patch_id']: row['expires'] for row in db.all(
        'SELECT patch_id,expires FROM incident_approvals WHERE expires>?', (now(),))}
    for row in rows:
        row['watch'] = patch_review.watch(db, row, current)
        row['armed_until'] = armed.get(row['id'])
    if getattr(h, 'query', {}).get('with_policy') == '1':
        return {'patches': rows, 'auto_revert': db.meta('s.auto_revert', '0') == '1'}
    return rows


@route('GET', r'/api/patches/(\d+)')
def patch_one(h, pid):
    db = h.app.db
    incident_response.retire_expired(db)
    row = patch_review.review(db, int(pid))
    row['response'] = incident_response.choices(db, row)
    row['watch'] = patch_review.watch(db, row, (db.game('round') or {}).get('round') or 0)
    row['auto_revert'] = db.meta('s.auto_revert', '0') == '1'
    return row


@route('POST', '/api/patches')
def patch_create(h):
    data = h.body()
    sid = int(data.get('service_id') or 0)
    if not h.app.db.one('SELECT id FROM services WHERE id=?', (sid,)):
        raise KeyError('сервис не найден')
    pid = logic.create_patch(h.app.db, sid, str(data.get('title') or 'Ручной патч'), str(data.get('diff', '')), h.who)
    h.publish('patches')
    return {'id': pid}


@route('POST', r'/api/patches/(\d+)/(approve|revert|discard|arm|disarm)')
def patch_action(h, pid, action):
    db = h.app.db
    if action == 'approve':
        data = h.body()
        review_id = data.get('review_id')
        if os.environ.get('ADKIT_REQUIRE_PATCH_REVIEW') == '1' and not review_id:
            raise ValueError('Откройте карточку патча и подтвердите проверку изменений.')
        logic.approve_patch(db, int(pid), h.who, review_id, data.get('replace_approval'))
    elif action == 'revert':
        logic.request_revert(db, int(pid), h.who, h.body().get('target_id'))
    elif action == 'arm':
        incident_response.arm(db, int(pid), h.who, h.body())
    elif action == 'disarm':
        incident_response.cancel(db, int(pid), h.who, h.body().get('approval_id'))
    else:
        with db.write() as con:
            changed = con.execute("UPDATE patches SET status='discarded', updated=? WHERE id=? AND "
                                  "(status IN ('draft','reverted') OR (status='failed' AND applied_at IS NULL))",
                                  (now(), int(pid)))
            if not changed.rowcount:
                raise ValueError('Патч в этом состоянии нельзя отбросить.')
            con.execute('DELETE FROM incident_approvals WHERE patch_id=?', (int(pid),))
            db.log(h.who, 'patch', 'патч #%s отброшен' % pid, ref='patch:%s' % pid, con=con)
    h.publish('patches')
    return {'ok': True}


# ============================================================ атаки на нас

@route('GET', '/api/attacks')
def attacks(h):
    sql = ('SELECT id, signature, service, endpoint, vclasses, rules, summary, severity, first_ts, last_ts, count, '
           'flags_out, status, note FROM attacks WHERE 1=1')
    args = []
    if h.query.get('service'):
        sql += ' AND service=?'
        args.append(h.query['service'])
    rows = h.app.db.all(sql + ' ORDER BY last_ts DESC LIMIT 1000', args)
    if h.query.get('with_monitor') == '1':
        return {'items': rows, 'monitor': monitoring.summary(h.app.db)}
    return rows


@route('GET', r'/api/attacks/(\d+)')
def attack(h, aid):
    incident_response.retire_expired(h.app.db)
    row = h.app.db.one('SELECT * FROM attacks WHERE id=?', (int(aid),))
    if not row:
        raise KeyError('атака не найдена')
    row['sample'] = json.loads(row['sample'] or '{}')
    row['sources'] = json.loads(row['sources'] or '{}')
    row['incident'] = incident_response.details(h.app.db, int(aid))
    return row


@route('PATCH', r'/api/attacks/(\d+)')
def update_attack(h, aid):
    data = h.body()
    status = data.get('status')
    if status and status not in ('new', 'known', 'patched', 'ignored'):
        raise ValueError('неизвестный статус')
    db = h.app.db
    row = db.one('SELECT status, note, summary FROM attacks WHERE id=?', (int(aid),))
    if not row:
        raise KeyError('атака не найдена')
    with db.write() as con:
        con.execute('UPDATE attacks SET status=?, note=? WHERE id=?',
                    (status or row['status'], str(data.get('note', row['note']))[:2000], int(aid)))
        if status in ('patched', 'ignored'):
            incident_response.invalidate(db, con, h.who, 'Событие #%s закрыто.' % aid, int(aid))
    if status and status != row['status']:
        db.log(h.who, 'attack', 'атака «%s» → %s' % (row['summary'][:100], status), ref='attack:%s' % aid)
    h.publish('attacks')
    return {'ok': True}


# ============================================================ агенты: вулнбокс

@route('POST', '/agent/hello', 'agent')
def agent_hello(h):
    h.app.db.run('UPDATE agents SET info=? WHERE id=?', (json.dumps(h.body())[:4000], h.agent['id']))
    h.publish('agents')
    return {'ok': True, 'name': h.agent['name'], 'kind': h.agent['kind'], 'time': now()}


@route('POST', '/agent/services', 'vulnbox')
def agent_services(h):
    data = h.body()
    created = logic.upsert_services(h.app.db, data.get('services') or [], h.agent['name'])
    h.publish('services')
    return {'created': created}


@route('POST', '/agent/findings', 'vulnbox')
def agent_findings(h):
    data = h.body()
    service = str(data.get('service', '')).strip()
    if not service:
        raise ValueError('нужно service')
    if not h.app.db.one('SELECT id FROM services WHERE name=?', (service,)):
        logic.upsert_services(h.app.db, [{'name': service}], h.agent['name'])
    result = logic.upsert_findings(h.app.db, service, data.get('findings') or [], str(data.get('source', 'scan')),
                                   h.agent['name'])
    h.publish('findings')
    return result


@route('POST', '/agent/sources', 'vulnbox')
def agent_sources(h):
    data = h.body()
    service = str(data.get('service', '')).strip()
    if not service:
        raise ValueError('нужно service')
    if not h.app.db.one('SELECT id FROM services WHERE name=?', (service,)):
        logic.upsert_services(h.app.db, [{'name': service}], h.agent['name'])
    sid = logic.store_sources(h.app.db, service, data.get('files') or [], bool(data.get('replace', True)))
    h.publish('sources', {'service_id': sid})
    return {'service_id': sid}


@route('POST', '/agent/health', 'vulnbox')
def agent_health(h):
    result = local_health.record(h.app.db, h.agent, h.body())
    if result['accepted']:
        h.publish('health')
    return result


@route('POST', '/agent/monitor', 'vulnbox')
def agent_monitor(h):
    result = monitoring.heartbeat(h.app.db, h.agent, h.body())
    if result['changed']:
        h.publish('monitor')
    return result


@route('POST', '/agent/attacks', 'vulnbox')
def agent_attacks(h):
    data = h.body()
    result = logic.upsert_attacks(h.app.db, data.get('events'), h.agent['name'], agent_id=h.agent['id'],
                                  batch=data.get('batch'), live=data.get('live', False))
    if result['accepted']:
        h.publish('attacks')
        h.publish('overview')
    if result['triggered']:
        h.publish('patches')
    return result


@route('GET', '/agent/services-list', 'vulnbox')
def agent_services_list(h):
    rows = h.app.db.all('SELECT id,created,name,port,proto,kind,path,container FROM services ORDER BY name')
    return [dict({key: row[key] for key in ('name', 'port', 'proto', 'kind', 'path')},
                 revision=local_health.revision(row)) for row in rows]


@route('GET', '/agent/tasks', 'vulnbox')
def agent_tasks(h):
    incident_response.retire_expired(h.app.db)
    query = getattr(h, 'query', {})
    resume = query.get('resume') == '1'
    jobs = patch_review.jobs(h.app.db, h.agent['id'], resume)
    # A terminal POST may have committed even if all replies were lost. Include
    # only requested confirmations for this agent, outside the 20-job limit.
    if resume and query.get('receipts'):
        receipts = query['receipts'].split(',')
        if len(receipts) > 50 or not all(re.fullmatch('[0-9a-f]{32}', value) for value in receipts):
            raise ValueError('неверный список подтверждений')
        jobs += h.app.db.all(
            "SELECT j.delivery,t.status,1 AS acknowledged,j.claim='' AS unclaimed "
            "FROM patch_jobs j JOIN tasks t ON t.id=j.task_id "
            "WHERE t.target='vulnbox' AND t.agent_id=? AND t.status IN ('done','failed') "
            "AND (j.claim<>'' OR (t.status='failed' AND EXISTS "
            "(SELECT 1 FROM incident_jobs i WHERE i.task_id=t.id))) "
            "AND j.delivery IN (%s)" % ','.join('?' for _ in receipts), (h.agent['id'], *receipts))
    return jobs


@route('POST', r'/agent/tasks/(\d+)', 'vulnbox')
def agent_task_result(h, tid):
    data = h.body()
    status = str(data.get('status', 'failed'))
    if status not in ('running', 'done', 'failed'):
        raise ValueError('статус: running, done или failed')
    try:
        logic.task_result(h.app.db, h.agent, int(tid), status, str(data.get('result', '')),
                          data.get('claim', ''), data.get('delivery'), data.get('finished_at'),
                          data.get('needs_recovery', False))
    except logic.TaskConflict as exc:
        raise HTTPError(409, str(exc)) from exc
    h.publish('patches')
    return {'ok': True, 'server_time': now()}


@route('POST', '/agent/game', 'agent')
def agent_game(h):
    result = logic.apply_game(h.app.db, h.body(), source=h.agent['kind'])
    if result.get('ignored'):
        return result
    h.publish('game')
    h.publish('overview')
    return result
