"""Предметная логика панели: игра и SLA, находки, патчи, атаки, ферма, задачи агентов."""
import difflib
import hashlib
import ipaddress
import json
import time

from .db import now

SETTINGS = {
    # ключ: (значение по умолчанию, видно ли браузеру, отдаётся ли ферме)
    'forcad_url': ('', True, True),
    'team_token': ('', False, True),
    'our_ip': ('', True, True),
    'our_name': ('', True, True),
    'flag_regex': (r'[A-Z0-9]{31}=', True, True),
    'allowed_cidrs': ('10.0.0.0/8', True, True),
    'round_time': ('60', True, True),
    'flag_lifetime': ('5', True, True),
    'submit_mode': ('forcad', True, True),
    'submit_url': ('', True, True),
    'submit_addr': ('', True, True),
    'submit_command': ('', True, True),
    'checker_ips': ('', True, True),
    'skip_npc': ('1', True, True),
    'skip_down': ('1', True, True),
    'farm_workers': ('32', True, True),
    'farm_timeout': ('30', True, True),
    'server_poll': ('0', True, False),
    'auto_revert': ('0', True, False),
}
SEVERITY = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1}
STATUS_NAMES = {101: 'UP', 102: 'CORRUPT', 103: 'MUMBLE', 104: 'DOWN', 110: 'CHECK_FAILED'}


def settings(db, scope='browser'):
    out = {}
    for key, (default, browser, farm) in SETTINGS.items():
        if scope == 'browser' and not browser:
            out[key] = '••••' if db.meta('s.' + key) else ''
            continue
        if scope == 'farm' and not farm:
            continue
        out[key] = db.meta('s.' + key, default)
    return out


def update_settings(db, values, user):
    changed = []
    for key, value in values.items():
        if key not in SETTINGS or not isinstance(value, (str, int, float)):
            continue
        value = str(value).strip()
        if key == 'team_token' and value in ('', '••••'):
            continue
        if key == 'allowed_cidrs':
            for part in value.replace(',', ' ').split():
                ipaddress.ip_network(part, strict=False)
        if key == 'flag_regex':
            import re
            re.compile(value)
        db.set_meta('s.' + key, value[:2000])
        changed.append(key)
    if changed:
        db.log(user, 'settings', 'изменены настройки: ' + ', '.join(changed))
    return changed


def allowed(db, ip):
    """Цель фермы только из игровых подсетей настроек."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    cidrs = settings(db, 'farm')['allowed_cidrs'].replace(',', ' ').split()
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cidrs)


# ------------------------------------------------------------------ игра и SLA

def apply_game(db, payload, source='farm'):
    """Состояние игры от фермы или собственного опроса: команды, сервисы, раунд, статусы."""
    board = payload.get('scoreboard') or {}
    teams = payload.get('teams') or board.get('teams') or []
    tasks = payload.get('tasks') or board.get('tasks') or []
    state = board.get('state') or {}
    config = board.get('config') or payload.get('config') or {}
    task_names = {str(t.get('id')): t.get('name', '') for t in tasks if isinstance(t, dict)}
    our_ip = settings(db, 'farm')['our_ip']
    our_name = settings(db, 'farm')['our_name']
    our = None
    for team in teams:
        if not isinstance(team, dict):
            continue
        if (our_ip and team.get('ip') == our_ip) or (our_name and team.get('name') == our_name):
            our = team
    statuses = {}
    for item in state.get('team_tasks') or []:
        statuses.setdefault(str(item.get('team_id')), {})[task_names.get(str(item.get('task_id')), str(item.get('task_id')))] = {
            'status': item.get('status'), 'message': item.get('message') or item.get('public_message') or '', 'stolen': item.get('stolen'),
            'lost': item.get('lost'), 'score': item.get('score'), 'checks': item.get('checks'),
            'checks_passed': item.get('checks_passed')}
    round_no = int(state.get('round') or payload.get('round') or 0)
    alerts = []
    with db.write() as con:
        db.set_game('teams', [{'id': t.get('id'), 'name': t.get('name'), 'ip': t.get('ip'),
                               'kind': t.get('kind', 'player'), 'active': t.get('active', True),
                               'tasks': statuses.get(str(t.get('id')), {})} for t in teams if isinstance(t, dict)], con)
        db.set_game('tasks', [t.get('name') for t in tasks if isinstance(t, dict)], con)
        if config:
            db.set_game('config', config, con)
            if config.get('round_time'):
                con.execute("INSERT INTO meta(key, value) VALUES('s.round_time', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(config['round_time']),))
            if config.get('flag_lifetime'):
                con.execute("INSERT INTO meta(key, value) VALUES('s.flag_lifetime', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(config['flag_lifetime']),))
        if round_no:
            previous_round = db.game('round') or {}
            progressed_at = (previous_round.get('progressed_at') or now()) if previous_round.get('round') == round_no else now()
            db.set_game('round', {'round': round_no, 'round_start': state.get('round_start') or payload.get('round_start'),
                                  'seen': now(), 'progressed_at': progressed_at, 'source': source}, con)
        if 'attack_data_summary' in payload:
            db.set_game('attack_data', payload['attack_data_summary'], con)
        if our and round_no:
            db.set_game('our_team', {'id': our.get('id'), 'name': our.get('name'), 'ip': our.get('ip')}, con)
            for service, info in statuses.get(str(our.get('id')), {}).items():
                prev = con.execute('SELECT status FROM sla WHERE service=? AND source=? ORDER BY round DESC LIMIT 1',
                                   (service, 'forcad')).fetchone()
                con.execute('INSERT INTO sla(round, service, status, message, source, ts) VALUES(?, ?, ?, ?, ?, ?) '
                            'ON CONFLICT(round, service, source) DO UPDATE SET status=excluded.status, message=excluded.message',
                            (round_no, service, info['status'], info['message'], 'forcad', now()))
                if prev is not None and prev[0] != info['status']:
                    level = 'ok' if info['status'] == 101 else 'alert'
                    text = 'SLA %s: %s → %s %s' % (service, STATUS_NAMES.get(prev[0], prev[0]),
                                                   STATUS_NAMES.get(info['status'], info['status']), info['message'])
                    db.log('', 'sla', text, ref='service:' + service, level=level, con=con)
                    alerts.append((service, prev[0], info['status']))
    for service, old, new in alerts:
        if old == 101 and new != 101:
            _suspect_patches(db, service, round_no, new)
    return {'round': round_no, 'our_team': bool(our), 'alerts': len(alerts)}


def _suspect_patches(db, service, round_no, status):
    """Сервис упал после недавнего патча: пометить патч и, если включено, откатить."""
    row = db.one('SELECT p.id, p.title FROM patches p JOIN services s ON s.id=p.service_id '
                 "WHERE p.status='applied' AND (s.forcad_task=? OR s.name=?) AND p.applied_at > ? "
                 'ORDER BY p.applied_at DESC LIMIT 1', (service, service, now() - 3 * 600))
    if not row:
        return
    note = 'после патча сервис стал %s (раунд %d)' % (STATUS_NAMES.get(status, status), round_no)
    db.run('UPDATE patches SET suspect=?, updated=? WHERE id=?', (note, now(), row['id']))
    db.log('', 'patch', 'Патч #%d «%s» под подозрением: %s' % (row['id'], row['title'], note),
           ref='patch:%d' % row['id'], level='alert')
    if settings(db, 'browser')['auto_revert'] == '1':
        request_revert(db, row['id'], 'автооткат')


def our_sla(db, limit=60):
    out = []
    # A global LIMIT silently starved histories when there were >20 services.
    for service in db.all("SELECT DISTINCT service FROM sla WHERE source='forcad' ORDER BY service"):
        name = service['service']
        items = db.all('SELECT round, status, message FROM sla WHERE source=? AND service=? ORDER BY round DESC LIMIT ?',
                       ('forcad', name, limit))
        up = sum(1 for i in items if i['status'] == 101)
        out.append({'service': name, 'current': items[0]['status'], 'message': items[0]['message'],
                    'sla': round(100.0 * up / len(items), 1) if items else None,
                    'history': [{'round': i['round'], 'status': i['status'], 'message': i['message']} for i in reversed(items)]})
    return out


# ------------------------------------------------------------------ сервисы и находки

def service_id(db, name, con=None, create=True, **fields):
    row = (con or db.con()).execute('SELECT id FROM services WHERE name=?', (name,)).fetchone()
    if row:
        return row[0]
    if not create:
        return None
    if con is None:
        with db.write() as c:
            return service_id(db, name, c, create, **fields)
    kind = fields.get('kind') or 'web'
    sid = con.execute('INSERT INTO services(name, port, proto, kind, path, lang, compose, container, forcad_task, created, updated) '
                      'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                      (name, fields.get('port'), fields.get('proto', 'http'), kind, fields.get('path', ''),
                       fields.get('lang', ''), fields.get('compose', ''), fields.get('container', ''),
                       fields.get('forcad_task', name), now(), now())).lastrowid
    db.ensure_checklist(sid, kind, con)
    return sid


def upsert_services(db, items, user):
    created = []
    with db.write() as con:
        for item in items:
            name = str(item.get('name') or '').strip()[:80]
            if not name:
                continue
            existing = con.execute('SELECT id FROM services WHERE name=?', (name,)).fetchone()
            if existing:
                fields = {k: item[k] for k in ('port', 'proto', 'path', 'lang', 'compose', 'container') if item.get(k)}
                if fields:
                    con.execute('UPDATE services SET %s, updated=? WHERE id=?' % ', '.join('%s=?' % k for k in fields),
                                list(fields.values()) + [now(), existing[0]])
            else:
                service_id(db, name, con, True, **{k: item.get(k) for k in
                                                   ('port', 'proto', 'kind', 'path', 'lang', 'compose', 'container') if item.get(k)})
                created.append(name)
        if created:
            db.log(user, 'service', 'новые сервисы: ' + ', '.join(created), con=con)
    return created


def upsert_findings(db, service, items, source, user):
    sid = service_id(db, service)
    new = 0
    stamp = now()
    with db.write() as con:
        for f in items:
            fp = str(f.get('fingerprint') or hashlib.sha1(json.dumps(f, sort_keys=True).encode()).hexdigest())
            row = con.execute('SELECT id FROM findings WHERE service_id=? AND fingerprint=?', (sid, fp)).fetchone()
            values = (f.get('rule', ''), f.get('vclass', 'misc'), f.get('severity', 'medium'),
                      f.get('confidence', 'medium'), f.get('file', ''), int(f.get('line') or 0),
                      str(f.get('snippet', ''))[:400], str(f.get('message', ''))[:1000], str(f.get('fix', ''))[:1000],
                      f.get('autofix') or '', (f.get('autofix_diff') or '')[:200000])
            if row:
                con.execute('UPDATE findings SET rule=?, vclass=?, severity=?, confidence=?, file=?, line=?, snippet=?, '
                            'message=?, fix=?, autofix=?, autofix_diff=?, seen=?, source=? WHERE id=?',
                            values + (stamp, str(f.get('source') or source), row[0]))
            else:
                con.execute('INSERT INTO findings(service_id, fingerprint, source, rule, vclass, severity, confidence, file, '
                            'line, snippet, message, fix, autofix, autofix_diff, created, updated, seen) '
                            'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                            (sid, fp, str(f.get('source') or source)) + values + (stamp, stamp, stamp))
                new += 1
        if new:
            crit = sum(1 for f in items if f.get('severity') in ('critical', 'high'))
            db.log(user, 'finding', '%s: %d новых находок (%s), высоких: %d' % (service, new, source, crit),
                   ref='service:%d' % sid, con=con)
    return {'service_id': sid, 'new': new, 'total': len(items)}


# ------------------------------------------------------------------ исходники и патчи

def sha(text):
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


def store_sources(db, service, files, replace):
    sid = service_id(db, service)
    with db.write() as con:
        if replace:
            con.execute('DELETE FROM sources WHERE service_id=?', (sid,))
        for item in files[:5000]:
            path, content = str(item.get('path', ''))[:500], str(item.get('content', ''))
            if not path or len(content) > 1024 * 1024:
                continue
            con.execute('INSERT INTO sources(service_id, path, content, sha, updated) VALUES(?, ?, ?, ?, ?) '
                        'ON CONFLICT(service_id, path) DO UPDATE SET content=excluded.content, sha=excluded.sha, updated=excluded.updated',
                        (sid, path, content, sha(content), now()))
    return sid


def make_diff(path, before, after):
    from ..common.diffs import unified
    return unified(path, before, after)


def diff_files(diff):
    from ..common.diffs import parse
    return [change['path'] for change in parse(diff)]


def _added_line(diff):
    """Единственная добавленная строка из однострочного автоисправления (без ведущего +)."""
    for line in diff.splitlines():
        if line.startswith('+') and not line.startswith('+++'):
            return line[1:]
    return None


def bulk_autofix(db, service_id_, author):
    """Merge complete validated edits against the same saved source snapshot."""
    from ..common import diffs
    rows = db.all("SELECT file, autofix_diff FROM findings WHERE service_id=? AND autofix_diff != '' "
                  "AND status IN ('new','confirmed') ORDER BY file, line, id", (service_id_,))
    originals, edits, applied = {}, {}, 0
    for row in rows:
        path = row['file']
        if path not in originals:
            src = db.one('SELECT content FROM sources WHERE service_id=? AND path=?', (service_id_, path))
            if not src:
                raise ValueError('нет сохранённого исходника: ' + path)
            originals[path] = src['content']
        changes = diffs.parse(row['autofix_diff'])
        if len(changes) != 1 or changes[0]['path'] != path:
            raise ValueError('автоисправление затрагивает неожиданный файл')
        original = originals[path]
        fixed = diffs.apply(changes[0], original)
        if fixed is None:
            raise ValueError('массовое автоисправление не удаляет файлы')
        old_lines, new_lines = original.splitlines(True), fixed.splitlines(True)
        operations = [tuple((i, j, tuple(new_lines[a:b])))
                      for tag, i, j, a, b in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes()
                      if tag != 'equal']
        existing = edits.setdefault(path, [])
        for operation in operations:
            if operation in existing:
                continue
            i, j, _ = operation
            for left, right, _ in existing:
                overlap = max(i, left) < min(j, right)
                insertion_conflict = ((i == j == left == right) or
                                      (i == j and left < i < right) or (left == right and i < left < j))
                if overlap or insertion_conflict:
                    raise ValueError('конфликт автоисправлений: ' + path)
            existing.append(operation)
        applied += bool(operations)
    parts = []
    for path, operations in sorted(edits.items()):
        lines = originals[path].splitlines(True)
        for start, end, replacement in sorted(operations, reverse=True):
            lines[start:end] = replacement
        diff = make_diff(path, originals[path], ''.join(lines))
        if diff:
            parts.append(diff)
    if not parts:
        raise ValueError('нет автоисправимых находок с сохранённым исходником')
    pid = create_patch(db, service_id_, 'Автоисправления (%d) находок сервиса' % applied, ''.join(parts), author)
    return pid, applied


def create_patch(db, service_id_, title, diff, author, finding_id=None):
    from ..common import diffs
    files = []
    for change in diffs.parse(diff):
        path = change['path']
        row = db.one('SELECT sha, content FROM sources WHERE service_id=? AND path=?', (service_id_, path))
        if change['old'] and not row:
            raise ValueError('сначала отправьте актуальный исходник: ' + path)
        before = row['content'] if row else None
        after = diffs.apply(change, before)
        diffs.validate(path, after)
        files.append({'path': path, 'sha_before': row['sha'] if row else '', 'exists_before': before is not None})
    pid = db.run('INSERT INTO patches(service_id, finding_id, title, author, diff, files, status, created, updated) '
                 'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)',
                 (service_id_, finding_id, title[:200], author, diff, json.dumps(files), 'draft', now(), now()))
    db.log(author, 'patch', 'Черновик патча #%d: %s' % (pid, title), ref='patch:%d' % pid)
    return pid


def approve_patch(db, pid, user):
    patch = db.one('SELECT p.*, s.name AS service, s.path AS service_path, s.compose, s.container FROM patches p '
                   'JOIN services s ON s.id=p.service_id WHERE p.id=?', (pid,))
    if not patch:
        raise KeyError('патч не найден')
    if patch['status'] not in ('draft', 'failed', 'reverted'):
        raise ValueError('патч уже %s' % patch['status'])
    payload = {'patch_id': pid, 'service': patch['service'], 'path': patch['service_path'], 'diff': patch['diff'],
               'files': json.loads(patch['files'] or '[]'), 'compose': patch['compose'], 'container': patch['container']}
    with db.write() as con:
        con.execute("UPDATE patches SET status='approved', updated=? WHERE id=?", (now(), pid))
        con.execute("INSERT INTO tasks(target, kind, payload, status, created, updated) VALUES('vulnbox', 'apply_patch', ?, 'pending', ?, ?)",
                    (json.dumps(payload), now(), now()))
        db.log(user, 'patch', 'Патч #%d одобрен и отправлен на вулнбокс' % pid, ref='patch:%d' % pid, con=con)


def request_revert(db, pid, user):
    patch = db.one('SELECT p.*, s.name AS service, s.path AS service_path, s.compose, s.container FROM patches p '
                   'JOIN services s ON s.id=p.service_id WHERE p.id=?', (pid,))
    if not patch:
        raise KeyError('патч не найден')
    payload = {'patch_id': pid, 'service': patch['service'], 'path': patch['service_path'],
               'compose': patch['compose'], 'container': patch['container']}
    with db.write() as con:
        con.execute("UPDATE patches SET status='revert_requested', updated=? WHERE id=?", (now(), pid))
        con.execute("INSERT INTO tasks(target, kind, payload, status, created, updated) VALUES('vulnbox', 'revert_patch', ?, 'pending', ?, ?)",
                    (json.dumps(payload), now(), now()))
        db.log(user, 'patch', 'Запрошен откат патча #%d' % pid, ref='patch:%d' % pid, level='warn', con=con)


def task_result(db, agent, task_id, status, result):
    task = db.one('SELECT * FROM tasks WHERE id=?', (task_id,))
    if not task:
        raise KeyError('задача не найдена')
    payload = json.loads(task['payload'] or '{}')
    with db.write() as con:
        con.execute('UPDATE tasks SET status=?, result=?, updated=?, agent_id=? WHERE id=?',
                    (status, str(result)[:20000], now(), agent['id'], task_id))
        pid = payload.get('patch_id')
        if status == 'running' and pid:
            con.execute("UPDATE patches SET status='applying', updated=? WHERE id=?", (now(), pid))
            return
        if pid and task['kind'] == 'apply_patch':
            new = 'applied' if status == 'done' else 'failed'
            round_no = (db.game('round') or {}).get('round')
            con.execute('UPDATE patches SET status=?, result=?, updated=?, applied_at=?, applied_round=? WHERE id=?',
                        (new, str(result)[:20000], now(), now() if new == 'applied' else None, round_no, pid))
            db.log(agent['name'], 'patch', 'Патч #%d %s' % (pid, 'применён' if new == 'applied' else 'НЕ применён: ' + str(result)[:200]),
                   ref='patch:%d' % pid, level='ok' if new == 'applied' else 'alert', con=con)
        elif pid and task['kind'] == 'revert_patch':
            new = 'reverted' if status == 'done' else 'failed'
            con.execute('UPDATE patches SET status=?, result=?, updated=? WHERE id=?', (new, str(result)[:20000], now(), pid))
            db.log(agent['name'], 'patch', 'Патч #%d %s' % (pid, 'откачен' if new == 'reverted' else 'не откачен: ' + str(result)[:200]),
                   ref='patch:%d' % pid, level='warn' if new == 'reverted' else 'alert', con=con)
        else:
            db.log(agent['name'], 'task', 'Задача #%d (%s): %s' % (task_id, task['kind'], status), con=con)


# ------------------------------------------------------------------ атаки на нас

def upsert_attacks(db, events, agent_name):
    new_groups, flag_alerts = 0, 0
    with db.write() as con:
        for ev in events[:2000]:
            sig = str(ev.get('signature') or '')[:64]
            if not sig:
                continue
            flags = len(ev.get('flags_out') or []) if not ev.get('is_checker') else 0
            src = str(ev.get('src_ip') or '')
            ts = float(ev.get('ts') or now())
            row = con.execute('SELECT id, sources, flags_out, severity FROM attacks WHERE signature=?', (sig,)).fetchone()
            sample = json.dumps(_trim_event(ev), ensure_ascii=False)
            severity = ev.get('severity') or 'high'
            if row:
                sources = json.loads(row[1] or '{}')
                sources[src] = sources.get(src, 0) + 1
                if len(sources) > 300:
                    sources = dict(sorted(sources.items(), key=lambda kv: -kv[1])[:300])
                if SEVERITY.get(row[3], 0) > SEVERITY.get(severity, 0):
                    severity = row[3]
                con.execute('UPDATE attacks SET count=count+1, last_ts=?, flags_out=flags_out+?, sources=?, sample=?, severity=? WHERE id=?',
                            (max(ts, now() - 86400), flags, json.dumps(sources), sample, severity, row[0]))
                if flags and not row[2]:
                    flag_alerts += 1
                    db.log(agent_name, 'attack', 'Через уже известную атаку ушёл флаг: %s' % ev.get('summary', ''),
                           ref='attack:%d' % row[0], level='alert', con=con)
            else:
                aid = con.execute('INSERT INTO attacks(signature, service, endpoint, vclasses, rules, summary, severity, first_ts, '
                                  'last_ts, count, flags_out, sources, sample) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
                                  (sig, str(ev.get('service', ''))[:80], str(ev.get('endpoint', ''))[:300],
                                   ','.join(ev.get('vclasses') or []), ','.join(ev.get('rules') or []),
                                   str(ev.get('summary', ''))[:500], severity, ts, ts, flags,
                                   json.dumps({src: 1}), sample)).lastrowid
                new_groups += 1
                level = 'alert' if flags else 'warn'
                db.log(agent_name, 'attack', 'Новая атака на нас: %s' % ev.get('summary', ''), ref='attack:%d' % aid,
                       level=level, con=con)
    return {'new': new_groups, 'flag_alerts': flag_alerts}


def _trim_event(ev):
    out = dict(ev)
    reqs = []
    for req in (ev.get('requests') or [])[:8]:
        req = dict(req)
        req['body'] = str(req.get('body', ''))[:8192]
        reqs.append(req)
    out['requests'] = reqs
    out['responses'] = [dict(r, body_excerpt=str(r.get('body_excerpt', ''))[:2048]) for r in (ev.get('responses') or [])[:8]]
    out['client_excerpt'] = str(ev.get('client_excerpt', ''))[:8192]
    out['server_excerpt'] = str(ev.get('server_excerpt', ''))[:2048]
    return out


# ------------------------------------------------------------------ ферма

def store_flags(db, items, default_source='farm', user=''):
    counts = {}
    with db.write() as con:
        for item in items[:20000]:
            flag = str(item.get('flag', ''))[:256]
            if not flag:
                continue
            status = str(item.get('status') or 'queued')[:20]
            counts[status] = counts.get(status, 0) + 1
            row = con.execute('SELECT status FROM flags WHERE flag=?', (flag,)).fetchone()
            if row:
                if status != 'queued' or row[0] in ('queued', 'manual'):
                    con.execute('UPDATE flags SET status=?, msg=?, submitted=? WHERE flag=?',
                                (status, str(item.get('msg', ''))[:300], now() if status not in ('queued', 'manual') else None, flag))
            else:
                con.execute('INSERT INTO flags(flag, exploit_id, team_ip, service, round, status, msg, source, user, created, submitted) '
                            'VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                            (flag, item.get('exploit_id'), str(item.get('team_ip', ''))[:64], str(item.get('service', ''))[:80],
                             item.get('round'), status, str(item.get('msg', ''))[:300], item.get('source', default_source), user,
                             now(), now() if status not in ('queued', 'manual') else None))
    return counts


def store_runs(db, round_no, runs):
    with db.write() as con:
        for run in runs[:20000]:
            con.execute('INSERT INTO runs(exploit_id, team_ip, round, flags, ok, error, duration, ts) VALUES(?, ?, ?, ?, ?, ?, ?, ?) '
                        'ON CONFLICT(exploit_id, team_ip, round) DO UPDATE SET flags=excluded.flags, ok=excluded.ok, '
                        'error=excluded.error, duration=excluded.duration, ts=excluded.ts',
                        (int(run.get('exploit_id') or 0), str(run.get('team_ip', ''))[:64], int(round_no or 0),
                         int(run.get('flags') or 0), 1 if run.get('ok') else 0, str(run.get('error') or '')[:500],
                         float(run.get('duration') or 0), now()))


def flag_stats(db):
    rows = db.all('SELECT status, COUNT(*) AS n FROM flags GROUP BY status')
    per_exploit = db.all("SELECT exploit_id, COUNT(*) AS n, SUM(CASE WHEN status='accepted' THEN 1 ELSE 0 END) AS accepted "
                         'FROM flags GROUP BY exploit_id')
    recent = db.value("SELECT COUNT(*) FROM flags WHERE status='accepted' AND submitted > ?", (now() - 300,), 0)
    return {'by_status': {r['status']: r['n'] for r in rows}, 'per_exploit': per_exploit, 'accepted_5min': recent}
