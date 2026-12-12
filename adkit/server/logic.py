"""Предметная логика панели: игра и SLA, находки, патчи, атаки, ферма, задачи агентов."""
import difflib
import hashlib
import ipaddress
import json
import re
import time
import uuid

from .db import now
from . import incident_response, incidents, local_health, monitoring, patch_review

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
    'checker_ips': ('', True, False),
    'skip_npc': ('1', True, True),
    'skip_down': ('1', True, True),
    'farm_workers': ('32', True, True),
    'farm_timeout': ('30', True, True),
    'farm_enabled': ('1', True, True),
    'netscan_enabled': ('0', True, True),
    'netscan_ports': ('22,80,443,8000,8080,5000,3000,9000', True, True),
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


def update_settings(db, values, user, checker_version=None):
    changed = []
    validated = {}
    for key, value in values.items():
        if key == 'checker_ips':
            value = ', '.join(sorted(monitoring.checker_ips(value)))
            if len(value) > 2000:
                raise ValueError('Список чекеров слишком длинный.')
        if key not in SETTINGS or not isinstance(value, (str, int, float)):
            continue
        value = str(int(value)) if key == 'auto_revert' and isinstance(value, bool) else str(value).strip()
        if key == 'team_token' and value in ('', '••••'):
            continue
        if key == 'allowed_cidrs':
            for part in value.replace(',', ' ').split():
                ipaddress.ip_network(part, strict=False)
        if key == 'netscan_ports':
            try:
                ports = {int(part) for part in value.replace(' ', ',').split(',') if part.strip()}
            except ValueError:
                raise ValueError('netscan_ports: список портов через запятую')
            if not ports or len(ports) > 32 or any(not 1 <= port <= 65535 for port in ports):
                raise ValueError('netscan_ports: от 1 до 32 портов в диапазоне 1..65535')
        if key == 'flag_regex':
            import re
            re.compile(value)
        limits = {'farm_timeout': (3, 120), 'farm_workers': (1, 64), 'round_time': (1, 86400),
                  'flag_lifetime': (1, 10000), 'farm_enabled': (0, 1), 'auto_revert': (0, 1),
                  'netscan_enabled': (0, 1)}
        if key in limits:
            lo, hi = limits[key]
            if not value.isdigit() or not lo <= int(value) <= hi:
                raise ValueError('%s: целое число от %s до %s' % (key, lo, hi))
            if key == 'auto_revert':
                value = str(int(value))
        validated[key] = value[:2000]
        changed.append(key)
    with db.write() as con:
        if checker_version is not None and checker_version != sha(db.meta('s.checker_ips', '')):
            raise ValueError('Список уже изменился. Загрузите текущую версию и повторите.')
        for key, value in validated.items():
            if key == 'checker_ips' and db.meta('s.checker_ips', '') != value:
                incident_response.invalidate(db, con, user, 'Список чекеров изменён.')
            if key == 'auto_revert' and db.meta('s.auto_revert', '0') != value:
                action = 'включён' if value == '1' else 'выключен'
                db.log(user, 'settings', 'Автооткат по SLA ' + action, level='warn' if value == '1' else 'info', con=con)
            con.execute('INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',
                        ('s.' + key, value))
    others = [key for key in changed if key != 'auto_revert']
    if others:
        db.log(user, 'settings', 'изменены настройки: ' + ', '.join(others))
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

def _verdict(value):
    if isinstance(value, str) and re.fullmatch(r'-?[0-9]{1,6}', value):
        value = int(value)
    return value if type(value) is int and -2**63 <= value < 2**63 else None


def round_timing(db):
    """Round duration and the horizon used to identify stale observations."""
    try:
        duration = max(1, min(86400, int(db.meta('s.round_time', '60'))))
    except (ValueError, TypeError):
        duration = 60
    return duration, max(60, duration * 3)


def _start_time(value):
    """Accept numeric times, including those encoded as decimal strings."""
    if isinstance(value, str) and re.fullmatch(r'[0-9]{1,16}(?:\.[0-9]{1,9})?', value):
        value = float(value)
    if type(value) in (int, float) and 0 < value < 1e16:
        return value
    return None


def _snapshot_order(db, previous, number, start):
    """Distinguish an out-of-order poll from a game restarting at round one."""
    last = previous.get('round') or 0
    if not last:
        return 'current'
    if not number:
        return 'late'
    prior = _start_time(previous.get('round_start'))
    timed = prior is not None and start is not None
    if timed and start < prior:
        return 'late'
    if number >= last:
        return 'current'
    if number != 1:
        return 'late'
    if timed:
        return 'new' if start > prior else 'late'
    # A panel may have joined mid-game. A delayed first round must not
    # archive a healthy game, even if round one was never observed here.
    seen = previous.get('seen') or previous.get('progressed_at')
    if type(seen) in (int, float) and 0 < seen < now() - round_timing(db)[1]:
        return 'new'
    return 'late'


def apply_game(db, payload, source='unknown'):
    """Состояние игры от фермы или собственного опроса: команды, сервисы, раунд, статусы."""
    board = payload.get('scoreboard') or {}
    teams = payload.get('teams') or board.get('teams') or []
    tasks = payload.get('tasks') or board.get('tasks') or []
    state = board.get('state') or {}
    config = board.get('config') or payload.get('config') or {}
    named_tasks = [t for t in tasks if isinstance(t, dict) and isinstance(t.get('name'), str) and t['name']]
    task_names = {str(t['id']): t['name'] for t in named_tasks if t.get('id') is not None}
    cfg = settings(db)
    our_ip, our_name = cfg['our_ip'], cfg['our_name']
    matches = [team for team in teams if isinstance(team, dict) and team.get('id') is not None and
               ((our_ip and team.get('ip') == our_ip) or (our_name and team.get('name') == our_name))]
    # Conflicting team selectors cannot establish our service's SLA.
    our = matches[0] if len(matches) == 1 else None
    statuses = {}
    ambiguous = set()
    for item in state.get('team_tasks') or []:
        if not isinstance(item, dict) or item.get('team_id') is None or item.get('task_id') is None:
            continue
        team = statuses.setdefault(str(item['team_id']), {})
        task_id = str(item['task_id'])
        service = task_names.get(task_id, task_id)
        if not isinstance(service, str) or not service:
            continue
        if (our and str(item['team_id']) == str(our['id']) and service in team
                and _verdict(team[service]['status']) != _verdict(item.get('status'))):
            ambiguous.add(service)
        team[service] = {
            'status': item.get('status'), 'message': item.get('message') or item.get('public_message') or '', 'stolen': item.get('stolen'),
            'lost': item.get('lost'), 'score': item.get('score'), 'checks': item.get('checks'),
            'checks_passed': item.get('checks_passed')}
    if ambiguous:
        for service in ambiguous:
            statuses[str(our['id'])][service].update(status=None, message='Табло вернуло противоречивые вердикты.')
    round_no = state.get('round') or payload.get('round') or 0
    if isinstance(round_no, str) and re.fullmatch(r'[0-9]{1,10}', round_no):
        round_no = int(round_no)
    if type(round_no) is not int or not 0 <= round_no <= 2**31 - 1:
        raise ValueError('некорректный номер раунда')
    alerts = []
    with db.write() as con:
        previous_round = db.game('round') or {}
        # Polls may race. A late snapshot must not rewind the live board, mark
        # a stalled feed fresh, or overwrite a previously observed verdict.
        start = _start_time(state.get('round_start')) or _start_time(payload.get('round_start'))
        order = _snapshot_order(db, previous_round, round_no, start)
        if order == 'late':
            return {'round': previous_round['round'], 'our_team': bool(db.game('our_team')),
                    'alerts': 0, 'ignored': True}
        if order == 'new':
            # Keep the historical rows, but do not reuse old statuses or their
            # first-observed timestamps for a different game with the same IDs.
            con.execute("UPDATE sla SET source=? WHERE source='forcad'", ('forcad:' + uuid.uuid4().hex,))
            db.set_game('sla_reset_at', now(), con)
            incident_response.invalidate(db, con, '', 'Началась новая игра.')
            db.set_game('our_team', {}, con)
            db.log('', 'sla', 'Началась новая игра. Предыдущие вердикты SLA сохранены в архиве.', con=con)
        db.set_game('teams', [{'id': t.get('id'), 'name': t.get('name'), 'ip': t.get('ip'),
                               'kind': t.get('kind', 'player'), 'active': t.get('active', True),
                               'tasks': statuses.get(str(t.get('id')), {})} for t in teams if isinstance(t, dict)], con)
        db.set_game('tasks', [t['name'] for t in named_tasks], con)
        if config:
            db.set_game('config', config, con)
            if config.get('round_time'):
                con.execute("INSERT INTO meta(key, value) VALUES('s.round_time', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(config['round_time']),))
            if config.get('flag_lifetime'):
                con.execute("INSERT INTO meta(key, value) VALUES('s.flag_lifetime', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (str(config['flag_lifetime']),))
        if round_no:
            if start is None and previous_round.get('round') == round_no:
                start = previous_round.get('round_start')
            progressed_at = (previous_round.get('progressed_at') or now()) if previous_round.get('round') == round_no else now()
            db.set_game('round', {'round': round_no, 'round_start': start,
                                  'seen': now(), 'progressed_at': progressed_at, 'source': source}, con)
        if 'attack_data_summary' in payload:
            db.set_game('attack_data', payload['attack_data_summary'], con)
        if not our and teams:
            db.set_game('our_team', {}, con)
        if our and round_no:
            db.set_game('our_team', {'id': our.get('id'), 'name': our.get('name'), 'ip': our.get('ip')}, con)
            for service, info in statuses.get(str(our.get('id')), {}).items():
                recent = con.execute("SELECT round,status FROM sla WHERE service=? AND source='forcad' "
                                     "AND round BETWEEN ? AND ? ORDER BY round DESC",
                                     (service, round_no - 1, round_no)).fetchall()
                verdict = _verdict(info['status'])
                con.execute('INSERT INTO sla(round, service, status, message, source, ts) VALUES(?, ?, ?, ?, ?, ?) '
                            'ON CONFLICT(round, service, source) DO UPDATE SET status=excluded.status, message=excluded.message',
                            (round_no, service, verdict, str(info['message'])[:2000], 'forcad', now()))
                if recent and recent[0]['status'] != verdict:
                    old = recent[0]['status']
                    level = 'ok' if verdict == 101 else 'alert' if verdict in patch_review.FAILURES else 'warn'
                    text = 'SLA %s: %s → %s %s' % (service, STATUS_NAMES.get(old, old),
                                                   STATUS_NAMES.get(verdict, verdict), info['message'])
                    db.log('', 'sla', text, ref='service:' + service, level=level, con=con)
                    alerts.append((service, old, verdict))
                    # A provisional checker error in this round may be replaced
                    # by the final verdict. Never infer UP across a missing round.
                    last_known = next((r['status'] for r in recent if r['status'] == 101
                                       or r['status'] in patch_review.FAILURES), None)
                    if last_known == 101 and verdict in patch_review.FAILURES:
                        _suspect_patches(db, con, service, round_no, verdict)
    return {'round': round_no, 'our_team': bool(our), 'alerts': len(alerts)}


def _suspect_patches(db, con, service, round_no, status, expected_pid=None):
    """Use the same two rounds as the operator's view, inside the SLA transaction."""
    row = db.one('SELECT p.id,p.title,p.status,p.applied_at,p.applied_round,p.suspect,p.service_id,'
                 's.name AS service,s.forcad_task,s.path,s.container FROM patches p JOIN services s ON s.id=p.service_id '
                 'WHERE p.applied_at > ? AND COALESCE((SELECT forcad_task FROM patch_jobs WHERE patch_id=p.id '
                 "ORDER BY task_id DESC LIMIT 1),NULLIF(s.forcad_task,''),s.name)=? "
                 'ORDER BY p.applied_at DESC,p.id DESC LIMIT 1', (now() - 1800, service))
    if not row or row['status'] != 'applied' or row['suspect']:
        return
    if expected_pid is not None and row['id'] != expected_pid:
        return
    # Twice receiving an old snapshot must not make it current again.
    if db.value("SELECT 1 FROM sla WHERE service=? AND source='forcad' AND round>? AND ts>=? LIMIT 1",
                (service, round_no, row['applied_at'])):
        return
    watch = patch_review.watch(db, row, round_no)
    if not watch or not any(r['round'] == round_no and r['state'] == 'failed' for r in watch['rounds']):
        return
    note = 'после патча сервис стал %s (раунд %d)' % (STATUS_NAMES.get(status, status), round_no)
    con.execute('UPDATE patches SET suspect=?, updated=? WHERE id=?', (note, now(), row['id']))
    db.log('', 'patch', 'Патч #%d «%s» под подозрением: %s' % (row['id'], row['title'], note),
           ref='patch:%d' % row['id'], level='alert', con=con)
    if db.meta('s.auto_revert') == '1':
        busy = patch_review.unfinished(db, row['service_id'])
        job = patch_review.application_job(db, row['id'])
        original = json.loads(job['payload']) if job else {}
        changed = any(original.get(k) != row[k] for k in ('path', 'service', 'container'))
        if busy or changed or (row['forcad_task'] or row['service']) != service:
            db.log('', 'patch', 'Автооткат #%d пропущен. Проверьте задание и привязку сервиса.' % row['id'],
                   ref='patch:%d' % row['id'], level='warn', con=con)
        else:
            _enqueue_revert(db, con, row['id'], 'автооткат')


def our_sla(db, limit=60):
    out = []
    current = int((db.game('round') or {}).get('round') or 0) or db.value(
        "SELECT MAX(round) FROM sla WHERE source='forcad'", default=0)
    # A global LIMIT silently starved histories when there were >20 services.
    for service in db.all("SELECT DISTINCT service FROM sla WHERE source='forcad' ORDER BY service"):
        name = service['service']
        items = db.all('SELECT round, status, message FROM sla WHERE source=? AND service=? '
                       'AND round BETWEEN ? AND ? ORDER BY round DESC',
                       ('forcad', name, max(1, current - limit + 1), current))
        known = [i for i in items if i['status'] == 101 or i['status'] in patch_review.FAILURES]
        up = sum(1 for i in known if i['status'] == 101)
        last = items[0] if items and items[0]['round'] == current else {}
        out.append({'service': name, 'current': last.get('status'), 'message': last.get('message', ''),
                    'sla': round(100.0 * up / len(known), 1) if known else None,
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
            existing = con.execute('SELECT id,port,proto,path,container FROM services WHERE name=?', (name,)).fetchone()
            if existing:
                fields = {k: item[k] for k in ('port', 'proto', 'path', 'lang', 'compose', 'container') if item.get(k)}
                if fields:
                    if any(k in fields and existing[k] != fields[k] for k in ('port', 'proto', 'path', 'container')):
                        local_health.clear(con, existing['id'], name)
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
    # Deleted services may still have numbered backups on their machines.
    pid = db.run('INSERT INTO patches(id,service_id,finding_id,title,author,diff,files,status,created,updated) '
                 'VALUES(MAX(COALESCE((SELECT MAX(id) FROM patches),0),'
                 'COALESCE((SELECT MAX(patch_id) FROM patch_jobs),0))+1,?,?,?,?,?,?,?,?,?)',
                 (service_id_, finding_id, title[:200], author, diff, json.dumps(files), 'draft', now(), now()))
    db.log(author, 'patch', 'Черновик патча #%d: %s' % (pid, title), ref='patch:%d' % pid)
    return pid


def _enqueue_patch(con, kind, payload, forcad_task, agent_id=None):
    stamp = now()
    tid = con.execute("INSERT INTO tasks(target,kind,payload,status,created,updated,agent_id) "
                      "VALUES('vulnbox',?,?,'pending',?,?,?)",
                      (kind, json.dumps(payload), stamp, stamp, agent_id)).lastrowid
    con.execute('INSERT INTO patch_jobs(task_id,patch_id,forcad_task,delivery) VALUES(?,?,?,?)',
                (tid, payload['patch_id'], forcad_task, uuid.uuid4().hex))
    if payload.get('incident'):
        con.execute('INSERT INTO incident_jobs(task_id,incident_id) VALUES(?,?)', (tid, payload['incident']['id']))


def approve_patch(db, pid, user, review_id=None, replace_approval=None):
    with db.write() as con:
        patch = patch_review.review(db, pid)
        if patch['status'] == 'recovery_required' or (patch['status'] == 'failed' and patch['applied_at']):
            raise ValueError('сначала завершите неудавшийся откат')
        if patch['status'] not in ('draft', 'failed', 'reverted'):
            raise ValueError('патч уже %s' % patch['status'])
        if review_id is not None and review_id != patch['review_id']:
            raise ValueError('Патч или настройки сервиса изменились. Обновите карточку и проверьте изменения ещё раз.')
        if not patch['service_path']:
            raise ValueError('Сначала укажите каталог сервиса.')
        waiting = incident_response.pending(db, patch['service_id'])
        if replace_approval != (waiting['approval_id'] if waiting else None):
            raise ValueError('Ожидание повтора изменилось. Проверьте актуальную карточку патча.')
        if waiting:
            db.log(user, 'patch', 'Ожидание патча #%d отменено при одобрении патча #%d.' %
                   (waiting['patch_id'], pid), ref='patch:%d' % waiting['patch_id'], level='warn', con=con)
        _issue_patch(db, con, patch, user)


def _issue_patch(db, con, patch, user, agent_id=None, incident=None):
    pid = patch['id']
    payload = {'patch_id': pid, 'service': patch['service'], 'path': patch['service_path'], 'diff': patch['diff'],
               'files': json.loads(patch['files'] or '[]'), 'compose': patch['compose'], 'container': patch['container']}
    if incident:
        payload['incident'] = incident
    con.execute('DELETE FROM incident_approvals WHERE service_id=?', (patch['service_id'],))
    con.execute("UPDATE patches SET status='approved', updated=?, suspect='', result='', "
                "applied_at=NULL, applied_round=NULL WHERE id=?", (now(), pid))
    _enqueue_patch(con, 'apply_patch', payload, patch['forcad_task'] or patch['service'], agent_id)
    note = (' по событию #%d' % incident['id']) if incident else ''
    db.log(user, 'patch', 'Патч #%d одобрен и отправлен на вулнбокс%s' % (pid, note), ref='patch:%d' % pid, con=con)


def request_revert(db, pid, user, target_id=None):
    with db.write() as con:
        _enqueue_revert(db, con, pid, user, target_id)


def _enqueue_revert(db, con, pid, user, target_id=None):
    patch = db.one('SELECT p.*, s.name AS service, s.path AS service_path, s.compose, s.container, s.forcad_task FROM patches p '
                   'JOIN services s ON s.id=p.service_id WHERE p.id=?', (pid,))
    if not patch:
        raise KeyError('патч не найден')
    if patch['status'] not in ('applied', 'recovery_required') and not (
            patch['status'] == 'failed' and patch['applied_at']):
        raise ValueError('Откат доступен только для применённого патча.')
    # The original machine has the backup even after an incomplete recovery.
    job = patch_review.application_job(db, pid)
    if target_id is not None and (not job or job['delivery'] != target_id):
        raise ValueError('Патч уже применялся повторно. Проверьте актуальную карточку перед откатом.')
    if patch['status'] == 'recovery_required' and not job:
        raise ValueError('Не найдена исходная доставка для восстановления.')
    if job:
        original = json.loads(job['payload'])
        payload = {key: original[key] for key in ('patch_id', 'service', 'path', 'compose', 'container')}
        payload['applied_delivery'] = job['delivery']
        task, agent_id = job['forcad_task'], job['agent_id']
    else:
        # Older panels did not bind tasks to the original approval.
        payload = {'patch_id': pid, 'service': patch['service'], 'path': patch['service_path'],
                   'compose': patch['compose'], 'container': patch['container']}
        task, agent_id = patch['forcad_task'] or patch['service'], None
    con.execute('DELETE FROM incident_approvals WHERE service_id=?', (patch['service_id'],))
    con.execute("UPDATE patches SET status='revert_requested', updated=? WHERE id=?", (now(), pid))
    _enqueue_patch(con, 'revert_patch', payload, task, agent_id)
    db.log(user, 'patch', 'Запрошен откат патча #%d' % pid, ref='patch:%d' % pid, level='warn', con=con)


class TaskConflict(ValueError):
    """An obsolete poll or another worker already owns this delivery."""


def _application_time(db, task, finished_at):
    """A delayed receipt must not start a fresh SLA window on its arrival."""
    stamp = now()
    game = db.game('round') or {}
    if finished_at is None:
        return stamp, game.get('round')
    # The worker measures elapsed time against the panel's acknowledgement.
    # Restrict estimates to the server-side interval for this execution.
    completed = max(task['updated'], min(finished_at, stamp))
    if (game.get('progressed_at') or 0) <= completed:
        return completed, game.get('round')
    recorded = db.value("SELECT round FROM sla WHERE source='forcad' AND service=? "
                        "AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 1",
                        (task['forcad_task'], task['updated'], completed), default=task['started_round'])
    return completed, recorded


def _reconcile_verdict(db, con, task, pid, stamp, applied_round):
    """A fresh N+1/N+2 failure can arrive before the apply receipt is retried."""
    game = db.game('round') or {}
    current = game.get('round')
    service = task['forcad_task']
    if (not service or not current or not applied_round or current - applied_round not in (1, 2)
            or not db.game('our_team')):
        return
    rows = db.all("SELECT round,status,ts FROM sla WHERE source='forcad' AND service=? "
                  "AND round IN (?,?) ORDER BY round", (service, current - 1, current))
    if (len(rows) == 2 and rows[0]['status'] == 101 and rows[1]['status'] in patch_review.FAILURES
            and stamp <= rows[1]['ts'] and now() - rows[1]['ts'] <= 60):
        _suspect_patches(db, con, service, current, rows[1]['status'], expected_pid=pid)


def task_result(db, agent, task_id, status, result, claim='', delivery=None, finished_at=None, needs_recovery=False):
    if status not in ('running', 'done', 'failed'):
        raise ValueError('неизвестное состояние задачи')
    if not isinstance(claim, str) or (claim and not re.fullmatch('[0-9a-f]{32}', claim)):
        raise ValueError('некорректный идентификатор обработки')
    if finished_at is not None and (not claim or type(finished_at) not in (int, float) or not 0 < finished_at < 1e12):
        raise ValueError('некорректное время завершения')
    result = str(result)[:20000]
    with db.write() as con:
        task = db.one("SELECT t.*,j.claim,j.delivery,j.forcad_task,j.started_round FROM tasks t "
                      "LEFT JOIN patch_jobs j ON j.task_id=t.id "
                      "WHERE t.id=? AND t.target='vulnbox'", (task_id,))
        if not task:
            raise KeyError('задача не найдена')
        if type(needs_recovery) is not bool or (needs_recovery and (
                status != 'failed' or not claim or task['kind'] != 'apply_patch')):
            raise ValueError('неверный статус восстановления')
        if (claim or delivery is not None) and (delivery != task['delivery'] or not claim or not delivery):
            raise TaskConflict('задача относится к другой доставке')
        if task['agent_id'] not in (None, agent['id']):
            raise TaskConflict('задача назначена другому агенту')
        if task['status'] == 'pending':
            if status != 'running':
                raise TaskConflict('сначала подтвердите получение задачи')
            if task['kind'] == 'apply_patch':
                job = json.loads(task['payload'])
                if job.get('incident') and (not claim or not incident_response.valid_claim(db, task, job)):
                    raise TaskConflict('Условия применения по событию больше не выполнены.')
            if not patch_review.ready(db, agent['id'], task_id):
                raise TaskConflict('сначала завершите предыдущую операцию этого сервиса')
            if claim:
                con.execute("UPDATE patch_jobs SET claim=?,started_round=? WHERE task_id=?",
                            (claim, (db.game('round') or {}).get('round'), task_id))
        else:
            if (task['claim'] or '') != claim:
                raise TaskConflict('задача уже принята другим обработчиком')
            if task['status'] == status and (status == 'running' or task['result'] == result):
                # A lost HTTP response must not change applied_at, the round or the journal.
                return
            if task['status'] != 'running':
                raise TaskConflict('задача уже завершена')
        payload = json.loads(task['payload'] or '{}')
        con.execute('UPDATE tasks SET status=?, result=?, updated=?, agent_id=? WHERE id=?',
                    (status, result, now(), agent['id'], task_id))
        pid = payload.get('patch_id')
        if status == 'running' and pid:
            if task['kind'] == 'apply_patch':
                con.execute("UPDATE patches SET status='applying', updated=? WHERE id=?", (now(), pid))
            return
        if pid and task['kind'] == 'apply_patch':
            new = 'applied' if status == 'done' else 'recovery_required' if needs_recovery else 'failed'
            stamp, round_no = _application_time(db, task, finished_at) if new == 'applied' else (None, None)
            con.execute('UPDATE patches SET status=?, result=?, updated=?, applied_at=?, applied_round=? WHERE id=?',
                        (new, result, now(), stamp, round_no, pid))
            outcome = ('применён' if new == 'applied' else
                       ('требует восстановления. ' if needs_recovery else 'НЕ применён: ') + result[:200])
            db.log(agent['name'], 'patch', 'Патч #%d %s' % (pid, outcome),
                   ref='patch:%d' % pid, level='ok' if new == 'applied' else 'alert', con=con)
            if new == 'applied' and finished_at is not None:
                _reconcile_verdict(db, con, task, pid, stamp, round_no)
        elif pid and task['kind'] == 'revert_patch':
            new = 'reverted' if status == 'done' else 'failed'
            if new == 'failed' and not db.value('SELECT applied_at FROM patches WHERE id=?', (pid,)):
                new = 'recovery_required'
            con.execute('UPDATE patches SET status=?, result=?, updated=? WHERE id=?', (new, result, now(), pid))
            db.log(agent['name'], 'patch', 'Патч #%d %s' % (pid, 'откачен' if new == 'reverted' else 'не откачен: ' + str(result)[:200]),
                   ref='patch:%d' % pid, level='warn' if new == 'reverted' else 'alert', con=con)
        else:
            db.log(agent['name'], 'task', 'Задача #%d (%s): %s' % (task_id, task['kind'], status), con=con)


# ------------------------------------------------------------------ атаки на нас

def upsert_attacks(db, events, agent_name, *, agent_id=0, batch=None, live=False):
    agent = {'id': agent_id, 'name': agent_name}
    return incidents.record(db, agent, {'events': events, 'batch': batch, 'live': live}, _issue_patch)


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
