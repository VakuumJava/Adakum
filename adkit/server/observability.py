"""Read-only diagnostics and availability reports for our own services."""
import csv
import io

from .db import now
from .logic import STATUS_NAMES, settings
from . import local_health, logic, monitoring, patch_review

VERDICTS = (101, 102, 103, 104)
FAILURES = patch_review.FAILURES


def farm_status(db):
    stamp = now()
    cfg = settings(db)
    agents = db.all("SELECT id, name, last_seen FROM agents WHERE kind='farm' AND revoked=0 ORDER BY id")
    threshold = max(90, int(cfg['farm_timeout']) + 60)
    for agent in agents:
        agent['online'] = bool(agent['last_seen']) and stamp - agent['last_seen'] <= threshold
    our_ip = cfg['our_ip'] or (db.game('our_team') or {}).get('ip')
    teams = [t for t in db.game('teams', []) if t.get('ip') and t.get('active', True)
             and t.get('kind') != 'npc' and t.get('ip') != our_ip and t.get('name') != cfg['our_name']
             and logic.allowed(db, t['ip'])]
    enabled = db.value('SELECT COUNT(*) FROM exploits WHERE enabled=1', default=0)
    mode = cfg['submit_mode']
    submission = (bool(cfg['submit_url'] or cfg['forcad_url']) and bool(cfg['team_token']) if mode in ('forcad', 'http')
                  else bool(cfg['submit_addr']) if mode == 'tcp' else bool(cfg['submit_command']))
    game = freshness(db, stamp)
    active = cfg['farm_enabled'] == '1'
    state = ('missing' if not agents else 'offline' if not any(a['online'] for a in agents) else
             'paused' if not active else 'waiting_game' if game['state'] != 'ok' else
             'no_targets' if not teams else 'no_exploits' if not enabled else
             'unconfigured' if not submission else 'ready')
    scans = [db.game('scan:%d' % s['id']) for s in db.all('SELECT id FROM services')]
    return {'state': state, 'enabled': active, 'agents': agents, 'targets': [
        {'name': t.get('name'), 'ip': t['ip']} for t in teams], 'exploits_enabled': enabled,
        'submission_configured': submission, 'game': game, 'last_report': db.game('farm_report'),
        'flags': logic.flag_stats(db), 'scans': [s for s in scans if s],
        'runs': db.all('SELECT r.*, e.name FROM runs r LEFT JOIN exploits e ON e.id=r.exploit_id '
                       'ORDER BY r.ts DESC, r.exploit_id, r.team_ip LIMIT 50'), 'generated_at': stamp}


def optional_status(db):
    """Keep optional telemetry failures out of the service dashboard."""
    if db.meta('s.farm_enabled') == '0':
        return {'state': 'paused', 'enabled': False}
    try:
        return farm_status(db)
    except (ValueError, TypeError, OverflowError, KeyError):
        # Older versions stored settings as free text. Do not change
        # saved values or include their contents in the diagnostic export.
        return {'state': 'unavailable'}


def _recent_scan(db, service_id, stamp):
    report = db.game('scan:%d' % service_id)
    if not isinstance(report, dict) or report.get('status') != 'completed':
        return False
    ts = report.get('ts')
    return type(ts) in (float, int) and stamp - 900 <= ts <= stamp


def integer(value, default, minimum, maximum, label):
    try:
        result = default if value in ('', None) else int(value)
    except (ValueError, TypeError):
        raise ValueError('%s: ожидается целое число' % label)
    if not minimum <= result <= maximum:
        raise ValueError('%s: от %s до %s' % (label, minimum, maximum))
    return result


def freshness(db, stamp=None):
    stamp = now() if stamp is None else stamp
    state = db.game('round') or {}
    duration, threshold = logic.round_timing(db)
    seen, progressed = state.get('seen'), state.get('progressed_at')
    age = max(0, stamp - seen) if seen else None
    progress_age = max(0, stamp - progressed) if progressed else None
    status = ('missing' if age is None else 'stale' if age > threshold else
              'stalled' if progress_age is not None and progress_age > threshold else 'ok')
    return {'state': status, 'round': state.get('round', 0), 'seen': seen,
            'age_seconds': age, 'progress_age_seconds': progress_age,
            'threshold_seconds': threshold, 'round_time': duration}


def incident_intervals(history, start, end):
    """Never interpret a missing round or checker error as a confirmed recovery."""
    intervals, active = [], None
    for row in history:
        rnd, code = row['round'], row['status']
        if active and rnd != active['last_round'] + 1:
            active['end_reason'] = 'gap'
            active = None
        if code in FAILURES:
            if active is None:
                active = {'first_round': rnd, 'last_round': rnd, 'rounds': 0, 'statuses': [],
                          'left_boundary': rnd == start, 'end_reason': 'window', 'recovery_round': None}
                intervals.append(active)
            active['last_round'] = rnd
            active['rounds'] += 1
            if code not in active['statuses']:
                active['statuses'].append(code)
        elif active:
            active['end_reason'] = 'recovered' if code == 101 else 'unknown'
            if code == 101:
                active['recovery_round'] = rnd
            active = None
    if active and active['last_round'] < end:
        active['end_reason'] = 'gap'
    return intervals


def sla_report(db, query):
    window = integer(query.get('window'), 60, 1, 300, 'Окно раундов')
    latest = int((db.game('round') or {}).get('round') or 0) or db.value(
        "SELECT MAX(round) FROM sla WHERE source='forcad'", default=0)
    end = integer(query.get('end'), latest, 0, max(latest, 0), 'Последний раунд')
    start = max(1, end - window + 1)
    expected = max(0, end - start + 1)
    catalog = db.all('SELECT id, name, forcad_task, owner FROM services ORDER BY name')
    catalog_by_task = {s['forcad_task'] or s['name']: s for s in catalog}
    names = sorted(set(catalog_by_task) | set(db.game('tasks', [])) |
                   {r['service'] for r in db.all("SELECT DISTINCT service FROM sla WHERE source='forcad'")})
    selected = str(query.get('service') or '').strip()
    if selected and selected not in names:
        raise ValueError('Неизвестный сервис')
    sql = "SELECT service, round, status, message, ts FROM sla WHERE source='forcad' AND round BETWEEN ? AND ?"
    args = [start, end]
    if selected:
        sql += ' AND service=?'
        args.append(selected)
    observations = db.all(sql + ' ORDER BY service, round', args)
    grouped = {}
    for row in observations:
        grouped.setdefault(row['service'], []).append(row)
    services = []
    for name in ([selected] if selected else names):
        history = grouped.get(name, [])
        counts = {str(code): sum(r['status'] == code for r in history) for code in STATUS_NAMES}
        valid = sum(counts[str(code)] for code in VERDICTS)
        meta = catalog_by_task.get(name, {})
        services.append({'service': name, 'service_id': meta.get('id'), 'owner': meta.get('owner', ''),
                         'current': history[-1]['status'] if history and history[-1]['round'] == end else None,
                         'availability': round(100 * counts['101'] / valid, 1) if valid else None,
                         'coverage': round(100 * valid / expected, 1) if expected else None,
                         'observed': len(history), 'missing': expected - len(history),
                         'unknown': len(history) - valid, 'counts': counts, 'history': history,
                         'incidents': incident_intervals(history, start, end)})
    return {'generated_at': now(), 'start': start, 'end': end, 'latest': latest, 'window': window,
            'expected': expected, 'service_names': names, 'selected_service': selected,
            'freshness': freshness(db), 'services': services}


def csv_cell(value):
    value = str(value if value is not None else '')
    # Spreadsheet formula injection can survive normal CSV quoting.
    if value.lstrip().startswith(('=', '+', '-', '@')) or value.startswith(('\t', '\r', '\n')):
        value = "'" + value
    return value


def sla_csv(report):
    out = io.StringIO(newline='')
    writer = csv.writer(out, quoting=csv.QUOTE_ALL)
    writer.writerow(['service', 'round', 'status', 'verdict', 'message'])
    for service in report['services']:
        observations = {r['round']: r for r in service['history']}
        for rnd in range(report['start'], report['end'] + 1):
            row = observations.get(rnd, {})
            writer.writerow([csv_cell(x) for x in [service['service'], rnd, row.get('status'),
                STATUS_NAMES.get(row.get('status'), 'UNKNOWN' if row else 'NO_DATA'), row.get('message', '')]])
    return '\ufeff' + out.getvalue()


def diagnostics(db):
    stamp = now()
    game = freshness(db, stamp)
    services = db.all('SELECT id, name, port, path, forcad_task FROM services ORDER BY name')
    health = {r['service']: r for r in db.all('SELECT service, ok, ts FROM health')}
    task_names = set(db.game('tasks', []))
    checks = []

    def add(key, state, title, detail, href):
        checks.append({'id': key, 'state': state, 'title': title, 'detail': detail, 'href': href})

    descriptions = {'ok': 'Снимки поступают, раунды движутся.', 'missing': 'Снимки игры ещё не получены.',
                    'stale': 'Снимок устарел. Проверьте соединение агента с ForcAD.',
                    'stalled': 'Снимки поступают, но номер раунда не меняется. Возможна пауза игры.'}
    add('game', 'ok' if game['state'] == 'ok' else 'warn', 'Связь с ForcAD', descriptions[game['state']], '#/team')
    our = db.game('our_team') or {}
    configured = settings(db)
    matched = bool(our) and ((configured['our_ip'] and our.get('ip') == configured['our_ip']) or
                            (configured['our_name'] and our.get('name') == configured['our_name']))
    matched = matched and any(t.get('id') == our.get('id') for t in db.game('teams', []))
    add('our-team', 'ok' if matched else 'warn', 'Наша команда в табло',
        'Команда найдена.' if matched else 'Проверьте имя или IP своей команды.', '#/team')
    agents = db.all("SELECT id, name, last_seen FROM agents WHERE revoked=0 AND kind='vulnbox' ORDER BY id")
    online = sum(bool(a['last_seen']) and stamp - a['last_seen'] <= 60 for a in agents)
    add('agents', 'ok' if online else 'warn', 'Защитные агенты',
        '%s из %s на связи за последнюю минуту.' % (online, len(agents)), '#/team')
    monitor = monitoring.summary(db, stamp)
    working = monitor['active']
    agents_total = len(monitor['agents'])
    detail = 'Активных агентов %d из %d. Проверок чекера исключено %d.' % (
        working, agents_total, monitor['excluded'])
    pending = sum(a['pending'] for a in monitor['agents'])
    dropped = sum(a['dropped'] for a in monitor['agents'])
    if pending or dropped:
        detail += ' В очереди %d, потеряно %d.' % (pending, dropped)
    if not monitor['valid']:
        detail += ' Исправьте адреса чекеров.'
    elif not monitor['checker_count']:
        detail += ' Адреса чекеров не заданы.'
    healthy = working and working == agents_total and monitor['checker_count'] and not (pending or dropped)
    add('traffic-monitor', 'ok' if healthy else 'warn',
        'Мониторинг ответов', detail, '#/attacks')
    farm = optional_status(db)
    if farm['state'] == 'unavailable':
        add('farm', 'warn', 'Ферма', 'Дополнительная статистика недоступна.', '#/team')
    elif farm.get('enabled') is not False:
        add('farm', 'ok' if farm['state'] in ('ready', 'paused') else 'warn', 'Ферма',
            '%s агентов на связи, %s целей, %s включённых эксплойтов.' % (
                sum(a['online'] for a in farm['agents']), len(farm['targets']), farm['exploits_enabled']), '#/farm')
    recent_scans = sum(_recent_scan(db, s['id'], stamp) for s in services)
    add('scans', 'ok' if services and recent_scans == len(services) else 'warn', 'Автоскан',
        '%s из %s сервисов успешно просканированы за последние 15 минут.' % (recent_scans, len(services)), '#/farm')
    if not services:
        add('services', 'warn', 'Сервисы', 'Добавьте свои сервисы, когда получите игровую машину.', '#/services')
    kinds = {'unknown': 'агент не сообщил о проверках патча', 'stale': 'сведения о проверках патча устарели',
             'none': 'нет функциональной проверки патча', 'error': 'ошибка в локальной политике патчей',
             'http': 'после патча проверяется только статус HTTP', 'json': 'проверяется ответ, без записи и чтения',
             'tests': 'есть локальные тесты, отдельная проверка данных не настроена'}
    for service in services:
        problems = []
        if not service['port']:
            problems.append('не задан порт')
        if not service['path']:
            problems.append('не задан каталог для патчей')
        if (service['forcad_task'] or service['name']) not in task_names:
            problems.append('нет соответствия сервису ForcAD')
        local = health.get(service['name'])
        if not local:
            problems.append('нет локальной проверки')
        elif stamp - local['ts'] > 60:
            problems.append('локальная проверка устарела')
        elif not local['ok']:
            problems.append('локальная проверка сообщает о сбое')
        kind = patch_review.checks_for(db, service['name'])
        if kind in kinds:
            problems.append(kinds[kind])
        add('service-%s' % service['id'], 'warn' if problems else 'ok', service['name'],
            '; '.join(problems) if problems else 'Настроена проверка записи и чтения при применении патча.',
            '#/service/%s' % service['id'])
    tasks = db.all("SELECT id, kind, status, created, updated FROM tasks WHERE kind IN ('apply_patch','revert_patch') "
                   "AND status IN ('pending','running') ORDER BY id")
    overdue = sum(stamp - (t['created'] if t['status'] == 'pending' else t['updated']) > 120 for t in tasks)
    unresolved = db.value("SELECT COUNT(*) FROM patches WHERE status='recovery_required' "
                          "OR (status='failed' AND applied_at IS NOT NULL)")
    summary = 'В очереди и в работе — %d. Дольше двух минут — %d.' % (len(tasks), overdue)
    if unresolved:
        summary += ' Незавершённых откатов — %d. Проверьте результат в карточке патча.' % unresolved
    add('patch-tasks', 'warn' if overdue or unresolved else 'ok', 'Доставка патчей', summary, '#/patches')
    for agent in agents:
        agent['online'] = bool(agent['last_seen']) and stamp - agent['last_seen'] <= 60
    # Intentionally no generic DB/settings dump: no credential or payload fields.
    return {'schema': 1, 'generated_at': stamp, 'game': game, 'checks': checks, 'agents': agents,
            'local_health': local_health.summaries(db, stamp), 'monitor': monitor,
            'patch_tasks': tasks, 'warnings': sum(c['state'] != 'ok' for c in checks)}


def journal(db, query):
    limit = integer(query.get('limit'), 50, 1, 100, 'Размер страницы')
    before = integer(query.get('before'), 2**62, 1, 2**62, 'Курсор')
    level = str(query.get('level') or '')
    kind = str(query.get('kind') or '')
    search = str(query.get('q') or '').strip()[:120]
    if level and level not in ('info', 'warn', 'alert', 'ok'):
        raise ValueError('Неизвестная важность события')
    # This journal is for defensive operations, not exploit/flag analytics.
    kinds = ('sla', 'patch', 'incident', 'service', 'settings', 'agent', 'login', 'finding', 'note', 'checklist')
    if kind and kind not in kinds:
        raise ValueError('Неизвестный тип события')
    include_total = str(query.get('include_total') or '0')
    if include_total not in ('0', '1'):
        raise ValueError('include_total: ожидается 0 или 1')
    where = 'kind IN (%s)' % ','.join('?' for _ in kinds)
    args = list(kinds)
    for column, value in [('level', level), ('kind', kind)]:
        if value:
            where += ' AND %s=?' % column
            args.append(value)
    if search:
        # Normalize once on insert/update, not once per row in every reader.
        # IN keeps the result ordered by activity ID and retains literal
        # substring semantics, including %, _, and Unicode case folding.
        where += ' AND id IN (SELECT id FROM activity_search WHERE instr(text_folded, ?) > 0)'
        args.append(search.casefold())
    # Keep the page on the rowid walk. The kind index is useful for COUNT,
    # but using it here would sort the full archive for a 30/50-row page.
    rows = db.all('SELECT id, ts, user, kind, text, ref, level FROM activity NOT INDEXED WHERE id < ? AND ' + where +
                  ' ORDER BY id DESC LIMIT ?', [before] + args + [limit + 1])
    result = {'items': rows[:limit], 'next_before': rows[limit - 1]['id'] if len(rows) > limit else None,
              'limit': limit, 'kinds': list(kinds)}
    if include_total == '1':
        # Total matches all filters, independent of the current page cursor.
        result['total'] = db.value('SELECT COUNT(*) FROM activity WHERE ' + where, args)
    return result
