"""One-use, time-limited operator approval of an existing patch for a known service."""
import json
import uuid

from ..common.incidents import digest
from . import local_health, monitoring, patch_review
from .db import now


APPROVAL_TTL = 1800
SIGNAL_TTL = 120
CLAIM_TTL = 120


def _binding(db, sid, incident_id):
    return db.one('SELECT i.*,a.status,s.name,s.port AS current_port,s.created,s.id,s.proto AS current_proto,'
                  's.path,s.container FROM incident_links i JOIN attacks a ON i.incident_id=a.id '
                  'JOIN services s ON s.id=i.service_id WHERE s.id=? AND i.incident_id=?', (sid, incident_id))


def _check(db, item, stamp):
    if not item or item['status'] not in ('new', 'known') or not item['last_live']:
        raise ValueError('Выберите открытое событие из действующего мониторинга сервиса.')
    peers, valid = monitoring.configured(db)
    if not valid or not peers:
        raise ValueError('Сначала задайте адреса чекеров.')
    if item['port'] != item['current_port'] or db.value(
            'SELECT count(*) FROM services WHERE port=?', (item['port'],)) != 1:
        raise ValueError('Порт должен соответствовать ровно одному сервису.')
    target = dict(item, port=item['current_port'], proto=item['current_proto'])
    if local_health.revision(target) != item['revision']:
        raise ValueError('Изменилось назначение сервиса. Проверьте новое событие.')
    if not monitoring.active(db, item['agent_id'], stamp):
        raise ValueError('Нет свежего подтверждения работы мониторинга.')
    profile = db.game('patch_checks:' + item['name']) or {}
    if (not profile.get('verified') or profile.get('agent_id') != item['agent_id']
            or profile.get('kind') not in ('records', 'tests', 'http', 'json')
            or not stamp - 60 <= profile.get('ts', 0) <= stamp
            or not db.value('SELECT ok FROM health WHERE service=?', (item['name'],))):
        raise ValueError('Нужна свежая успешная проверка сервиса с локальной политикой на том же агенте.')
    return digest(sorted(peers)), profile['kind']


def _review(db, pid, review_id):
    patch = patch_review.review(db, pid)
    if patch['status'] != 'draft' or not patch['service_path']:
        raise ValueError('Выберите черновик с указанным каталогом сервиса.')
    if review_id != patch['review_id']:
        raise ValueError('Карточка изменилась. Проверьте её заново.')
    if patch_review.unfinished(db, patch['service_id']):
        raise ValueError('Сначала завершите текущую операцию сервиса.')
    return patch


def pending(db, sid, stamp=None):
    return db.one('SELECT incident_id,patch_id,approved_by,approval_id,expires FROM incident_approvals '
                  'WHERE service_id=? AND expires>?', (sid, now() if stamp is None else stamp))


def choices(db, patch):
    sid = patch['service_id']
    stamp = now()
    result = {'approval': pending(db, sid, stamp), 'options': []}
    if patch['status'] != 'draft':
        result['triggered_by'] = db.value("SELECT i.incident_id FROM patch_jobs j "
            "JOIN tasks t ON t.id=j.task_id LEFT JOIN incident_jobs i ON t.id=i.task_id "
            "WHERE j.patch_id=? AND t.kind='apply_patch' ORDER BY j.task_id DESC LIMIT 1", (patch['id'],))
    if patch['status'] != 'draft' or result['approval']:
        return result
    options = db.all("SELECT i.incident_id,i.last_live,i.port,i.proto FROM incident_links i "
                     "JOIN attacks a ON a.id=i.incident_id WHERE i.service_id=? AND i.last_live>=? "
                     "AND a.status IN ('new','known') ORDER BY i.last_live DESC LIMIT 20",
                     (sid, stamp - APPROVAL_TTL))
    for item in options:
        try:
            _check(db, _binding(db, sid, item['incident_id']), stamp)
        except ValueError as exc:
            result['reason'] = str(exc)
        else:
            result['options'].append(item)
    if result['options']:
        result.pop('reason', None)
    return result


def details(db, incident_id):
    info = db.one('SELECT i.agent_id,i.service_id,i.port,i.proto,i.last_live,a.name AS agent '
                  'FROM incident_links i LEFT JOIN agents a ON a.id=i.agent_id WHERE incident_id=?', (incident_id,))
    if not info:
        return None
    sid = info['service_id']
    binding = _binding(db, sid, incident_id)
    if binding is None or binding['revision'] != local_health.revision(
            dict(binding, port=binding['current_port'], proto=binding['current_proto'])):
        info['service_id'] = None
        info['reason'] = 'Нет однозначной привязки к текущему сервису.'
        return info
    info['approval'] = pending(db, sid)
    info['last_job'] = db.one('SELECT p.id,p.title,p.status FROM incident_jobs i '
        'JOIN patch_jobs j ON j.task_id=i.task_id JOIN patches p ON p.id=j.patch_id '
        'WHERE i.incident_id=? AND p.service_id=? ORDER BY i.task_id DESC LIMIT 1', (incident_id, sid))
    stamp = now()
    try:
        _check(db, binding, stamp)
    except ValueError as exc:
        info['reason'] = str(exc)
    else:
        if info['last_live'] < stamp - APPROVAL_TTL:
            info['reason'] = 'Прошло больше 30 минут с последнего совпадения.'
        elif patch_review.unfinished(db, sid):
            info['reason'] = 'Сначала завершите текущую операцию сервиса.'
        else:
            info['drafts'] = db.all("SELECT id,title FROM patches WHERE service_id=? AND status='draft' "
                                     "ORDER BY id DESC LIMIT 20", (sid,))
    return info


def arm(db, pid, user, data):
    incident_id = data.get('incident_id')
    if type(incident_id) is not int or not 1 <= incident_id < 2**63:
        raise ValueError('Выберите событие мониторинга.')
    with db.write() as con:
        stamp = now()
        patch = _review(db, pid, data.get('review_id'))
        sid = patch['service_id']
        if pending(db, sid, stamp):
            raise ValueError('Для этого сервиса уже есть отложенное одобрение.')
        item = _binding(db, sid, incident_id)
        _check(db, item, stamp)
        if not stamp - APPROVAL_TTL <= item['last_live'] <= stamp:
            raise ValueError('Событие устарело. Выберите более свежее.')
        con.execute('DELETE FROM incident_approvals WHERE expires<=?', (stamp,))
        con.execute('INSERT INTO incident_approvals(service_id,incident_id,patch_id,review_id,approved_by,'
                    'approval_id,armed,expires) VALUES(?,?,?,?,?,?,?,?)',
                    (sid, incident_id, pid, patch['review_id'], user, uuid.uuid4().hex, stamp, stamp + APPROVAL_TTL))
        db.log(user, 'patch', 'Патч #%d одобрен на один повтор события #%d в течение 30 минут' % (pid, incident_id),
               ref='patch:%d' % pid, level='warn', con=con)


def cancel(db, pid, user, approval_id):
    if not isinstance(approval_id, str):
        raise ValueError('Проверьте актуальную карточку.')
    with db.write() as con:
        changed = con.execute('DELETE FROM incident_approvals WHERE patch_id=? AND approval_id=?',
                              (pid, approval_id))
        if not changed.rowcount:
            raise ValueError('Решение уже изменилось. Обновите карточку.')
        db.log(user, 'patch', 'Отложенное одобрение патча #%d отменено' % pid, ref='patch:%d' % pid, con=con)


def trigger(db, con, incident_id, observed, stamp, issue):
    decision = db.one('SELECT * FROM incident_approvals WHERE incident_id=? AND expires>? AND armed<?',
                      (incident_id, stamp, observed))
    if not decision:
        return False
    pid, sid = decision['patch_id'], decision['service_id']
    # Consume on the first fresh recurrence. A failed precondition must not
    # cause an unrelated future event to deploy a previously skipped change.
    con.execute('DELETE FROM incident_approvals WHERE service_id=?', (sid,))
    try:
        patch = _review(db, pid, decision['review_id'])
        item = _binding(db, sid, incident_id)
        policy, kind = _check(db, item, stamp)
    except (KeyError, ValueError) as exc:
        db.log('', 'patch', 'Применение патча #%d по событию пропущено. %s' % (pid, exc),
               ref='patch:%d' % pid, level='warn', con=con)
        return False
    ticket = {'id': incident_id, 'revision': item['revision'], 'policy': policy, 'checks': kind,
              'deadline': min(stamp + CLAIM_TTL, decision['expires'])}
    issue(db, con, patch, decision['approved_by'], item['agent_id'], ticket)
    return True


def valid_claim(db, task, payload):
    ticket = payload.get('incident')
    if ticket is None:
        return True
    stamp = now()
    if stamp >= ticket['deadline']:
        return False
    sid = db.value('SELECT service_id FROM patches WHERE id=?', (payload['patch_id'],))
    item = _binding(db, sid, ticket['id'])
    try:
        policy, kind = _check(db, item, stamp)
    except ValueError:
        return False
    return (item['agent_id'] == task['agent_id'] and item['revision'] == ticket['revision']
            and policy == ticket['policy'] and kind == ticket['checks'])


_UNCLAIMED = ("SELECT t.id,t.agent_id,t.payload,j.patch_id FROM tasks t JOIN patch_jobs j ON j.task_id=t.id "
              "JOIN incident_jobs i ON i.task_id=t.id WHERE t.target='vulnbox' AND t.kind='apply_patch' "
              "AND t.status='pending' AND t.agent_id IS NOT NULL")


def _skip(db, con, task, text):
    # Called under the same write lock as the claim. Running deliveries
    # must always be able to submit their outcome or recover.
    stamp, pid = now(), task['patch_id']
    con.execute("UPDATE tasks SET status='failed',result=?,updated=? WHERE id=?", (text, stamp, task['id']))
    con.execute("UPDATE patches SET status='failed',result=?,updated=? WHERE id=? AND status='approved'",
                (text, stamp, pid))
    db.log('', 'patch', 'Патч #%d пропущен. %s' % (pid, text), ref='patch:%d' % pid, level='warn', con=con)


def invalidate(db, con, user, reason, incident_id=None):
    """Reopening an event or restoring settings must not restore an old decision."""
    where, params = ('', ()) if incident_id is None else (' WHERE incident_id=?', (incident_id,))
    if con.execute('DELETE FROM incident_approvals' + where, params).rowcount:
        db.log(user, 'patch', reason + ' Ожидание повтора отменено.', level='warn', con=con)
    con.execute('UPDATE incident_links SET last_live=NULL' + where, params)
    if incident_id is None:
        db.set_game('incident_valid_from', now(), con)
    for task in db.all(_UNCLAIMED + (' AND i.incident_id=?' if params else ''), params):
        _skip(db, con, task, reason + ' Требуется новое одобрение.')


def retire_expired(db):
    if not db.one(_UNCLAIMED + ' LIMIT 1'):
        return
    with db.write() as con:
        for task in db.all(_UNCLAIMED):
            if not valid_claim(db, task, json.loads(task['payload'])):
                _skip(db, con, task, 'Условия применения по событию изменились или истёк срок. Требуется новое одобрение.')
