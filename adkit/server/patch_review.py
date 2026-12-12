"""Review the exact delivery destination and the two rounds after a patch."""
import hashlib
import json

from .db import now


CHECK_KINDS = ('records', 'tests', 'json', 'http', 'none', 'error')
FAILURES = (102, 103, 104)

# Both the poll and the transactional claim must see the same queue rules.
# A service can have multiple approvals. Schedule one at a time, give recovery
# priority, and keep independent services runnable even when one is blocked.
_READY = """
SELECT t.id,t.kind,t.payload,t.status,j.delivery
FROM tasks t LEFT JOIN patch_jobs j ON j.task_id=t.id LEFT JOIN patches p ON p.id=j.patch_id
WHERE t.target='vulnbox' AND t.status='pending' AND (t.agent_id IS NULL OR t.agent_id=?)
AND (j.task_id IS NULL OR (p.id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM patches other
    WHERE other.service_id=p.service_id AND other.id<>p.id
    AND other.status IN ('approved','applying','revert_requested','recovery_required','failed') AND (
        (t.kind='apply_patch' AND (other.status IN ('revert_requested','recovery_required')
            OR (other.status='failed' AND other.applied_at IS NOT NULL)))
        OR EXISTS (
            SELECT 1 FROM patch_jobs link JOIN tasks earlier ON earlier.id=link.task_id
            WHERE link.patch_id=other.id AND (earlier.status='running' OR
                (earlier.status='pending' AND earlier.kind=t.kind AND earlier.id<t.id))
        )
    )
)))
"""


def jobs(db, agent_id, resume):
    active = []
    if resume:
        active = db.all("SELECT t.id,t.kind,t.payload,t.status,j.delivery FROM tasks t "
                        "JOIN patch_jobs j ON j.task_id=t.id WHERE t.target='vulnbox' AND t.status='running' "
                        "AND t.agent_id=? AND j.claim<>'' ORDER BY t.id LIMIT 20", (agent_id,))
    return active + db.all(_READY + " ORDER BY t.id LIMIT ?", (agent_id, 20 - len(active)))


def ready(db, agent_id, task_id):
    return db.one(_READY + " AND t.id=?", (agent_id, task_id)) is not None


def unfinished(db, service_id):
    return db.value("SELECT 1 FROM patches WHERE service_id=? AND (status IN "
                    "('approved','applying','revert_requested','recovery_required') "
                    "OR (status='failed' AND applied_at IS NOT NULL)) LIMIT 1", (service_id,))


def checks_for(db, service):
    report = db.game('patch_checks:' + service) or {}
    if report.get('kind') not in CHECK_KINDS:
        return 'unknown'
    if now() - report.get('ts', 0) > 60:
        return 'stale'
    return report['kind']


def application_job(db, pid):
    return db.one("SELECT j.forcad_task,j.delivery,t.payload,t.agent_id,a.name AS agent FROM patch_jobs j "
                  "JOIN tasks t ON t.id=j.task_id LEFT JOIN agents a ON a.id=t.agent_id "
                  "WHERE j.patch_id=? AND t.kind='apply_patch' AND t.status IN ('done','failed') "
                  "ORDER BY j.task_id DESC LIMIT 1", (pid,))


def review(db, pid):
    row = db.one('SELECT p.*, s.name AS service, s.path AS service_path, s.compose, s.container, '
                 's.forcad_task FROM patches p JOIN services s ON s.id=p.service_id WHERE p.id=?', (pid,))
    if not row:
        raise KeyError('патч не найден')
    row['patch_checks'] = checks_for(db, row['service'])
    if row['applied_at'] or row['status'] in ('recovery_required', 'revert_requested'):
        job = application_job(db, pid)
        if job:
            original = json.loads(job['payload'])
            row['delivery_target'] = {'agent': job['agent'], 'service': original['service'],
                                      'path': original['path'], 'container': original['container']}
            row['target_id'] = job['delivery']
    # The digest binds the approval to a snapshot, not to a particular browser.
    snapshot = json.dumps(row, sort_keys=True, separators=(',', ':')).encode()
    row['review_id'] = hashlib.sha256(snapshot).hexdigest()
    return row


def watch(db, patch, current):
    """Count exactly N+1 and N+2. Repeated observations never fill a missing round."""
    if (patch['status'] != 'applied' or not patch['applied_at']
            or patch['applied_at'] < db.game('sla_reset_at', 0)):
        return None
    # Follow the original mapping even if the operator later edits the service.
    task = db.value('SELECT forcad_task FROM patch_jobs WHERE patch_id=? ORDER BY task_id DESC LIMIT 1',
                    (patch['id'],)) or patch.get('forcad_task') or patch['service']
    start = patch['applied_round']
    if start is None:
        # No scoreboard at apply time. Use the first observed round for this service.
        first = db.value("SELECT round FROM sla WHERE service=? AND source='forcad' AND ts>=? "
                         "ORDER BY ts,round LIMIT 1",
                         (task, patch['applied_at']))
        if first is None:
            return {'state': 'waiting', 'service': task, 'rounds': []}
        start = first - 1
    codes = {row['round']: row['status'] for row in db.all(
        "SELECT round,status FROM sla WHERE service=? AND source='forcad' AND round IN (?,?) AND ts>=?",
        (task, start + 1, start + 2, patch['applied_at']))}
    rounds = []
    for n in (start + 1, start + 2):
        code = codes.get(n)
        status = ('up' if code == 101 else 'failed' if code in FAILURES else
                  'unknown' if n in codes else 'missing' if current > n else 'waiting')
        rounds.append({'round': n, 'code': code, 'state': status})
    states = {r['state'] for r in rounds}
    state = ('failed' if 'failed' in states else 'ok' if states == {'up'} else
             'incomplete' if states & {'unknown', 'missing'} else 'waiting')
    return {'state': state, 'service': task, 'rounds': rounds}
