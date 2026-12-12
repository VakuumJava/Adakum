"""Delivery of approved patch jobs. Persist the outcome before acknowledging it."""
import json
from itertools import islice
from pathlib import Path
import re
import time
import uuid

from . import patching


def _execute(kind, payload):
    from . import cli
    try:
        if kind == 'apply_patch':
            return cli.apply_patch(payload)
        if kind == 'revert_patch':
            return cli.revert_patch(payload)
        return 'failed', 'неизвестная задача'
    except Exception as exc:
        return 'failed', 'ошибка обработки патча (%s)' % type(exc).__name__


def _save(path, state):
    patching.atomic(path, json.dumps(state, ensure_ascii=False).encode())


def _poll(panel, backups):
    # If the panel committed a result and the reply was lost, a finished
    # delivery no longer appears among runnable jobs. Confirm it explicitly.
    ids = (match[1] for p in backups.glob('.job-*.json')
           if (match := re.fullmatch(r'\.job-([0-9a-f]{32})\.json', p.name)))
    receipts = list(islice(ids, 50))
    path = '/agent/tasks?resume=1'
    if receipts:
        path += '&receipts=' + ','.join(receipts)
    for job in panel.get(path):
        if not job.get('acknowledged'):
            yield job
            continue
        delivery = job.get('delivery')
        if delivery not in receipts or job.get('status') not in ('done', 'failed'):
            continue
        receipt = backups / ('.job-' + delivery + '.json')
        try:
            state = json.loads(patching.read(receipt) or b'{}')
            if not isinstance(state, dict):
                continue
            # A conditional task can expire between a poll and the claim.
            # Only discard a matching pending claim that never wrote a file.
            cancelled = (job.get('unclaimed') and job['status'] == 'failed' and state.get('status') == 'claiming')
            if cancelled or state.get('status') == job['status']:
                receipt.unlink(missing_ok=True)
        except (OSError, ValueError):
            # An unreadable receipt is not evidence of a matching result.
            continue


def _deliver(panel, job, backups):
    endpoint = '/agent/tasks/%d' % job['id']
    delivery = job.get('delivery')
    payload = json.loads(job.get('payload') or '{}')
    if not isinstance(payload, dict):
        raise ValueError('в задании нужен объект параметров')
    # Older panels have no delivery identifier or recovery API.
    if not delivery:
        panel.post(endpoint, {'status': 'running'})
        status, result = _execute(job['kind'], payload)
        panel.post(endpoint, {'status': status, 'result': result})
        return status

    if not isinstance(delivery, str) or not re.fullmatch('[0-9a-f]{32}', delivery):
        raise ValueError('неверный номер доставки')
    receipt = backups / ('.job-' + delivery + '.json')
    data = patching.read(receipt)
    if data is None:
        if job.get('status') == 'running':
            raise ValueError('нет локального журнала уже принятого задания')
        state = {'claim': uuid.uuid4().hex, 'status': 'claiming'}
        _save(receipt, state)
    else:
        state = json.loads(data)
        if (not isinstance(state, dict) or state.get('status') not in ('claiming', 'running', 'done', 'failed')
                or not isinstance(state.get('claim'), str) or not re.fullmatch('[0-9a-f]{32}', state['claim'])):
            raise ValueError('повреждён журнал доставки')

    identity = {'delivery': delivery, 'claim': state['claim']}
    if state['status'] in ('claiming', 'running'):
        # No file change until this specific claim has been accepted by the panel.
        ack = panel.post(endpoint, dict(identity, status='running'))
        started = time.monotonic()
        payload['_delivery'] = delivery
        payload['_resume'] = state['status'] == 'running'
        if not payload['_resume']:
            state['server_time'] = ack.get('server_time')
        state['status'] = 'running'
        _save(receipt, state)
        status, result = _execute(job['kind'], payload)
        state.update(status=status, result=str(result)[:20000])
        if job['kind'] == 'apply_patch' and status == 'failed':
            state['needs_recovery'] = patching.needs_recovery(payload, backups)
        if state.get('server_time') and status == 'done' and job['kind'] == 'apply_patch':
            elapsed = 0 if payload['_resume'] else time.monotonic() - started
            state['finished_at'] = state['server_time'] + elapsed
        _save(receipt, state)
    panel.post(endpoint, dict(identity, status=state['status'], result=state['result'],
                              finished_at=state.get('finished_at'),
                              needs_recovery=state.get('needs_recovery', False)))
    receipt.unlink(missing_ok=True)
    return state['status']


def sync_once(panel, log=print, stop=None):
    from .cli import backup_root
    backups = Path(backup_root()).resolve()
    failed = False
    for job in _poll(panel, backups):
        if stop is not None and stop.is_set():
            break
        try:
            if job.get('delivery'):
                # Never create the receipt inside the service. Share one dispatch
                # lock between the CLI and supervisor using the same backup store.
                payload = json.loads(job.get('payload') or '{}')
                if not isinstance(payload, dict) or not payload.get('path'):
                    raise ValueError('не указан каталог сервиса')
                root = Path(payload['path']).resolve()
                if backups == root or root in backups.parents:
                    raise ValueError('журнал должен находиться вне каталога сервиса')
                backups.mkdir(parents=True, exist_ok=True, mode=0o700)
                with patching.locked(backups, backups):
                    status = _deliver(panel, job, backups)
            else:
                status = _deliver(panel, job, backups)
            log('задача #%d %s: %s' % (job['id'], job['kind'], status))
            failed |= status == 'failed'
        except (OSError, ValueError, KeyError, TypeError) as exc:
            log('задание #%d не подтверждено: %s' % (job['id'], exc))
            failed = True
    return int(failed)
