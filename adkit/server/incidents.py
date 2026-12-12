"""Aggregate anonymized incident metadata and suppress trusted checker noise."""
import json
import re

from ..common.incidents import digest, metadata
from . import incident_response, local_health, monitoring
from .db import now


def _catalog(db):
    by_port = {}
    for row in db.all('SELECT id,created,name,port,proto,path,container FROM services WHERE port IS NOT NULL'):
        port = row['port']
        by_port[port] = None if port in by_port else row
    return by_port


def _store(db, con, agent, event, service, live, stamp, game_start):
    port, proto = event['port'], event['proto']
    sid = service['id'] if service else None
    revision = local_health.revision(service) if service else None
    name = service['name'] if service else 'port-%d' % port if port else 'Не привязан'
    sig = digest('incident-v1', agent['id'], revision, port, proto, event['signature'])
    if game_start:
        sig = digest(game_start, sig)
    count = event['match_count']
    observed = min(event['ts'] or stamp, stamp)
    previous = db.one('SELECT id,flags_out,status,last_ts FROM attacks WHERE signature=?', (sig,))
    endpoint = '%s · %s' % (proto.upper(), port or 'порт неизвестен')
    summary = 'Возможная утечка' if count or (previous and previous['flags_out']) else 'Событие мониторинга'
    sample = json.dumps({'schema': 2, 'port': port, 'proto': proto})
    if previous:
        aid = previous['id']
        con.execute("UPDATE attacks SET count=count+1, first_ts=MIN(first_ts,?),last_ts=MAX(last_ts,?),"
                    "flags_out=flags_out+?,summary=?,severity=CASE WHEN ?>0 THEN 'critical' ELSE severity END "
                    "WHERE id=?", (observed, observed, count, summary, count, aid))
    else:
        aid = con.execute("INSERT INTO attacks(signature,service,endpoint,vclasses,rules,summary,severity,"
                          "first_ts,last_ts,count,flags_out,sources,sample) VALUES(?,?,?,'','',?,?,?,?,1,?,'{}',?)",
                          (sig, name, endpoint, summary, event['severity'], observed, observed, count, sample)).lastrowid
        con.execute('INSERT INTO incident_links(incident_id,agent_id,service_id,revision,port,proto) VALUES(?,?,?,?,?,?)',
                    (aid, agent['id'], sid, revision, port, proto))
    if live and (not previous or previous['status'] != 'ignored'):
        con.execute('UPDATE incident_links SET last_live=MAX(COALESCE(last_live,0),?) WHERE incident_id=?',
                    (observed, aid))
    reopened = bool(live and previous and previous['status'] == 'patched' and observed > previous['last_ts'])
    if reopened:
        con.execute("UPDATE attacks SET status='new' WHERE id=?", (aid,))
        summary = 'Повтор после закрытия'
    alert = reopened or bool(count and not (previous and previous['flags_out']))
    if not previous or alert:
        db.log(agent['name'], 'incident', '%s · %s · событие #%d' % (summary, name, aid),
               ref='attack:%d' % aid, level='alert' if alert else 'warn', con=con)
    return aid, not previous, alert


def record(db, agent, body, issue):
    if not isinstance(body, dict) or not isinstance(body.get('events'), list) or len(body['events']) > 2000:
        raise ValueError('Ожидается до 2000 событий.')
    batch = body.get('batch')
    if batch is not None and (not isinstance(batch, str) or not re.fullmatch('[0-9a-f]{32}', batch)):
        raise ValueError('Некорректный идентификатор отчёта.')
    if type(body.get('live', False)) is not bool:
        raise ValueError('Неверное обозначение источника событий.')
    result = dict(new=0, flag_alerts=0, excluded=0, rejected=0, duplicates=0, accepted=0, triggered=0)
    with db.write() as con:
        stamp = now()
        trusted, valid = monitoring.configured(db)
        game_start = db.game('sla_reset_at', 0)
        earliest = max(stamp - incident_response.SIGNAL_TTL, db.game('incident_valid_from', 0))
        catalog = _catalog(db)
        aid = agent['id']
        live_report = bool(valid and trusted and aid and batch and body.get('live'))
        con.execute('DELETE FROM incident_receipts WHERE ts<?', (stamp - 86400,))
        for position, raw in enumerate(body['events']):
            row = metadata(raw)
            if row is None:
                result['rejected'] += 1
                continue
            # Deduplicate both a POST retry and a second batch containing the
            # same observation. The database holds no peer IP or response data.
            if row['ts'] is not None or batch:
                key = digest(aid, row['signature'], row['port'], row['proto'], row['src_ip'],
                             row['ts'] if row['ts'] is not None else (batch, position))
                if not con.execute('INSERT OR IGNORE INTO incident_receipts(fingerprint,ts) VALUES(?,?)',
                                   (key, stamp)).rowcount:
                    result['duplicates'] += 1
                    continue
            if row['src_ip'] in trusted:
                result['excluded'] += 1
                continue
            service = catalog.get(row['port'])
            fresh = bool(live_report and service and row['match_count'] and row['src_ip'] and row['ts']
                         and earliest <= row['ts'] <= stamp)
            if fresh:
                # A processed report after idle can precede the next heartbeat.
                # Never revive a missing, disabled or failed worker.
                con.execute("UPDATE traffic_monitor SET state='active',processed=? WHERE agent_id=? "
                            "AND state IN ('active','waiting') AND seen BETWEEN ? AND ?",
                            (stamp, aid, stamp - monitoring.HEARTBEAT_TTL, stamp))
            live = fresh and monitoring.active(db, aid, stamp)
            incident_id, new, alert = _store(db, con, agent, row, service, live, stamp, game_start)
            result['accepted'] += 1
            result['new'] += int(new)
            result['flag_alerts'] += int(alert)
            if fresh and incident_response.trigger(db, con, incident_id, row['ts'], stamp, issue):
                result['triggered'] += 1
        if aid and result['excluded']:
            con.execute('INSERT INTO traffic_monitor(agent_id,excluded) VALUES(?,?) '
                        'ON CONFLICT(agent_id) DO UPDATE SET excluded=traffic_monitor.excluded+excluded.excluded',
                        (aid, result['excluded']))
        con.execute('DELETE FROM incident_receipts WHERE id<=(SELECT id FROM incident_receipts '
                    'ORDER BY id DESC LIMIT 1 OFFSET 50000)')
    return result
