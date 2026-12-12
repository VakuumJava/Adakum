"""Server-side receipt times and operator-supplied checker addresses."""
from ..common.incidents import address
from .db import now

HEARTBEAT_TTL = 60
LABELS = {
    'unknown': 'Нет отчёта',
    'disabled': 'Выключен',
    'starting': 'Запускается',
    'waiting': 'Ожидает данных',
    'active': 'Работает',
    'unavailable': 'Не запустился',
    'stopped': 'Остановлен',
    'stalled': 'Обработка зависла',
    'stale': 'Связь потеряна',
    'processing_error': 'Ошибка обработки',
    'delivery_error': 'Ошибка доставки',
}
ERRORS = ('unavailable', 'stopped', 'stalled', 'stale', 'processing_error', 'delivery_error')


def checker_ips(raw):
    """Only exact network peers. Never trust event tags, HTTP headers or ranges."""
    if not isinstance(raw, str) or len(raw) > 2000:
        raise ValueError('Нужен список IP-адресов чекеров до 2000 символов.')
    result = set()
    for value in raw.replace(',', ' ').split():
        ip = address(value)
        if not ip:
            raise ValueError('Укажите отдельные адреса IPv4 или IPv6 без маски, порта и имени хоста.')
        result.add(ip)
    return result


def configured(db):
    try:
        return checker_ips(db.meta('s.checker_ips', '')), True
    except ValueError:
        # Old installations may contain unchecked settings. Retain their alerts.
        return set(), False


def heartbeat(db, agent, data):
    if not isinstance(data, dict):
        raise ValueError('Некорректный отчёт мониторинга.')
    state, age = data.get('state'), data.get('processed_age')
    pending, dropped = data.get('pending', 0), data.get('dropped', 0)
    if (type(pending) is not int or not 0 <= pending <= 4000 or
            type(dropped) is not int or not 0 <= dropped < 2**63):
        raise ValueError('Некорректный размер очереди мониторинга.')
    if not isinstance(state, str) or state not in LABELS or state in ('stale', 'unknown'):
        raise ValueError('Неизвестное состояние мониторинга.')
    if age is not None and (type(age) is not int or not 0 <= age <= 31536000):
        raise ValueError('Некорректный возраст последнего наблюдения.')
    if state == 'active' and age is None:
        raise ValueError('Агент не указал возраст последнего наблюдения.')
    with db.write() as con:
        stamp = now()
        previous = db.one('SELECT state,seen,dropped FROM traffic_monitor WHERE agent_id=?', (agent['id'],)) or {}
        prior = previous.get('state')
        if previous.get('seen') and stamp - previous['seen'] > HEARTBEAT_TTL:
            prior = 'stale'
        con.execute('INSERT INTO traffic_monitor(agent_id,state,seen,processed,pending,dropped) VALUES(?,?,?,?,?,?) '
                    'ON CONFLICT(agent_id) DO UPDATE SET state=excluded.state,seen=excluded.seen,'
                    'processed=excluded.processed,pending=excluded.pending,dropped=excluded.dropped',
                    (agent['id'], state, stamp, stamp - age if age is not None else None, pending, dropped))
        if dropped and not previous.get('dropped'):
            db.log(agent['name'], 'agent', 'Очередь мониторинга переполнена. Часть событий потеряна.',
                   level='alert', con=con)
        if state != prior and (state in ERRORS or prior in ERRORS):
            db.log(agent['name'], 'agent', 'Мониторинг ответов · ' + LABELS[state].lower(),
                   level='warn' if state != 'active' else 'ok', con=con)
    return {'ok': True, 'changed': state != prior}


def active(db, agent_id, stamp):
    return bool(db.value("SELECT 1 FROM traffic_monitor m JOIN agents a ON m.agent_id=a.id "
                         "WHERE a.id=? AND a.kind='vulnbox' AND a.revoked=0 AND m.state='active' "
                         "AND m.seen BETWEEN ? AND ? AND m.processed BETWEEN ? AND ?",
                         (agent_id, stamp - HEARTBEAT_TTL, stamp, stamp - 120, stamp)))


def summary(db, stamp=None):
    stamp = now() if stamp is None else stamp
    agents = db.all("SELECT a.id,a.name,m.state,m.seen,m.processed,COALESCE(m.excluded,0) AS excluded,"
                    "COALESCE(m.pending,0) AS pending,COALESCE(m.dropped,0) AS dropped "
                    "FROM agents a LEFT JOIN traffic_monitor m ON m.agent_id=a.id "
                    "WHERE a.kind='vulnbox' AND a.revoked=0 ORDER BY a.id")
    trusted, valid = configured(db)
    for item in agents:
        if item['seen'] is None:
            item['state'] = 'unknown'
        elif stamp - item['seen'] > HEARTBEAT_TTL:
            item['state'] = 'stale'
        elif item['state'] == 'active' and (item['processed'] is None or stamp - item['processed'] > 120):
            item['state'] = 'waiting'
        item['label'] = LABELS.get(item['state'], LABELS['unknown'])
    return {'agents': agents, 'active': sum(r['state'] == 'active' for r in agents),
            'excluded': sum(r['excluded'] for r in agents), 'checker_count': len(trusted), 'valid': valid}
