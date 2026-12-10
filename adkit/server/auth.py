"""Пароль команды, сессии браузера, токены агентов и ограничение попыток входа."""
import base64
import hashlib
import hmac
import secrets
import threading
import time

SESSION_TTL = 7 * 24 * 3600
LOGIN_WINDOW = 300
LOGIN_ATTEMPTS = 10
AGENT_KINDS = ('vulnbox', 'farm')


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return 'scrypt$%s$%s' % (base64.b64encode(salt).decode(), base64.b64encode(digest).decode())


def check_password(password, stored):
    try:
        kind, salt, digest = stored.split('$')
        if kind != 'scrypt':
            return False
        probe = hash_password(password, base64.b64decode(salt))
        return hmac.compare_digest(probe, stored)
    except (ValueError, TypeError):
        return False


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def new_token(prefix):
    return '%s_%s' % (prefix, secrets.token_urlsafe(32))


class Limiter:
    """Не больше LOGIN_ATTEMPTS неудачных входов с адреса за LOGIN_WINDOW секунд."""

    def __init__(self):
        self.lock = threading.Lock()
        self.failures = {}

    def blocked(self, ip):
        with self.lock:
            stamps = [t for t in self.failures.get(ip, []) if t > time.time() - LOGIN_WINDOW]
            self.failures[ip] = stamps
            return len(stamps) >= LOGIN_ATTEMPTS

    def fail(self, ip):
        with self.lock:
            self.failures.setdefault(ip, []).append(time.time())
            if len(self.failures) > 10000:
                self.failures.clear()

    def reset(self, ip):
        with self.lock:
            self.failures.pop(ip, None)


def ensure_password(db, env_password=None):
    """Пароль команды: из переменной окружения или сгенерированный. Возвращает новый пароль
    (только если его сгенерировали сейчас), чтобы показать его один раз в логе."""
    stored = db.meta('password')
    if env_password:
        if not stored or not check_password(env_password, stored):
            db.set_meta('password', hash_password(env_password))
        return None
    if stored:
        return None
    password = secrets.token_urlsafe(12)
    db.set_meta('password', hash_password(password))
    return password


def login(db, name, password, ip):
    stored = db.meta('password')
    if not stored or not check_password(password, stored):
        return None
    now = time.time()
    with db.write() as con:
        row = con.execute('SELECT id FROM users WHERE name=?', (name,)).fetchone()
        if row:
            user_id = row[0]
            con.execute('UPDATE users SET last_seen=? WHERE id=?', (now, user_id))
        else:
            palette = ['#5eead4', '#f9a8d4', '#fcd34d', '#93c5fd', '#c4b5fd', '#86efac', '#fda4af', '#fdba74']
            color = palette[int(hashlib.sha1(name.encode()).hexdigest(), 16) % len(palette)]
            user_id = con.execute('INSERT INTO users(name, color, created, last_seen) VALUES(?, ?, ?, ?)',
                                  (name, color, now, now)).lastrowid
        token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        con.execute('INSERT INTO sessions(token_hash, user_id, csrf, created, last_seen, ip) VALUES(?, ?, ?, ?, ?, ?)',
                    (token_hash(token), user_id, csrf, now, now, ip))
        con.execute('DELETE FROM sessions WHERE last_seen < ?', (now - SESSION_TTL,))
    return token, csrf


def session_user(db, token):
    if not token:
        return None
    row = db.one('SELECT s.csrf, s.last_seen, u.id, u.name, u.color FROM sessions s JOIN users u ON u.id=s.user_id '
                 'WHERE s.token_hash=?', (token_hash(token),))
    if not row or row['last_seen'] < time.time() - SESSION_TTL:
        return None
    if row['last_seen'] < time.time() - 60:
        with db.write() as con:
            con.execute('UPDATE sessions SET last_seen=? WHERE token_hash=?', (time.time(), token_hash(token)))
            con.execute('UPDATE users SET last_seen=? WHERE id=?', (time.time(), row['id']))
    return {'id': row['id'], 'name': row['name'], 'color': row['color'], 'csrf': row['csrf']}


def logout(db, token):
    db.run('DELETE FROM sessions WHERE token_hash=?', (token_hash(token or ''),))


def create_agent(db, name, kind):
    if kind not in AGENT_KINDS:
        raise ValueError('тип агента: vulnbox или farm')
    token = new_token('adk' + kind[0])
    db.run('INSERT INTO agents(name, kind, token_hash, created, last_seen, info) VALUES(?, ?, ?, ?, 0, ?)',
           (name, kind, token_hash(token), time.time(), '{}'))
    return token


def agent_by_token(db, token):
    if not token:
        return None
    row = db.one('SELECT id, name, kind, last_seen FROM agents WHERE token_hash=? AND revoked=0', (token_hash(token),))
    if row and row['last_seen'] < time.time() - 15:
        db.run('UPDATE agents SET last_seen=? WHERE id=?', (time.time(), row['id']))
    return row
