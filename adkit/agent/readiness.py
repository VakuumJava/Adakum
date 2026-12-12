"""HTTP readiness of a service explicitly named in the local patch policy."""
import http.client
import json
import math
import socket
import threading
import time
from urllib.parse import urlsplit


MAX_BODY = 65536


class CheckError(ValueError):
    """A short reason safe to report without the URL, body or exception text."""


def _object(pairs):
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError('повторяющееся поле JSON')
    return value


def _finite(token):
    value = float(token)
    if not math.isfinite(value):
        raise ValueError('недопустимое число в JSON')
    return value


def parse_json(data):
    """Apply the same unambiguous JSON rules to the policy and HTTP payload."""
    try:
        return json.loads(data, object_pairs_hook=_object, parse_constant=_finite, parse_float=_finite)
    except (ValueError, RecursionError):
        raise ValueError('неверный JSON, повторяющиеся поля или недопустимые числа') from None


def validate(rule):
    if not isinstance(rule, dict) or not isinstance(rule.get('url'), str) or not rule['url']:
        raise ValueError('в проверке доступности нужен адрес')
    try:
        url = urlsplit(rule['url'])
        if (url.scheme not in ('http', 'https') or not url.hostname or url.port == 0
                or url.username is not None or '#' in rule['url']
                or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in rule['url'])):
            raise ValueError
    except ValueError:
        raise ValueError('health.url должен быть адресом HTTP(S) без логина и фрагмента') from None
    for key, low, high in (('attempts', 1, 10), ('status', 200, 299), ('timeout_ms', 1, 10000),
                           ('interval_ms', 0, 3000), ('successes', 1, rule.get('attempts', 3))):
        if key in rule and (type(rule[key]) is not int or not low <= rule[key] <= high):
            raise ValueError('health.%s должен быть целым числом от %d до %d' % (key, low, high))
    if 'monitor' in rule and type(rule['monitor']) is not bool:
        raise ValueError('health.monitor должен быть логическим значением')
    for key in ('json_equals', 'baseline_json_equals'):
        if key in rule and (not isinstance(rule[key], dict) or not rule[key]):
            raise ValueError('health.%s должен быть непустым объектом' % key)


def _equal(actual, expected):
    # Python treats True == 1, including inside lists and dictionaries.
    if type(actual) is not type(expected):
        return False
    if isinstance(expected, dict):
        return actual.keys() == expected.keys() and all(_equal(actual[k], v) for k, v in expected.items())
    if isinstance(expected, list):
        return len(actual) == len(expected) and all(_equal(x, y) for x, y in zip(actual, expected))
    return actual == expected


def _check_body(response, expected):
    length = response.length
    if length is not None and length > MAX_BODY:
        raise CheckError('ответ больше 64 КиБ')
    body = response.read(MAX_BODY + 1)
    if len(body) > MAX_BODY:
        raise CheckError('ответ больше 64 КиБ')
    if length is not None and length != len(body):
        raise CheckError('неполный ответ HTTP')
    try:
        obj = parse_json(body)
        matches = isinstance(obj, dict) and all(k in obj and _equal(obj[k], v) for k, v in expected.items())
    except (ValueError, RecursionError):
        raise CheckError('неверный JSON') from None
    if not matches:
        raise CheckError('ответ JSON не соответствует ожиданиям')


def _interrupt(sock):
    # A per-read socket timeout alone allows an indefinitely slow trickle.
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def probe(rule, baseline=False):
    """One direct GET. No proxy, redirects, cookies or service response text in reports."""
    url = urlsplit(rule['url'])
    path = (url.path or '/') + ('?' + url.query if url.query else '')
    expected = rule.get('baseline_json_equals' if baseline else 'json_equals')
    timeout = rule.get('timeout_ms', 3000) / 1000
    deadline = time.monotonic() + timeout
    connection = http.client.HTTPSConnection if url.scheme == 'https' else http.client.HTTPConnection
    conn = connection(url.hostname, url.port, timeout=timeout)
    timer = None
    try:
        conn.connect()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        timer = threading.Timer(remaining, _interrupt, args=(conn.sock,))
        timer.daemon = True
        timer.start()
        conn.request('GET', path, headers={'Connection': 'close', 'Cache-Control': 'no-cache'})
        with conn.getresponse() as response:
            if response.status != rule.get('status', 200):
                raise CheckError('HTTP %d вместо %d' % (response.status, rule.get('status', 200)))
            if expected:
                _check_body(response, expected)
            if time.monotonic() >= deadline:
                raise TimeoutError
            return 'HTTP %d%s' % (response.status, ', JSON проверен' if expected else '')
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if isinstance(exc, (socket.timeout, TimeoutError)) or time.monotonic() >= deadline:
            raise CheckError('истекло время проверки') from None
        if isinstance(exc, CheckError):
            raise
        raise CheckError('нет корректного HTTP-ответа') from None
    finally:
        if timer:
            timer.cancel()
        conn.close()


def health(profile, semantic=True):
    """Require an unbroken streak within one bounded set of attempts."""
    rule = profile.get('health')
    if not rule:
        return
    validate(rule)
    attempts, required = rule.get('attempts', 3), rule.get('successes', 1)
    consecutive, reason = 0, 'недостаточно последовательных успешных ответов'
    for attempt in range(attempts):
        try:
            detail = probe(rule, baseline=not semantic)
            consecutive += 1
            if consecutive >= required:
                return detail
        except CheckError as exc:
            consecutive = 0
            reason = str(exc)
        if consecutive + attempts - attempt - 1 < required:
            break
        time.sleep(rule.get('interval_ms', 200) / 1000)
    raise CheckError('health-check не прошёл (%s, попыток %d)' % (reason, attempt + 1))
