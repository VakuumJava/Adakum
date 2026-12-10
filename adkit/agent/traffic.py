"""Разбор трафика вулнбокса (pcap, pcapng, Ethernet/SLL) в события атак для защиты.

Событие = одно HTTP-соединение (или TCP-поток) с запросом, которое выглядит как атака:
класс уязвимости по правилам RULES, конечная точка, сигнатура для группировки и признак
«флаг ушёл в ответе». Сигнатура не зависит от случайных значений (id, токены, числа), поэтому
одна уязвимость, атакованная сотней разных значений, — одна строка в панели.

Только stdlib, Python 3.8+. Ничего не выполняет и не отправляет.
Добавить правило: допишите кортеж в RULES (id, класс, важность, регулярное выражение по
декодированному тексту запроса).
"""
import base64
import gzip
import re
import struct
from urllib.parse import parse_qs, unquote_plus

FLAG_RE_DEFAULT = r'[A-Z0-9]{31}='
MAX_FLOWS = 20000
MAX_BUFFER = 256 * 1024

RULES = [
    ('sqli-union', 'sqli', 'critical', r"(?i)union(?:\s|/\*.*?\*/)+(?:all\s+)?select"),
    ('sqli-boolean', 'sqli', 'high', r"(?i)(?:'|\")\s*(?:or|and)\s+(?:\d+\s*=\s*\d+|'[^']*'\s*=\s*')"),
    ('sqli-comment', 'sqli', 'high', r"(?i)(?:'|\")\s*(?:--|#|/\*)\s*$|admin'\s*--"),
    ('sqli-time', 'sqli', 'high', r"(?i)sleep\s*\(\s*\d|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay"),
    ('sqli-meta', 'sqli', 'high', r"(?i)information_schema|sqlite_master|load_file\s*\(|into\s+outfile"),
    ('nosqli-operator', 'nosqli', 'high', r"\$(?:ne|gt|gte|lt|lte|regex|where|in|nin)\b"),
    ('cmdi-chain', 'cmdi', 'critical', r"(?:;|\|\||&&|\|)\s*(?:id|whoami|uname|cat\s|ls\b|curl\s|wget\s|nc\s|bash\b|sh\b)"),
    ('cmdi-subst', 'cmdi', 'critical', r"\$\([^)]{1,80}\)|`[^`]{1,80}`|\$\{IFS\}"),
    ('cmdi-shell', 'cmdi', 'critical', r"/bin/(?:ba)?sh\b|nc\s+-e\b|bash\s+-i\s*>&"),
    ('lfi-traversal', 'lfi', 'high', r"(?:\.\./|\.\.\\|%2e%2e[/%5c]|%252e%252e)"),
    ('lfi-sensitive', 'lfi', 'high', r"/etc/(?:passwd|shadow|hosts)|/proc/self/|\.git/(?:config|HEAD)|\.env\b"),
    ('lfi-wrapper', 'lfi', 'high', r"(?i)php://(?:filter|input)|file://|expect://|data://text"),
    ('lfi-nullbyte', 'lfi', 'medium', r"%00|\x00"),
    ('ssti-expr', 'ssti', 'high', r"\{\{.{0,60}\}\}|\{%.{0,60}%\}|\$\{[^}]{0,60}\}|<%=.{0,60}%>"),
    ('ssti-object', 'ssti', 'critical', r"__(?:class|globals|subclasses|builtins|mro)__|lipsum|config\.items|\|attr\("),
    ('xxe-entity', 'xxe', 'high', r"(?i)<!ENTITY|<!DOCTYPE[^>]{0,200}(?:SYSTEM|PUBLIC)"),
    ('ssrf-internal', 'ssrf', 'high', r"(?i)(?:https?|gopher|dict|file)://(?:127\.|localhost|0\.0\.0\.0|169\.254\.169\.254|10\.|192\.168\.|\[::1\])"),
    ('deser-pickle', 'deser', 'critical', r"cos\nsystem|\x80\x04\x95|gASV"),
    ('deser-php', 'deser', 'high', r"O:\d{1,3}:\"[A-Za-z_]\w*\":\d+:\{"),
    ('deser-java', 'deser', 'high', r"rO0AB|\\xac\\xed\\x00\\x05"),
    ('deser-node', 'deser', 'critical', r"_\$\$ND_FUNC\$\$_|!!python/object"),
    ('xss-script', 'xss', 'high', r"(?i)<script[\s>]|<svg[^>]{0,80}onload=|<img[^>]{0,80}onerror="),
    ('xss-handler', 'xss', 'medium', r"(?i)\bon(?:error|load|mouseover|focus)\s*=|javascript:"),
    ('auth-jwt-none', 'auth', 'critical', r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*\.?"),
    ('auth-forged-role', 'auth', 'high', r"(?i)role=admin|\"admin\"\s*:\s*true|is_admin=(?:1|true)"),
    ('auth-header-bypass', 'auth', 'high', r"(?i)x-original-url:|x-forwarded-for:\s*127\.0\.0\.1|x-rewrite-url:"),
    ('proto-pollution', 'proto', 'high', r"__proto__|constructor\[prototype\]|constructor\.prototype"),
    ('upload-script', 'upload', 'high', r"(?i)filename=\"[^\"]{0,80}\.(?:php\d?|phtml|jsp|aspx?|py|sh|pl)\""),
    ('fmt-string', 'fmt', 'high', r"(?:%[0-9]*[px]){4,}|%n|%\d+\$[sdxp]"),
    ('bof-pattern', 'bof', 'high', r"(?:A{200,}|a{200,}|\x90{16,}|Aa0Aa1Aa2|aaaabaaacaaad)"),
]
_COMPILED = [(rid, vc, sev, re.compile(rx)) for rid, vc, sev, rx in RULES]
SEVERITY = {'critical': 5, 'high': 4, 'medium': 3, 'low': 2, 'info': 1}
DEFAULT_SERVICE_PORTS = {}


# ---------------------------------------------------------------- pcap / pcapng

def _packets(data):
    """Итератор (ts, linktype, bytes) по pcap или pcapng."""
    magic = data[:4]
    if magic in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d'):
        endian = '<' if magic in (b'\xd4\xc3\xb2\xa1', b'\x4d\x3c\xb2\xa1') else '>'
        nano = magic in (b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d')
        linktype = struct.unpack(endian + 'I', data[20:24])[0]
        pos = 24
        while pos + 16 <= len(data):
            sec, frac, incl, _ = struct.unpack(endian + 'IIII', data[pos:pos + 16])
            pos += 16
            if incl > 262144 * 4 or pos + incl > len(data):
                return
            ts = sec + frac / (1e9 if nano else 1e6)
            yield ts, linktype, data[pos:pos + incl]
            pos += incl
        return
    if magic == b'\x0a\x0d\x0d\x0a':
        yield from _pcapng(data)
        return
    raise ValueError('не pcap и не pcapng')


def _pcapng(data):
    pos, interfaces = 0, []
    while pos + 12 <= len(data):
        block_type = struct.unpack('<I', data[pos:pos + 4])[0]
        if block_type == 0x0A0D0D0A:
            bom = struct.unpack('<I', data[pos + 8:pos + 12])[0]
            endian = '<' if bom == 0x1A2B3C4D else '>'
        else:
            endian = '<' if struct.unpack('<I', data[8:12])[0] == 0x1A2B3C4D else '>'
            block_type = struct.unpack(endian + 'I', data[pos:pos + 4])[0]
        total = struct.unpack(endian + 'I', data[pos + 4:pos + 8])[0]
        if total < 12 or pos + total > len(data):
            return
        body = data[pos + 8:pos + total - 4]
        if block_type == 1:
            interfaces.append(struct.unpack(endian + 'H', body[:2])[0])
        elif block_type == 6 and len(body) >= 20:
            iface, hi, lo, incl = struct.unpack(endian + 'IIII', body[:16])
            ticks = (hi << 32) | lo
            linktype = interfaces[iface] if iface < len(interfaces) else 1
            yield ticks / 1e6, linktype, body[20:20 + incl]
        pos += total


def _ip_payload(linktype, frame):
    """(src, dst, proto, payload) для IPv4/IPv6 над Ethernet, SLL, SLL2 или raw."""
    offset = 0
    if linktype == 1:
        if len(frame) < 14:
            return None
        ethertype = struct.unpack('!H', frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= offset + 4:
            ethertype = struct.unpack('!H', frame[offset + 2:offset + 4])[0]
            offset += 4
    elif linktype == 113:
        offset, ethertype = 16, struct.unpack('!H', frame[14:16])[0]
    elif linktype == 276:
        offset, ethertype = 20, struct.unpack('!H', frame[0:2])[0]
    elif linktype in (101, 12):
        ethertype = 0x0800 if frame[:1] == b'\x45' else 0x86DD
    elif linktype in (0, 108):
        ethertype = 0x0800 if frame[:4] in (b'\x02\x00\x00\x00', b'\x1e\x00\x00\x00') else 0x86DD
        offset = 4
    else:
        return None
    ip = frame[offset:]
    if ethertype == 0x0800 and len(ip) >= 20 and ip[0] >> 4 == 4:
        ihl = (ip[0] & 15) * 4
        src = '.'.join(str(b) for b in ip[12:16])
        dst = '.'.join(str(b) for b in ip[16:20])
        return src, dst, ip[9], ip[ihl:]
    if ethertype == 0x86DD and len(ip) >= 40:
        src = ':'.join('%x' % v for v in struct.unpack('!8H', ip[8:24]))
        dst = ':'.join('%x' % v for v in struct.unpack('!8H', ip[24:40]))
        return src, dst, ip[6], ip[40:]
    return None


def _tcp(payload):
    if len(payload) < 20:
        return None
    sport, dport, seq = struct.unpack('!HHI', payload[:8])
    hlen = (payload[12] >> 4) * 4
    flags = payload[13]
    return sport, dport, seq, flags, payload[hlen:]


class Flow:
    __slots__ = ('ts', 'client', 'server', 'segments', 'bytes', 'closed', 'server_bytes', 'seen')

    def __init__(self, ts, client, server):
        self.ts, self.client, self.server = ts, client, server
        self.segments = {'c': {}, 's': {}}
        self.bytes = {'c': 0, 's': 0}
        self.closed = False
        self.seen = {'c': None, 's': None}


def reassemble(packets, service_ports=None):
    """Потоки по 4-кортежу: {(client, server): Flow}; клиент — тот, кто шлёт на порт сервиса."""
    flows = {}
    ports = set(service_ports or ())
    for ts, linktype, frame in packets:
        ip = _ip_payload(linktype, frame)
        if not ip or ip[2] != 6:
            continue
        src, dst, _, segment = ip
        tcp = _tcp(segment)
        if not tcp:
            continue
        sport, dport, seq, flags, data = tcp
        if ports and dport not in ports and sport not in ports:
            continue
        if (flags & 0x02) and not (flags & 0x10):
            key, direction = (src, sport, dst, dport), 'c'          # SYN: клиент
        elif ports and sport in ports and dport not in ports:
            key, direction = (dst, dport, src, sport), 's'
        elif ports and dport in ports:
            key, direction = (src, sport, dst, dport), 'c'
        else:
            key = (src, sport, dst, dport)
            direction = 'c' if (dst, dport, src, sport) not in flows else 's'
            if direction == 's':
                key = (dst, dport, src, sport)
        flow = flows.get(key)
        if flow is None:
            if len(flows) >= MAX_FLOWS:
                oldest = min(flows, key=lambda k: flows[k].ts)
                del flows[oldest]
            flow = flows[key] = Flow(ts, key[:2], key[2:])
        flow.ts = max(flow.ts, ts) if flow.bytes['c'] or flow.bytes['s'] else ts
        if flags & 0x05:
            flow.closed = True
        if data:
            segs = flow.segments[direction]
            if seq not in segs or len(segs[seq]) < len(data):
                segs[seq] = data
    return flows


def stream(segments, budget=MAX_BUFFER):
    """Соединить сегменты по порядку seq; останов на дыре; повторы и перекрытия не дублируются."""
    if not segments:
        return b''
    out, expect = bytearray(), min(segments)
    for seq in sorted(segments):
        data = segments[seq]
        if seq > expect:
            break
        skip = expect - seq
        if skip >= len(data):
            continue
        out += data[skip:]
        expect = seq + len(data)
        if len(out) >= budget:
            break
    return bytes(out[:budget])


# ---------------------------------------------------------------- HTTP

def _decode_body(headers, body):
    enc = headers.get('content-encoding', '').lower()
    if 'gzip' in enc:
        try:
            return gzip.decompress(body)[:MAX_BUFFER]
        except (OSError, EOFError, ValueError):
            return body
    return body


def _chunked(body):
    out, pos = bytearray(), 0
    while pos < len(body):
        end = body.find(b'\r\n', pos)
        if end < 0:
            break
        try:
            size = int(body[pos:end].split(b';')[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        out += body[end + 2:end + 2 + size]
        pos = end + 2 + size + 2
    return bytes(out)


def http_messages(data, request=True):
    """Разобрать последовательность HTTP-сообщений (запросов или ответов) из потока."""
    out, pos = [], 0
    while pos < len(data):
        head_end = data.find(b'\r\n\r\n', pos)
        if head_end < 0:
            break
        head = data[pos:head_end].decode('latin-1')
        lines = head.split('\r\n')
        first = lines[0]
        if request and not re.match(r'(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|TRACE|CONNECT) .+ HTTP/1\.[01]$', first):
            break
        if not request and not first.startswith('HTTP/'):
            break
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()
        body_start = head_end + 4
        if headers.get('transfer-encoding', '').lower().endswith('chunked'):
            tail = data[body_start:]
            body = _chunked(tail)
            consumed = len(tail)
        else:
            length = int(headers.get('content-length', '0') or 0) if headers.get('content-length', '0').isdigit() else 0
            body = data[body_start:body_start + length]
            consumed = length
        if not request and not headers.get('content-length') and not headers.get('transfer-encoding'):
            consumed = len(data) - body_start
            body = data[body_start:]
        out.append({'first': first, 'headers': headers, 'body': _decode_body(headers, body[:MAX_BUFFER])})
        pos = body_start + consumed
    return out


def parse_request(msg):
    # Сырые атаки иногда содержат пробелы в пути: цель — всё между методом и версией.
    method, rest = msg['first'].split(' ', 1)
    target = rest.rsplit(' ', 1)[0]
    parts = target.split('?', 1)
    path = unquote_plus(parts[0])
    query = parts[1] if len(parts) > 1 else ''
    return {'method': method, 'path': path, 'query': query, 'headers': msg['headers'],
            'body': msg['body'].decode('utf-8', 'replace')[:8192]}


# ---------------------------------------------------------------- классификация

def _decoded_variants(text):
    """Исходный текст и 2 уровня URL-декодирования (атаки часто кодируют дважды)."""
    variants = [text]
    current = text
    for _ in range(2):
        nxt = unquote_plus(current)
        if nxt == current:
            break
        variants.append(nxt)
        current = nxt
    return variants


def classify_text(text):
    """(классы, правила) для текста запроса (путь, query, тело, заголовки)."""
    vclasses, rules, seen = set(), set(), set()
    for variant in _decoded_variants(text):
        for rid, vclass, severity, rx in _COMPILED:
            if rid in seen:
                continue
            if rx.search(variant):
                seen.add(rid)
                vclasses.add(vclass)
                rules.add(rid)
    return sorted(vclasses), sorted(rules)


def classify_request(req):
    text = ' '.join([req['path'], req['query'], req['body']] +
                    [req['headers'].get(h, '') for h in ('user-agent', 'cookie', 'referer', 'x-forwarded-for', 'x-original-url')])
    return classify_text(text)


def _parameters(req):
    params = {}
    for key, values in parse_qs(req['query'], keep_blank_values=True).items():
        params[key] = values[-1]
    ctype = req['headers'].get('content-type', '')
    if 'application/x-www-form-urlencoded' in ctype:
        for key, values in parse_qs(req['body'], keep_blank_values=True).items():
            params[key] = values[-1]
    return params


_NUM = re.compile(r'\b\d+\b')
_HEXID = re.compile(r'\b[0-9a-fA-F]{16,}\b')
_UUID = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')


def _template(path):
    path = _UUID.sub('{uuid}', path)
    path = _HEXID.sub('{hex}', path)
    return _NUM.sub('{n}', path)


def signature(event):
    """12-hex группа: класс, метод, шаблон пути и имена параметров (без значений)."""
    import hashlib
    req = (event.get('requests') or [{}])[0]
    names = sorted((req.get('params') or {}).keys())
    key = '|'.join([','.join(event.get('vclasses') or []), req.get('method', ''),
                    _template(req.get('path', event.get('endpoint', ''))), ','.join(names)])
    return hashlib.sha1(key.encode('utf-8', 'replace')).hexdigest()[:12]


def analyze_pcap(path, service_ports=None, flag_regex=FLAG_RE_DEFAULT, service=None):
    """Список событий атак из pcap/pcapng. Флаги в ответах — отдельно от классов атак."""
    with open(path, 'rb') as handle:
        data = handle.read()
    if path.endswith('.gz'):
        data = gzip.decompress(data)
    ports = set(service_ports or DEFAULT_SERVICE_PORTS)
    flows = reassemble(_packets(data), ports)
    flag = re.compile(flag_regex)
    events = []
    for (client_ip, client_port, server_ip, server_port), flow in flows.items():
        if ports and server_port not in ports:
            continue
        client = stream(flow.segments['c'])
        server = stream(flow.segments['s'])
        requests = [parse_request(m) for m in http_messages(client, True)]
        responses = http_messages(server, False)
        # Флаг ищем в сыром потоке и в декодированных телах (chunked и gzip распакованы).
        haystacks = [server.decode('latin-1')] + [m['body'].decode('latin-1') for m in responses]
        flags_out = sorted({m.group() for text in haystacks for m in flag.finditer(text)})
        if not requests:
            if not flags_out and not client:
                continue
            vclasses, rules = classify_text(client.decode('latin-1')[:4096])
            if not vclasses and not flags_out:
                continue
            endpoint = 'tcp:%d' % server_port
            req_list = []
        else:
            vclasses, rules, endpoint = [], [], ''
            for req in requests:
                vc, ru = classify_request(req)
                vclasses = sorted(set(vclasses) | set(vc))
                rules = sorted(set(rules) | set(ru))
            first = requests[0]
            endpoint = '%s %s' % (first['method'], first['path'])
            req_list = [dict(r, params=_parameters(r)) for r in requests[:8]]
            if not vclasses and not flags_out:
                continue
        severity = 'critical' if flags_out else ('high' if vclasses else 'low')
        if vclasses and any(v in ('sqli', 'cmdi', 'deser', 'xxe') for v in vclasses) and severity == 'high':
            severity = 'critical'
        ev = {
            'ts': flow.ts, 'service': service or ('port-%d' % server_port), 'port': server_port,
            'src_ip': client_ip, 'src_port': client_port, 'dst_ip': server_ip,
            'proto': 'http' if requests else 'tcp', 'requests': req_list,
            'responses': [{'status': int(m['first'].split(' ')[1]) if m['first'].split(' ')[1:2] and m['first'].split(' ')[1].isdigit() else 0,
                           'headers': m['headers'], 'body_excerpt': m['body'][:2048].decode('utf-8', 'replace')}
                          for m in responses[:8]],
            'client_excerpt': '' if requests else client[:8192].decode('latin-1'),
            'server_excerpt': server[:2048].decode('latin-1'),
            'flags_out': flags_out, 'vclasses': vclasses, 'rules': rules, 'endpoint': endpoint,
            'severity': severity, 'client_bytes': len(client), 'server_bytes': len(server),
        }
        ev['signature'] = signature(ev)
        ev['summary'] = _summary(ev)
        events.append(ev)
    events.sort(key=lambda e: (-SEVERITY.get(e['severity'], 0), e['ts']))
    return events


_NAMES = {'sqli': 'SQL-инъекция', 'nosqli': 'NoSQL-инъекция', 'cmdi': 'выполнение команд ОС', 'lfi': 'обход путей / чтение файлов',
          'ssti': 'SSTI', 'xxe': 'XXE', 'ssrf': 'SSRF', 'deser': 'небезопасная десериализация', 'xss': 'XSS',
          'auth': 'обход авторизации / подделка токена', 'proto': 'загрязнение прототипов', 'upload': 'загрузка скрипта',
          'fmt': 'форматная строка', 'bof': 'переполнение буфера'}


def _summary(ev):
    classes = ', '.join(_NAMES.get(v, v) for v in ev['vclasses']) or 'неизвестный вектор'
    place = ev['endpoint']
    text = '%s в %s' % (classes, place)
    if ev['flags_out']:
        text += ' · флаг ушёл: %d' % len(ev['flags_out'])
    return text[:300]



# ---------------------------------------------------------------- повтор атаки (для игры A/D)

_TEMPLATE = '''#!/usr/bin/env python3
# Повтор перехваченной атаки: {summary}
# Источник: {source}. Проверьте перед включением: запрос повторяется дословно.
# Использование: python3 {name}.py IP_ЦЕЛИ [порт]. Флаги печатаются по одному в строке.
import base64
import http.client
import os
import re
import socket
import sys

FLAG_RE = re.compile({flag_re!r})
HOST = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else {port}
TIMEOUT = 8
ATTACK = {attack}
# Данные атаки для конкретной команды (ATTACK_DATA: JSON из фермы) переопределяют значения.
ATTACK_DATA = __import__('json').loads(os.environ.get('ATTACK_DATA', '{{}}'))


def main():
    for step in ATTACK:
        if step['kind'] == 'http':
            conn = http.client.HTTPConnection(HOST, PORT, timeout=TIMEOUT)
            conn.request(step['method'], step['path'], body=step['body'].encode('latin-1') or None,
                         headers=dict(step['headers'], Host=HOST))
            resp = conn.getresponse()
            body = resp.read().decode('latin-1')
            conn.close()
        else:
            with socket.create_connection((HOST, PORT), timeout=TIMEOUT) as sock:
                sock.sendall(base64.b64decode(step['data']))
                sock.settimeout(TIMEOUT)
                body = b''
                try:
                    while True:
                        chunk = sock.recv(65536)
                        if not chunk:
                            break
                        body += chunk
                except socket.timeout:
                    pass
            body = body.decode('latin-1')
        for flag in sorted(set(FLAG_RE.findall(body))):
            print(flag, flush=True)


if __name__ == '__main__':
    main()
'''


def exploit_template(event, flag_regex=FLAG_RE_DEFAULT, name='replay'):
    """Python-скрипт, повторяющий запросы перехваченной атаки и печатающий найденные флаги."""
    steps = []
    for req in (event.get('requests') or [])[:8]:
        headers = {k: v for k, v in (req.get('headers') or {}).items()
                   if k not in ('host', 'content-length', 'connection', 'transfer-encoding', 'accept-encoding')}
        steps.append({'kind': 'http', 'method': req.get('method', 'GET'), 'path': req.get('path', '/'),
                      'body': str(req.get('body', '')), 'headers': headers})
    if not steps and event.get('client_excerpt'):
        raw = event['client_excerpt'].encode('latin-1', 'replace')
        steps.append({'kind': 'tcp', 'data': base64.b64encode(raw).decode()})
    port = event.get('port') or 80
    return _TEMPLATE.format(summary=str(event.get('summary', ''))[:200].replace('\n', ' '),
                            source='%s:%s' % (event.get('src_ip', '?'), event.get('src_port', '?')),
                            name=name, flag_re=flag_regex, port=int(port), attack=repr(steps))
