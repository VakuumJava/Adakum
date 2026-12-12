"""A metadata-only boundary for events already reported by the local agent."""
import hashlib
import ipaddress
import json


def address(value):
    if not isinstance(value, str) or '%' in value or len(value) > 45:
        return ''
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return ''
    ip = getattr(ip, 'ipv4_mapped', None) or ip
    return '' if ip.is_unspecified or ip.is_multicast else str(ip)


def digest(*values):
    return hashlib.sha256(json.dumps(values, separators=(',', ':')).encode()).hexdigest()


def metadata(event):
    """Allowlist scalars. Never send the original request, response, labels or matches."""
    if not isinstance(event, dict):
        return None
    signature = event.get('signature')
    if not isinstance(signature, str) or not 1 <= len(signature) <= 256:
        return None
    count = event.get('match_count')
    if count is None:
        legacy = event.get('flags_out', [])
        if not isinstance(legacy, list):
            return None
        count = len(legacy)
    if type(count) is not int or not 0 <= count <= 1_000_000:
        return None
    stamp = event.get('ts')
    if type(stamp) not in (int, float) or not 0 < stamp < 1e11:
        stamp = None
    port = event.get('port')
    if type(port) is not int or not 1 <= port <= 65535:
        port = None
    severity = event.get('severity')
    return {
        'signature': digest(signature), 'ts': stamp, 'port': port,
        'src_ip': address(event.get('src_ip')), 'match_count': count,
        'proto': 'http' if event.get('proto') == 'http' else 'tcp',
        'severity': 'critical' if count else severity if severity in ('low', 'medium', 'high', 'critical') else 'high',
    }


def reports(events, live=False):
    """Cap request sizes and keep one identifier through transport retries."""
    import uuid
    rows = []
    for event in events:
        row = metadata(event)
        if row:
            rows.append(row)
        if len(rows) == 500:
            yield {'batch': uuid.uuid4().hex, 'live': live, 'events': rows}
            rows = []
    if rows:
        yield {'batch': uuid.uuid4().hex, 'live': live, 'events': rows}
