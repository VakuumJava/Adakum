"""Check the training service with a record created by this test, on loopback only."""
import http.client
import json
import os
from pathlib import Path
import secrets
import sys


def profile(name, port, root=None, script='/app/lab/record_check.py'):
    return {'root': str(root or '/services/' + name), 'timeout': 15,
            'record_check': ['python3', '-IB', str(script), str(port)],
            'health': {'url': 'http://127.0.0.1:%d/health' % port, 'status': 200, 'attempts': 5,
                       'monitor': True, 'baseline_json_equals': {'ok': True, 'service': name},
                       'json_equals': {'ok': True, 'service': name}}}


def request(port, path, body=None, access=None):
    conn = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    headers = {'Content-Type': 'application/json'}
    if access:
        headers['Authorization'] = 'Bearer ' + access
    try:
        conn.request('POST' if body else 'GET', path, json.dumps(body) if body else None, headers)
        response = conn.getresponse()
        if response.status != (201 if body else 200):
            raise ValueError('response status')
        return json.loads(response.read(65537))
    finally:
        conn.close()


def verify(port, record):
    data = request(port, '/records/' + record['id'], access=record['capability'])
    if data.get('content') != record['content']:
        raise ValueError('record content')


def check(port, phase, state):
    if request(port, '/ping').get('value') != 'pong':
        return 2
    if phase != 'before':
        verify(port, json.loads(state.read_text()))
    text = 'adkit check ' + secrets.token_hex(12)
    item = request(port, '/records', {'content': text})
    record = {'id': item['id'], 'capability': item['capability'], 'content': text}
    verify(port, record)
    if phase == 'before':
        state.write_text(json.dumps(record))
    return 0


if __name__ == '__main__':
    try:
        sys.exit(check(int(sys.argv[1]), os.environ['ADKIT_CHECK_PHASE'], Path(os.environ['ADKIT_CHECK_STATE'])))
    except (OSError, KeyError, ValueError, TypeError, http.client.HTTPException):
        sys.exit(1)
