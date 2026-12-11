#!/usr/bin/env python3
"""ForcAD functional checker: create and read its own authenticated records."""
import json
import secrets
import sys
import urllib.error
import urllib.request


def run(port):
    action, host = sys.argv[1:3]
    base = 'http://%s:%d' % (host, port)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(path, body=None, capability=None):
        headers = {'Content-Type': 'application/json'}
        if capability:
            headers['Authorization'] = 'Bearer ' + capability
        req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body else None, headers=headers)
        with opener.open(req, timeout=3) as res:
            return json.load(res)

    try:
        if action == 'check':
            if not request('/health').get('ok'):
                print('Health check failed')
                return 104
            if request('/ping').get('value') != 'pong':
                print('Unexpected functional response')
                return 103
            print('Service is healthy')
        elif action == 'put':
            record = request('/records', {'content': sys.argv[4]})
            print(json.dumps(record, separators=(',', ':')))
        elif action == 'get':
            record = json.loads(sys.argv[3])
            response = request('/records/' + record['id'], capability=record['capability'])
            if response.get('content') != sys.argv[4]:
                print('Stored content differs')
                return 102
            print('Stored record is intact')
        else:
            return 110
        return 101
    except urllib.error.HTTPError as exc:
        print('Service HTTP %d' % exc.code)
        return 104 if exc.code >= 500 else (102 if action == 'get' else 103)
    except (urllib.error.URLError, OSError):
        print('Service unavailable')
        return 104
    except (ValueError, KeyError, TypeError):
        print('Unexpected service response')
        return 103
