"""Разбор трафика: pcap с HTTP-атакой и утечкой флага, обычный трафик не попадает в события."""
import os
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from adkit.agent import traffic  # noqa: E402


def ip_tcp(src, dst, sport, dport, seq, flags, payload, linktype=1):
    tcp = struct.pack('!HHIIBBHHH', sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack('!BBHHHBBH4s4s', 0x45, 0, total, 1, 0, 64, 6, 0,
                     bytes(int(x) for x in src.split('.')), bytes(int(x) for x in dst.split('.'))) + tcp
    if linktype == 113:
        return b'\x00' * 14 + b'\x08\x00' + ip
    return b'\x00' * 12 + b'\x08\x00' + ip


def pcap(packets, linktype=1):
    out = struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, linktype)
    t = 1700000000
    for frame in packets:
        out += struct.pack('<IIII', t, 0, len(frame), len(frame)) + frame
        t += 1
    return out


def exchange(client, server, port, request, response, base_seq=1000, linktype=1):
    frames = [ip_tcp(client, server, 40000, port, base_seq, 0x02, b'', linktype),
              ip_tcp(server, client, port, 40000, 9000, 0x12, b'', linktype)]
    frames.append(ip_tcp(client, server, 40000, port, base_seq + 1, 0x18, request, linktype))
    frames.append(ip_tcp(server, client, port, 40000, 9001, 0x18, response, linktype))
    frames.append(ip_tcp(client, server, 40000, port, base_seq + 1 + len(request), 0x11, b'', linktype))
    return frames


def http(method, path, body=b'', headers=b''):
    return (method + b' ' + path + b' HTTP/1.1\r\nHost: t\r\n' + headers +
            b'Content-Length: %d\r\n\r\n' % len(body) + body)


def response(body, status=b'200 OK'):
    return b'HTTP/1.1 ' + status + b'\r\nContent-Length: %d\r\n\r\n' % len(body) + body


class TrafficTests(unittest.TestCase):
    def write(self, frames, linktype=1):
        handle = tempfile.NamedTemporaryFile(suffix='.pcap', delete=False)
        handle.write(pcap(frames, linktype))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_sqli_with_leaked_flag_is_critical_and_grouped(self):
        flag = b'ABCDEFGHIJKLMNOPQRSTUVWXYZ01234='
        frames = exchange('10.0.0.5', '10.0.0.2', 8080,
                          http(b'POST', b'/login', b"user=' OR 1=1 -- &pass=x", b'Content-Type: application/x-www-form-urlencoded\r\n'),
                          response(b'welcome ' + flag))
        events = traffic.analyze_pcap(self.write(frames), service_ports={8080: 'web'}, service='web')
        self.assertEqual(len(events), 1)
        ev = events[0]
        self.assertIn('sqli', ev['vclasses'])
        self.assertEqual(ev['severity'], 'critical')
        self.assertEqual(ev['flags_out'], [flag.decode()])
        self.assertIn('флаг ушёл', ev['summary'])
        self.assertEqual(ev['requests'][0]['params']['user'], "' OR 1=1 -- ")
        self.assertEqual(len(ev['signature']), 12)

    def test_same_attack_with_other_values_has_same_signature(self):
        a = traffic.signature({'vclasses': ['lfi'], 'requests': [{'method': 'GET', 'path': '/f/123', 'params': {'p': {}}}]})
        b = traffic.signature({'vclasses': ['lfi'], 'requests': [{'method': 'GET', 'path': '/f/999', 'params': {'p': {}}}]})
        c = traffic.signature({'vclasses': ['lfi'], 'requests': [{'method': 'GET', 'path': '/g/1', 'params': {'p': {}}}]})
        self.assertEqual(a, b)
        self.assertNotEqual(a, c)

    def test_path_traversal_and_double_encoding(self):
        frames = exchange('10.0.0.5', '10.0.0.2', 80, http(b'GET', b'/download?f=%252e%252e%252fetc%252fpasswd'),
                          response(b'root:x:0:0'))
        events = traffic.analyze_pcap(self.write(frames), service_ports={80: 'web'})
        self.assertIn('lfi', events[0]['vclasses'])

    def test_benign_traffic_is_not_reported(self):
        frames = exchange('10.0.0.5', '10.0.0.2', 80, http(b'GET', b'/index.html'), response(b'<h1>hello</h1>'))
        self.assertEqual(traffic.analyze_pcap(self.write(frames), service_ports={80: 'web'}), [])
        frames = exchange('10.0.0.5', '10.0.0.2', 80, http(b'POST', b'/login', b'user=alice&pass=it%27s'),
                          response(b'ok'))
        self.assertEqual(traffic.analyze_pcap(self.write(frames), service_ports={80: 'web'}), [])

    def test_sll_linktype_and_keepalive_pipelined_requests(self):
        req = http(b'GET', b'/a') + http(b'GET', b"/b?x=1' UNION SELECT password FROM users--")
        frames = exchange('10.0.0.9', '10.0.0.2', 9000, req, response(b'a') + response(b'b'), linktype=113)
        events = traffic.analyze_pcap(self.write(frames, linktype=113), service_ports={9000: 'svc'})
        self.assertEqual(len(events), 1)
        self.assertEqual(len(events[0]['requests']), 2)
        self.assertIn('sqli', events[0]['vclasses'])

    def test_chunked_and_gzip_responses_decoded(self):
        import gzip
        body = gzip.compress(b'flag leaked here ABCDEFGHIJKLMNOPQRSTUVWXYZ01234=')
        chunked = b'%x\r\n' % len(body) + body + b'\r\n0\r\n\r\n'
        resp = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n' + chunked
        frames = exchange('10.0.0.5', '10.0.0.2', 80, http(b'GET', b"/x?q=%3Cscript%3Ealert(1)%3C/script%3E"), resp)
        events = traffic.analyze_pcap(self.write(frames), service_ports={80: 'web'})
        self.assertEqual(len(events), 1)
        self.assertIn('xss', events[0]['vclasses'])
        self.assertEqual(events[0]['flags_out'], ['ABCDEFGHIJKLMNOPQRSTUVWXYZ01234='])

    def test_truncated_capture_does_not_crash(self):
        frames = exchange('10.0.0.5', '10.0.0.2', 80, http(b'GET', b"/?id=1' OR 1=1--"), response(b'x'))
        path = self.write(frames)
        with open(path, 'ab') as handle:
            handle.write(b'\x00\x01')
        self.assertIsInstance(traffic.analyze_pcap(path, service_ports={80: 'web'}), list)


    def test_exploit_template_compiles(self):
        http_ev = {'summary': 'SQLi', 'port': 8080, 'src_ip': '10.0.0.5', 'src_port': 40000,
                   'requests': [{'method': 'POST', 'path': '/login', 'headers': {'content-type': 'x'},
                                 'body': "u=' OR 1=1 -- "}]}
        compile(traffic.exploit_template(http_ev), 'gen', 'exec')
        tcp_ev = {'summary': 'raw', 'port': 1337, 'requests': [], 'client_excerpt': 'A' * 64}
        compile(traffic.exploit_template(tcp_ev), 'gen', 'exec')


if __name__ == '__main__':
    unittest.main()
