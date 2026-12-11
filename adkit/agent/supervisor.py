"""Супервизор вулнбокса: одной командой держит все петли — патчи, SLA, здоровье, захват трафика.

Каждая петля в своём потоке, падает — перезапускается. Ничего из проекта не выполняет:
скан читает файлы, патчи применяет `patch`, трафик — только читает pcap.
"""
import os
import socket
import subprocess
import threading
import time
import urllib.request

from ..common import panel as P


def _log(msg):
    print('%s  %s' % (time.strftime('%H:%M:%S'), msg), flush=True)


def check_service(port, proto='http', host='127.0.0.1', timeout=3.0):
    """Локальная проверка живости: (ok, detail, latency_ms)."""
    start = time.monotonic()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            if proto == 'http':
                sock.sendall(b'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' % host.encode())
                sock.settimeout(timeout)
                data = sock.recv(64)
                first = data.split(b'\r\n', 1)[0]
                parts = first.split()
                valid = len(parts) >= 2 and parts[0].startswith(b'HTTP/') and parts[1].isdigit()
                ok = valid and 200 <= int(parts[1]) < 400
                detail = first.decode('latin-1', 'replace') if valid else 'нет HTTP-ответа'
            else:
                ok, detail = True, 'порт открыт'
    except OSError as exc:
        return False, str(exc), round((time.monotonic() - start) * 1000, 1)
    return ok, detail, round((time.monotonic() - start) * 1000, 1)


def health_loop(panel, interval, stop):
    while not stop.is_set():
        try:
            services = _services(panel)
            report = []
            for svc in services:
                if not svc.get('port'):
                    continue
                ok, detail, latency = check_service(svc['port'], svc.get('proto', 'http'))
                report.append({'name': svc['name'], 'ok': ok, 'detail': detail, 'latency': latency})
            if report:
                panel.post('/agent/health', {'services': report})
                down = [r['name'] for r in report if not r['ok']]
                _log('здоровье: %d сервисов, лежат: %s' % (len(report), ', '.join(down) or 'нет'))
        except P.PanelError as exc:
            _log('здоровье: %s' % exc)
        stop.wait(interval)


def _services(panel):
    try:
        return panel.get('/agent/services-list')
    except P.PanelError:
        return []


def sync_loop(panel, interval, stop):
    from . import cli
    while not stop.is_set():
        try:
            for task in panel.get('/agent/tasks'):
                import json
                payload = json.loads(task.get('payload') or '{}')
                panel.post('/agent/tasks/%d' % task['id'], {'status': 'running'})
                try:
                    if task['kind'] == 'apply_patch':
                        status, text = cli.apply_patch(payload)
                    elif task['kind'] == 'revert_patch':
                        status, text = cli.revert_patch(payload)
                    else:
                        status, text = 'failed', 'неизвестная задача'
                except Exception as exc:
                    status, text = 'failed', '%s: %s' % (type(exc).__name__, exc)
                panel.post('/agent/tasks/%d' % task['id'], {'status': status, 'result': text})
                _log('задача #%d %s: %s' % (task['id'], task['kind'], status))
        except Exception as exc:
            _log('патчи: %s' % exc)
        stop.wait(interval)


def game_loop(panel, forcad_url, interval, stop):
    from ..common import forcad
    client = forcad.ForcAD(forcad_url)
    while not stop.is_set():
        try:
            panel.post('/agent/game', {'scoreboard': client.scoreboard()})
        except (P.PanelError, forcad.GameError) as exc:
            _log('ForcAD: %s' % exc)
        stop.wait(interval)


def capture_loop(panel, iface, ports, rotate, stop, workdir=None):
    """tcpdump с ротацией по времени; завершённые файлы разбираем и шлём как атаки, потом удаляем."""
    from . import traffic
    workdir = workdir or '/tmp/adkit-cap'
    os.makedirs(workdir, exist_ok=True)
    pattern = os.path.join(workdir, 'cap-%Y%m%d-%H%M%S.pcap')
    flt = ' or '.join('tcp port %d' % p for p in ports) if ports else 'tcp'
    cmd = ['tcpdump', '-i', iface, '-s', '0', '-n', '-G', str(rotate), '-w', pattern, flt]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as exc:
        _log('tcpdump не запущен: %s (нужен root/CAP_NET_RAW)' % exc)
        return
    port_map = {p: 'port-%d' % p for p in ports}
    try:
        while not stop.is_set():
            stop.wait(min(rotate, 15))
            now = time.time()
            for name in sorted(os.listdir(workdir)):
                path = os.path.join(workdir, name)
                if not name.endswith('.pcap') or now - os.path.getmtime(path) < 3:
                    continue
                try:
                    events = traffic.analyze_pcap(path, service_ports=port_map or None)
                    if events:
                        result = panel.post('/agent/attacks', {'events': events})
                        _log('трафик %s: событий %d, новых групп %d' % (name, len(events), result.get('new', 0)))
                except (P.PanelError, OSError, ValueError) as exc:
                    _log('разбор %s: %s' % (name, exc))
                finally:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def _guard_loop(target, args, stop):
    """Keep independent defensive monitoring loops alive after an unexpected error."""
    while not stop.is_set():
        try:
            target(*args)
        except Exception as exc:
            _log('%s: %s: %s; повтор через 5 с' % (target.__name__, type(exc).__name__, exc))
        if stop.wait(5):
            break


def run(forcad_url=None, iface=None, ports=(), rotate=30, sync_interval=15, health_interval=20, game_interval=20):
    panel = P.Panel()
    panel.post('/agent/hello', {'role': 'supervisor', 'host': os.uname().nodename})
    stop = threading.Event()
    loops = [(sync_loop, (panel, sync_interval, stop)), (health_loop, (panel, health_interval, stop))]
    if forcad_url:
        loops.append((game_loop, (panel, forcad_url, game_interval, stop)))
    if iface:
        loops.append((capture_loop, (panel, iface, ports, rotate, stop)))
    threads = [threading.Thread(target=_guard_loop, args=(target, args, stop), daemon=True)
               for target, args in loops]
    for t in threads:
        t.start()
    _log('супервизор запущен: петель %d (патчи, здоровье%s%s). Ctrl+C — стоп.'
         % (len(threads), ', ForcAD' if forcad_url else '', ', трафик' if iface else ''))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        _log('останавливаюсь…')
        stop.set()
        time.sleep(1)
    return 0
