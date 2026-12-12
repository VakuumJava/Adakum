"""Супервизор вулнбокса: одной командой держит все петли — патчи, SLA, здоровье, захват трафика.

Каждая петля в своём потоке. Команды проверки патчей задаёт локальная политика.
"""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import socket
import subprocess
import threading
import time
import uuid

from ..common import panel as P
from . import patching, readiness
from .monitor import Monitor, ReportBuffer


def _log(msg):
    print('%s  %s' % (time.strftime('%H:%M:%S'), msg), flush=True)


def check_service(port, proto='http', host='127.0.0.1', timeout=3.0):
    """Локальная проверка живости: (ok, detail, latency_ms)."""
    start = time.monotonic()
    try:
        if proto not in ('http', 'tcp') or isinstance(port, bool) or not 1 <= int(port) <= 65535:
            raise ValueError('неверный протокол или порт сервиса')
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            if proto == 'http':
                sock.sendall(b'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' % host.encode())
                data = bytearray()
                while b'\n' not in data and len(data) < 4096:
                    remaining = timeout - (time.monotonic() - start)
                    if remaining <= 0:
                        raise TimeoutError('истекло время ожидания HTTP-ответа')
                    sock.settimeout(remaining)
                    chunk = sock.recv(4096 - len(data))
                    if not chunk:
                        break
                    data.extend(chunk)
                first, newline, _ = bytes(data).partition(b'\n')
                first = first.rstrip(b'\r')
                parts = first.split()
                valid = (bool(newline) and len(parts) >= 2 and parts[0] in (b'HTTP/1.0', b'HTTP/1.1')
                         and len(parts[1]) == 3 and parts[1].isdigit())
                ok = valid and 200 <= int(parts[1]) < 400
                detail = 'HTTP %d' % int(parts[1]) if valid else 'нет HTTP-ответа'
            else:
                ok, detail = True, 'порт открыт'
    except (OSError, ValueError, TypeError, OverflowError) as exc:
        return False, str(exc), round((time.monotonic() - start) * 1000, 1)
    return ok, detail, round((time.monotonic() - start) * 1000, 1)


def _local_health(service, config, stop):
    if stop.is_set():
        return None
    profile = {}
    try:
        if config is None:
            raise ValueError('политика не прочитана')
        if service.get('path'):
            profile = patching.policy(Path(service['path']).resolve(), service['name'], config)
        kind = patching.profile_kind(profile)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        kind = 'error'
    rule = profile.get('health', {})
    if rule.get('monitor'):
        start = time.monotonic()
        try:
            detail = readiness.probe(rule)
            ok = True
        except readiness.CheckError as exc:
            detail, ok = str(exc), False
        latency = round((time.monotonic() - start) * 1000, 1)
    elif service.get('port'):
        ok, detail, latency = check_service(service['port'], service.get('proto', 'http'))
    else:
        return None
    sample = {'name': service['name'], 'ok': ok, 'detail': detail, 'latency': latency, 'patch_checks': kind}
    if 'revision' in service:
        sample['revision'] = service['revision']
    return sample


def health_report(services, stop):
    """Take one policy snapshot, then probe only the registered services."""
    try:
        config = patching.read_policy()
    except (OSError, ValueError, RuntimeError):
        config = None
    targets = [s for s in services if isinstance(s, dict) and isinstance(s.get('name'), str) and s['name']]
    with ThreadPoolExecutor(max_workers=8, thread_name_prefix='health') as pool:
        results = pool.map(lambda svc: _local_health(svc, config, stop), targets)
        return [r for r in results if r is not None]


def health_loop(panel, interval, stop):
    while not stop.is_set():
        started = time.monotonic()
        try:
            report = health_report(panel.get('/agent/services-list'), stop)
            if report:
                for offset in range(0, len(report), 500):
                    panel.post('/agent/health', {'batch': uuid.uuid4().hex, 'services': report[offset:offset + 500]})
                down = [r['name'] for r in report if not r['ok']]
                _log('здоровье: %d сервисов, лежат: %s' % (len(report), ', '.join(down) or 'нет'))
        except P.PanelError as exc:
            _log('здоровье: %s' % exc)
        stop.wait(max(1, interval - (time.monotonic() - started)))


def _services(panel):
    try:
        return panel.get('/agent/services-list')
    except P.PanelError:
        return []


def sync_loop(panel, interval, stop):
    from .delivery import sync_once
    while not stop.is_set():
        try:
            sync_once(panel, _log, stop)
        except P.PanelError as exc:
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


def scan_loop(panel, interval, stop, tools=()):
    """Scan registered local roots on startup and periodically, independently of patches."""
    from argparse import Namespace
    from . import cli
    while not stop.is_set():
        for service in _services(panel):
            if stop.is_set():
                break
            root = service.get('path')
            if not root:
                continue
            try:
                cli.cmd_scan(Namespace(path=root, service=service['name'], kind=service.get('kind', 'web'),
                    exclude=[], tool=list(tools), codeql=False, out=None, show=0, push=True), panel=panel)
            except Exception as exc:
                _log('автоскан %s: %s' % (service['name'], type(exc).__name__))
                try:
                    panel.post('/agent/scans', {'service': service['name'], 'status': 'error',
                        'error': str(exc)[:300], 'findings': 0, 'tools': []})
                except P.PanelError:
                    pass
        stop.wait(interval)


def capture_loop(panel, iface, ports, rotate, stop, workdir=None, monitor=None):
    """tcpdump с ротацией по времени; завершённые файлы разбираем и шлём как атаки, потом удаляем."""
    from . import traffic
    monitor = monitor or Monitor(True, rotate)
    buffer = ReportBuffer(monitor)
    workdir = workdir or '/tmp/adkit-cap'
    os.makedirs(workdir, exist_ok=True)
    pattern = os.path.join(workdir, 'cap-%Y%m%d-%H%M%S.pcap')
    flt = ' or '.join('tcp port %d' % p for p in ports) if ports else 'tcp'
    cmd = ['tcpdump', '-i', iface, '-s', '0', '-n', '-G', str(rotate), '-w', pattern, flt]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError as exc:
        monitor.update('unavailable')
        _log('tcpdump не запущен: %s (нужен root/CAP_NET_RAW)' % exc)
        return
    monitor.update('waiting')
    port_map = {p: 'port-%d' % p for p in ports}
    try:
        while not stop.is_set():
            if stop.wait(min(rotate, 15)):
                break
            if proc.poll() is not None:
                monitor.update('stopped')
                stop.wait()
                break
            monitor.update()
            if buffer.size and buffer.flush(panel):
                monitor.update('waiting')
            now = time.time()
            for name in sorted(os.listdir(workdir)):
                path = os.path.join(workdir, name)
                if not name.endswith('.pcap') or now - os.path.getmtime(path) < 3:
                    continue
                try:
                    if buffer.add(traffic.analyze_pcap(path, service_ports=port_map or None), panel=panel):
                        monitor.update('active')
                except Exception as exc:
                    monitor.update('processing_error')
                    _log('ошибка обработки событий (%s)' % type(exc).__name__)
                finally:
                    try:
                        os.remove(path)
                    except OSError:
                        pass
    finally:
        monitor.update('stopped')
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _guard_loop(target, args, stop):
    """Keep independent defensive monitoring loops alive after an unexpected error."""
    while not stop.is_set():
        try:
            target(*args)
        except Exception as exc:
            _log('%s: %s: %s; повтор через 5 с' % (target.__name__, type(exc).__name__, exc))
        if stop.wait(5):
            break


def run(forcad_url=None, iface=None, ports=(), rotate=30, sync_interval=15, health_interval=20, game_interval=20,
        scan_interval=300, scan_tools=()):
    if min(health_interval, sync_interval, game_interval) < 1:
        raise ValueError('интервал опроса должен быть положительным')
    if iface and rotate < 1:
        raise ValueError('интервал обновления мониторинга должен быть положительным')
    if scan_interval < 0:
        raise ValueError('интервал автоскана должен быть неотрицательным')
    panel = P.Panel()
    panel.post('/agent/hello', {'role': 'supervisor', 'host': os.uname().nodename})
    stop = threading.Event()
    monitor = Monitor(bool(iface), rotate)
    loops = [(sync_loop, (panel, sync_interval, stop)), (health_loop, (panel, health_interval, stop)),
             (monitor.run, (panel, stop, _log))]
    if scan_interval:
        loops.append((scan_loop, (panel, scan_interval, stop, scan_tools)))
    if forcad_url:
        loops.append((game_loop, (panel, forcad_url, game_interval, stop)))
    if iface:
        loops.append((capture_loop, (panel, iface, ports, rotate, stop, None, monitor)))
    threads = [threading.Thread(target=_guard_loop, args=(target, args, stop), daemon=True)
               for target, args in loops]
    # Service managers normally request shutdown via SIGTERM. Let a claimed
    # patch finish its checks or rollback just as on an interactive stop.
    on_main = threading.current_thread() is threading.main_thread()
    if on_main:
        old_handler = signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        for t in threads:
            t.start()
        _log('супервизор запущен: петель %d (патчи, здоровье%s%s). Ctrl+C — стоп.'
             % (len(threads), ', ForcAD' if forcad_url else '', ', трафик' if iface else ''))
        stop.wait()
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        _log('останавливаюсь…')
        if threads[0].is_alive():
            threads[0].join()
        if on_main:
            signal.signal(signal.SIGTERM, old_handler)
    return 0
