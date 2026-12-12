"""Сетевой скан A/D: открытые порты и версии сервисов только у команд из игровых подсетей.

Это разведка: TCP-подключения и определение версии через Nmap (adkit.agent.probe).
Эксплойты и полезная нагрузка здесь не отправляются.

Цели не перебираются по подсети: вызывающий передаёт IP команд из списка игры.
Каждый IP проверяется той же функцией, что и цели фермы: входит в разрешённые подсети
и не принадлежит нашей команде. Всё, что не прошло проверку, попадает в отчёт как пропущенное.

  python3 -m adkit.agent.netscan --allowed-cidr 10.60.0.0/16 --our-ip 10.60.0.1 \\
      --host 10.60.3.2 --host 10.60.4.2 [--ports 22,80,443]
"""
import argparse
import concurrent.futures
import ipaddress
import json
import sys

from . import farm, probe

MAX_HOSTS = 64
MAX_PORTS = 32
MAX_WORKERS = 8
DEFAULT_PORTS = (22, 80, 443, 8000, 8080, 5000, 3000, 9000)


def parse_ports(text=None):
    """Список портов из строки вида '22,80,443'; пустая строка — набор по умолчанию."""
    if text is None or str(text).strip() == '':
        return list(DEFAULT_PORTS)
    try:
        ports = sorted({int(part) for part in str(text).replace(' ', ',').split(',') if part.strip()})
    except ValueError:
        raise ValueError('порты: список чисел через запятую')
    if not ports or len(ports) > MAX_PORTS or any(not 1 <= port <= 65535 for port in ports):
        raise ValueError('порты: от 1 до %d значений в диапазоне 1..65535' % MAX_PORTS)
    return ports


def plan(hosts, cidrs, our_ip=''):
    """(принятые IP, пропущенные с причиной). Лимит MAX_HOSTS считается по принятым."""
    accepted, skipped, seen = [], [], set()
    for raw in hosts:
        ip = str(raw).strip()
        if not ip or ip in seen:
            continue
        seen.add(ip)
        if not farm.in_game_network(ip, cidrs, our_ip):
            skipped.append({'ip': ip, 'reason': 'вне разрешённых подсетей или наша команда'})
        elif len(accepted) >= MAX_HOSTS:
            skipped.append({'ip': ip, 'reason': 'превышен лимит %d хостов за проход' % MAX_HOSTS})
        else:
            accepted.append(ip)
    return accepted, skipped


def scan_host(ip, ports, cidrs):
    """Открытые порты одного хоста. Ошибки возвращаются в отчёте, а не выбрасываются."""
    networks = cidrs.replace(',', ' ').split()
    try:
        report = probe.run(ip, ports, networks)
    except (ValueError, OSError) as exc:
        return {'ip': ip, 'open': [], 'error': str(exc)[:200]}
    open_ports = []
    for item in report['ports']:
        if item['state'] != 'open':
            continue
        svc = item.get('service') or {}
        open_ports.append({
            'port': item['port'], 'proto': item['protocol'],
            'service': str(svc.get('name', ''))[:60], 'product': str(svc.get('product', ''))[:80],
            'version': str(svc.get('version', ''))[:80],
        })
    return {'ip': ip, 'open': open_ports, 'error': ''}


def scan(hosts, cidrs, our_ip, ports):
    """Проверка набора команд: сначала отбор по сети, затем скан принятых хостов."""
    accepted, skipped = plan(hosts, cidrs, our_ip)
    results = []
    if accepted:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(accepted))) as pool:
            results = list(pool.map(lambda ip: scan_host(ip, ports, cidrs), accepted))
    return {'scanned': len(accepted), 'skipped': skipped, 'results': results}


def main(argv=None):
    ap = argparse.ArgumentParser(prog='adkit-netscan',
                                 description='Порты и версии сервисов только у команд из разрешённых подсетей')
    ap.add_argument('--allowed-cidr', action='append', required=True,
                    help='игровая подсеть (параметр можно повторять)')
    ap.add_argument('--our-ip', default='', help='IP нашей команды: исключается из скана')
    ap.add_argument('--host', action='append', default=[], help='IP команды-цели (параметр можно повторять)')
    ap.add_argument('--ports', default='', help='порты через запятую; по умолчанию набор из %d' % len(DEFAULT_PORTS))
    args = ap.parse_args(argv)
    try:
        ports = parse_ports(args.ports)
        for value in args.allowed_cidr:
            ipaddress.ip_network(value, strict=False)
        cidrs = ' '.join(args.allowed_cidr)
        if not args.host:
            raise ValueError('укажите хотя бы один --host')
        report = scan(args.host, cidrs, args.our_ip, ports)
    except ValueError as exc:
        print('ошибка: %s' % exc, file=sys.stderr)
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
