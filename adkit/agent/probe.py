"""Explicit, single-address TCP service inventory using the local Nmap binary."""
import ipaddress
import tempfile
import xml.etree.ElementTree as ET

from . import tooling
from ..common import process


def validate(target, ports, allowed_cidrs):
    address = ipaddress.ip_address(target)
    networks = [ipaddress.ip_network(value, strict=False) for value in allowed_cidrs]
    if not networks or not any(address in network for network in networks):
        raise ValueError('цель вне явно разрешённых подсетей')
    selected = sorted(set(int(port) for port in ports))
    if not selected or len(selected) > 128 or any(not 1 <= port <= 65535 for port in selected):
        raise ValueError('укажите от 1 до 128 портов в диапазоне 1..65535')
    return address, selected


def parse(data, target):
    data = data.replace(b'<!DOCTYPE nmaprun>', b'')
    if b'<!DOCTYPE' in data.upper() or b'<!ENTITY' in data.upper():
        raise ValueError('объявления XML-сущностей не разрешены')
    root = ET.fromstring(data)
    finished = root.find('runstats/finished')
    if finished is None or finished.get('exit') != 'success':
        raise ValueError('Nmap не завершил проверку')
    ports = []
    for host in root.findall('host'):
        addresses = [node.get('addr') for node in host.findall('address') if node.get('addrtype') in ('ipv4', 'ipv6')]
        if not any(ipaddress.ip_address(value) == target for value in addresses):
            raise ValueError('отчёт содержит другую цель')
        for node in host.findall('ports/port'):
            state = node.find('state')
            service = node.find('service')
            ports.append({'port': int(node.get('portid')), 'protocol': node.get('protocol'),
                          'state': state.get('state') if state is not None else 'unknown',
                          'service': dict(service.attrib) if service is not None else {}})
    return ports


def run(target, ports, allowed_cidrs):
    address, selected = validate(target, ports, allowed_cidrs)
    binary = tooling.executable('nmap')
    if not binary:
        raise ValueError('nmap не установлен; проверьте adkit-agent tools')
    argv = [binary, '-sT', '-sV', '--version-light', '-Pn', '-n', '--max-retries', '1',
            '--host-timeout', '30s', '-p', ','.join(map(str, selected)), '-oX', '-']
    if address.version == 6:
        argv.append('-6')
    argv.append(str(address))
    with tempfile.TemporaryDirectory(prefix='adkit-probe-') as directory:
        result = process.run(argv, env=tooling.environment(directory), cwd=directory,
                             timeout=40, max_output=1024 * 1024)
    if result.error or result.returncode:
        raise ValueError('проверка Nmap не завершена: %s' % (result.error or result.returncode))
    try:
        found = parse(result.stdout, address)
    except ET.ParseError as exc:
        raise ValueError('неверный XML-отчёт Nmap') from exc
    if not found:
        raise ValueError('Nmap не вернул состояния портов; возможен таймаут цели')
    return {'tool': 'nmap', 'status': 'completed', 'target': str(address),
            'requested_ports': selected, 'duration': round(result.duration, 3), 'ports': found}
