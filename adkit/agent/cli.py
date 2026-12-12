"""Агент вулнбокса: скан, отправка в панель, применение одобренных патчей, конфиг nginx.

  adkit-agent setup --panel https://ad.vakuum.cc --token adkv_... [--insecure]
  adkit-agent scan /srv/app --service web --push
  adkit-agent sync              # забрать задачи (патчи) и выполнить
  adkit-agent nginx-logging --out /etc/nginx/conf.d/adkit-log.conf

Скан не выполняет код проекта. Дополнительные проверки патчей запускаются только из локальной политики оператора.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import time

from ..agent import autofix, scanner
from ..common import panel as P

def backup_root():
    return os.environ.get('ADKIT_BACKUPS') or '/var/lib/adkit/backups'


def cmd_setup(args):
    cfg = P.load_config()
    if args.panel:
        cfg['panel'] = args.panel.rstrip('/')
    if args.token:
        cfg['token'] = args.token
    if args.insecure:
        cfg['insecure'] = True
    if args.name:
        cfg['name'] = args.name
    path = P.save_config(cfg)
    panel = P.Panel()
    hello = panel.post('/agent/hello', {'host': os.uname().nodename, 'version': 1})
    print('сохранено: %s · агент %s (%s)' % (path, hello.get('name'), hello.get('kind')))
    return 0


def cmd_run_supervisor(args):
    from . import supervisor
    return supervisor.run(forcad_url=args.forcad, iface=args.capture, ports=args.ports, rotate=args.rotate,
                          health_interval=args.health_interval, sync_interval=args.sync_interval,
                          game_interval=args.game_interval,
                          scan_interval=args.scan_interval, scan_tools=args.scan_tool)


def cmd_discover(args):
    """Найти сервисы по docker ps: имя, образ, порт, каталог compose. Зарегистрировать в панели."""
    fmt = '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Label "com.docker.compose.project.working_dir"}}'
    try:
        out = subprocess.run(['docker', 'ps', '--format', fmt], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        print('docker недоступен: %s' % exc, file=sys.stderr)
        return 1
    if out.returncode:
        print('docker ps: %s' % (out.stderr.strip() or 'ошибка Docker'), file=sys.stderr)
        return 1
    services = []
    for line in out.stdout.splitlines():
        parts = line.split('\t')
        if len(parts) < 3 or not parts[0]:
            continue
        name, image, ports, workdir = (parts + [''])[:4]
        port = None
        for chunk in ports.split(','):
            m = re.search(r':(\d+)->(\d+)', chunk) or re.search(r'(\d+)/tcp', chunk)
            if m:
                port = int(m.group(1))
                break
        services.append({'name': name, 'port': port, 'kind': 'web', 'path': workdir or '', 'container': name,
                         'compose': workdir or ''})
    for s in services:
        print('  %-30s порт %-6s %s' % (s['name'], s['port'] or '—', s['path'] or ''))
    if not services:
        print('контейнеров не найдено')
        return 0
    if args.push:
        result = P.Panel().post('/agent/services', {'services': services})
        print('в панель: новых сервисов %d' % len(result.get('created', [])))
    else:
        print('\nдобавьте --push, чтобы зарегистрировать в панели')
    return 0


def cmd_scan(args, panel=None):
    from . import tooling
    root = os.path.abspath(args.path)
    if not os.path.isdir(root):
        raise ValueError('каталог сканирования не найден')
    service = args.service or os.path.basename(root.rstrip('/'))
    findings = scanner.scan(root, exclude=args.exclude)
    for f in findings:
        f['source'] = 'builtin'
        if f.get('autofix'):
            fix = autofix.autofix(root, f)
            if fix:
                f['autofix_diff'] = autofix.unified_diff(fix['file'], fix['before'], fix['after'])
    runs = [{'tool': 'builtin', 'status': 'completed', 'findings': len(findings)}]
    extra, external_runs = tooling.analyze(root, getattr(args, 'tool', []), args.exclude,
        timeout=getattr(args, 'tool_timeout', 120), semgrep_config=getattr(args, 'semgrep_config', None))
    findings.extend(extra)
    runs.extend(external_runs)
    for path in getattr(args, 'sarif', []):
        extra, rejected = tooling.sarif(tooling.read_json(path), root)
        findings.extend(extra)
        runs.append({'tool': 'sarif', 'status': 'partial' if rejected else 'completed',
                     'findings': len(extra), 'rejected': rejected})
    if args.codeql:
        from . import codeql
        row = {'tool': 'codeql', 'status': 'missing', 'findings': 0}
        runs.append(row)
        if codeql.available():
            try:
                extra = codeql.analyze(root, allow_build=getattr(args, 'allow_codeql_build', False))
                findings.extend(dict(f, source='codeql') for f in extra)
                row.update(status='completed', findings=len(extra))
            except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
                row.update(status='error', error=str(exc)[:300])
    unique = {f['fingerprint']: f for f in findings}
    findings = sorted(unique.values(), key=lambda f: (
        {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}.get(f['severity'], 5), f['file'], f['line']))
    counts = {}
    for f in findings:
        counts[f['severity']] = counts.get(f['severity'], 0) + 1
    print('файлы: %s' % json.dumps(scanner.languages(root, args.exclude), ensure_ascii=False))
    print('находки: %s' % json.dumps(counts, ensure_ascii=False))
    for run in runs:
        print('  %s: %s, находок %s%s' % (run['tool'], run['status'], run['findings'],
              ' — ' + run['error'] if run.get('error') else ''))
    for f in findings[:args.show]:
        print('  [%s] %s  %s:%d  %s' % (f['severity'], f['rule'], f['file'], f['line'], f['snippet'][:100]))
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as handle:
            json.dump(findings, handle, ensure_ascii=False, indent=1)
        with open(args.out + '.runs.json', 'w', encoding='utf-8') as handle:
            json.dump(runs, handle, ensure_ascii=False, indent=2)
        print('отчёт: %s; запуски: %s.runs.json' % (args.out, args.out))
    if args.push:
        panel = panel or P.Panel()
        panel.post('/agent/services', {'services': [{'name': service, 'kind': args.kind, 'path': root}]})
        result = panel.post('/agent/findings', {'service': service, 'findings': findings, 'source': 'scan'})
        files = [{'path': p, 'content': c} for p, c in scanner.sources(root, args.exclude)]
        panel.post('/agent/sources', {'service': service, 'files': files, 'replace': True})
        print('в панель: новых %d, всего %d; исходников %d' % (result['new'], result['total'], len(files)))
        panel.post('/agent/scans', {'service': service, 'status': 'completed' if all(
            r['status'] == 'completed' for r in runs) else 'partial', 'findings': len(findings), 'tools': runs})
    return 3 if any(r['status'] != 'completed' for r in runs) else 0


def cmd_tools(args):
    from . import tooling
    rows = tooling.doctor()
    print(json.dumps(rows, ensure_ascii=False, indent=2))
    return 0


def cmd_probe(args):
    from . import probe
    report = probe.run(args.target, args.port, args.allowed_cidr)
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as handle:
            handle.write(rendered + '\n')
    print(rendered)
    return 0


def cmd_nginx_guard(args):
    from ..agent import nginxguard
    if args.show:
        print(nginxguard.render(waf=args.waf))
        return 0
    ok, msg = nginxguard.apply(args.out, waf=args.waf, reload=args.reload)
    print(('OK: ' if ok else 'ОШИБКА: ') + msg)
    return 0 if ok else 1


def cmd_harden(args):
    """Отчёт о защитах ELF-бинарей и, по флагу, пересборка с PIE/NX/RELRO/canary."""
    try:
        sys.path.insert(0, os.path.expanduser('~/ctf/webkit'))
        from wk.defense import elf as wk_elf, hardening as wk_hard
        have_webkit = True
    except Exception:
        have_webkit = False
    root = os.path.abspath(args.path)
    if have_webkit:
        inv, issues = wk_elf.inventory(root, require_binary=False)
        if not inv:
            print('ELF-бинарей не найдено в %s' % root)
        for binary in inv:
            gaps = binary.gaps() if hasattr(binary, 'gaps') else []
            print('%-40s PIE=%s NX=%s RELRO=%s%s' % (binary.path, binary.pie, binary.nx, binary.relro,
                                                     '  пробелы: ' + ','.join(gaps) if gaps else '  — защита полная'))
        print('\nФлаги безопасной сборки (вставьте в Makefile/CMake):')
        print(wk_hard.build_profile('make'))
    else:
        print('Модуль webkit не найден (~/ctf/webkit). Рекомендуемые флаги сборки:')
        print('CFLAGS += -O2 -D_FORTIFY_SOURCE=2 -fPIE -fstack-protector-strong -Wformat -Wformat-security')
        print('LDFLAGS += -pie -Wl,-z,relro,-z,now,-z,noexecstack')
    print('\nПроверка ASLR ядра: cat /proc/sys/kernel/randomize_va_space  (должно быть 2)')
    return 0


def apply_patch(task):
    from . import patching
    return patching.apply(task, backup_root())


def revert_patch(task):
    from . import patching
    return patching.revert(task, backup_root())


def cmd_sync(args):
    from .delivery import sync_once
    panel = P.Panel()
    if not args.once and args.interval < 1:
        raise ValueError('интервал синхронизации должен быть положительным')
    while True:
        try:
            result = sync_once(panel)
        except P.PanelError as exc:
            if args.once:
                raise
            print('синхронизация: %s' % exc, file=sys.stderr)
        else:
            if args.once:
                return result
        time.sleep(args.interval)


def cmd_nginx(args):
    """Только журнал POST/PUT (без WAF). Конфиг общий с nginx-guard."""
    from . import nginxguard
    dest = args.out
    if os.path.exists(dest) and not args.force:
        print('файл уже есть: %s (укажите --force, чтобы перезаписать)' % dest)
        return 1
    with open(dest, 'w', encoding='utf-8') as handle:
        handle.write(nginxguard.render(waf=False))
    print('записан %s. Проверка: nginx -t && systemctl reload nginx' % dest)
    return 0


def cmd_attacks(args):
    from ..agent import traffic
    from ..common.incidents import metadata, reports
    ports = {}
    for item in args.ports or []:
        port, _, name = item.partition(':')
        ports[int(port)] = name or 'port-%s' % port
    events = []
    for path in args.pcap:
        events.extend(traffic.analyze_pcap(path, service_ports=ports or None, flag_regex=args.flag_regex,
                                           service=args.service))
    counts = {}
    for ev in events:
        counts[ev['severity']] = counts.get(ev['severity'], 0) + 1
    print('событий: %d %s' % (len(events), json.dumps(counts, ensure_ascii=False)))
    for ev in events[:args.show]:
        item = metadata(ev)
        if item:
            print('  [%s] порт %s · совпадений %d' % (item['severity'], item['port'] or '—', item['match_count']))
    if args.push and events:
        panel = P.Panel()
        for report in reports(events):
            result = panel.post('/agent/attacks', report)
            print('в панель: новых групп %d, предупреждений %d, проверок чекера %d'
                  % (result['new'], result['flag_alerts'], result.get('excluded', 0)))
    return 0


def cmd_game(args):
    from ..common import forcad
    panel = P.Panel()
    client = forcad.ForcAD(args.forcad)
    while True:
        try:
            board = client.scoreboard()
            result = panel.post('/agent/game', {'scoreboard': board})
            print('раунд %s, наша команда: %s, изменений статуса: %s'
                  % (result.get('round'), result.get('our_team'), result.get('alerts')))
        except (forcad.GameError, P.PanelError) as exc:
            print('ошибка опроса: %s' % exc, file=sys.stderr)
        if args.once:
            return 0
        time.sleep(args.interval)


def main(argv=None):
    ap = argparse.ArgumentParser(prog='adkit-agent')
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('setup', help='сохранить адрес панели и токен')
    s.add_argument('--panel')
    s.add_argument('--token')
    s.add_argument('--name')
    s.add_argument('--insecure', action='store_true', help='не проверять сертификат панели')
    s.set_defaults(fn=cmd_setup)
    d = sub.add_parser('discover', help='найти сервисы по docker ps и зарегистрировать в панели')
    d.add_argument('--push', action='store_true')
    d.set_defaults(fn=cmd_discover)
    rn = sub.add_parser('run', help='супервизор: одной командой держать патчи, здоровье, SLA и захват трафика')
    rn.add_argument('--forcad', help='адрес табло ForcAD для SLA (без него SLA не собирается)')
    rn.add_argument('--capture', metavar='IFACE', help='интерфейс для tcpdump (напр. any, eth0)')
    rn.add_argument('--port', dest='ports', action='append', type=int, default=[], metavar='PORT',
                    help='порт сервиса для захвата (повторяемый); без портов — весь TCP')
    rn.add_argument('--rotate', type=int, default=30, help='период ротации pcap, с')
    rn.add_argument('--health-interval', type=int, default=20, help='период локальной проверки, с')
    rn.add_argument('--sync-interval', type=int, default=15, help='период опроса очереди патчей, с')
    rn.add_argument('--game-interval', type=int, default=20, help='период опроса SLA ForcAD, с')
    rn.add_argument('--scan-interval', type=int, default=300,
                    help='автоскан каталогов сервисов каждые N секунд; 0 — выключить')
    rn.add_argument('--scan-tool', action='append', choices=('bandit', 'semgrep', 'gitleaks'), default=[],
                    help='внешний анализатор для автоскана (повторяемый)')
    rn.set_defaults(fn=cmd_run_supervisor)
    c = sub.add_parser('scan', help='скан исходников')
    c.add_argument('path')
    c.add_argument('--service', help='имя сервиса в панели (по умолчанию — имя каталога)')
    c.add_argument('--kind', default='web', choices=('web', 'binary', 'crypto', 'other'))
    c.add_argument('--exclude', action='append', default=[])
    c.add_argument('--push', action='store_true', help='отправить находки и исходники в панель')
    c.add_argument('--out', help='сохранить находки в JSON-файл')
    c.add_argument('--show', type=int, default=30)
    c.add_argument('--codeql', action='store_true', help='дополнительно прогнать CodeQL (если установлен)')
    c.add_argument('--allow-codeql-build', action='store_true', help='разрешить CodeQL запускать сборку проекта')
    c.add_argument('--tool', action='append', choices=('bandit', 'semgrep', 'gitleaks'), default=[],
                   help='дополнительный локальный сканер; можно повторять')
    c.add_argument('--tool-timeout', type=int, default=120, help='лимит времени каждого сканера, с')
    c.add_argument('--semgrep-config', help='локальный файл правил; по умолчанию правила adkit')
    c.add_argument('--sarif', action='append', default=[], help='импорт SARIF другого сканера; можно повторять')
    c.set_defaults(fn=cmd_scan)
    tools = sub.add_parser('tools', help='проверить наличие и версии внешних инструментов')
    tools.set_defaults(fn=cmd_tools)
    p = sub.add_parser('probe', help='проверить указанные TCP-порты одной разрешённой цели через Nmap')
    p.add_argument('--target', required=True, help='IPv4 или IPv6, без DNS')
    p.add_argument('--port', action='append', type=int, required=True, help='порт; можно повторять')
    p.add_argument('--allowed-cidr', action='append', required=True, help='разрешённая подсеть; можно повторять')
    p.add_argument('--out', help='сохранить JSON-отчёт')
    p.set_defaults(fn=cmd_probe)
    y = sub.add_parser('sync', help='выполнять задачи панели (патчи)')
    y.add_argument('--once', action='store_true')
    y.add_argument('--interval', type=int, default=20)
    y.set_defaults(fn=cmd_sync)
    t = sub.add_parser('attacks', help='события атак из pcap (tcpdump) → панель')
    t.add_argument('pcap', nargs='+')
    t.add_argument('--service', help='имя сервиса в панели')
    t.add_argument('--port', dest='ports', action='append', metavar='PORT[:NAME]', help='порт сервиса (повторяемый)')
    t.add_argument('--flag-regex', default=r'[A-Z0-9]{31}=', help='формат флага ForcAD')
    t.add_argument('--push', action='store_true')
    t.add_argument('--show', type=int, default=20)
    t.set_defaults(fn=cmd_attacks)
    g = sub.add_parser('game', help='опрос ForcAD: состояние команд и SLA → панель')
    g.add_argument('--forcad', required=True, help='адрес табло ForcAD, например http://10.10.10.10')
    g.add_argument('--interval', type=int, default=30)
    g.add_argument('--once', action='store_true')
    g.set_defaults(fn=cmd_game)
    n = sub.add_parser('nginx-logging', help='конфиг nginx: журнал POST/PUT с телом в JSON')
    n.add_argument('--out', default='/etc/nginx/conf.d/adkit-log.conf')
    n.add_argument('--force', action='store_true')
    n.set_defaults(fn=cmd_nginx)
    ng = sub.add_parser('nginx-guard', help='журнал + мягкий WAF, применяется с бэкапом и nginx -t')
    ng.add_argument('--out', default='/etc/nginx/conf.d/adkit-guard.conf')
    ng.add_argument('--waf', action='store_true', help='включить мягкий WAF и лимит частоты (следите за SLA)')
    ng.add_argument('--reload', action='store_true', help='перезагрузить nginx после успешной проверки')
    ng.add_argument('--show', action='store_true', help='только показать конфиг, не записывать')
    ng.set_defaults(fn=cmd_nginx_guard)
    hd = sub.add_parser('harden', help='отчёт о защитах ELF и флаги безопасной сборки')
    hd.add_argument('path')
    hd.set_defaults(fn=cmd_harden)
    args = ap.parse_args(argv)
    try:
        return args.fn(args) or 0
    except P.PanelError as exc:
        print('ошибка: %s' % exc, file=sys.stderr)
        return 2
    except (OSError, ValueError) as exc:
        print('ошибка: %s' % exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
