"""Агент вулнбокса: скан, отправка в панель, применение одобренных патчей, конфиг nginx.

  adkit-agent setup --panel https://ad.vakuum.cc --token adkv_... [--insecure]
  adkit-agent scan /srv/app --service web --push
  adkit-agent sync              # забрать задачи (патчи) и выполнить
  adkit-agent nginx-logging --out /etc/nginx/conf.d/adkit-log.conf

Агент не выполняет код проекта: скан читает файлы, патчи применяет утилита patch.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time

from ..agent import autofix, scanner
from ..common import panel as P

def backup_root():
    return os.environ.get('ADKIT_BACKUPS') or '/var/lib/adkit/backups'


def _sha(text):
    return hashlib.sha256(text.encode('utf-8', 'surrogatepass')).hexdigest()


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
    return supervisor.run(forcad_url=args.forcad, iface=args.capture, ports=args.ports, rotate=args.rotate)


def cmd_discover(args):
    """Найти сервисы по docker ps: имя, образ, порт, каталог compose. Зарегистрировать в панели."""
    fmt = '{{.Names}}\t{{.Image}}\t{{.Ports}}\t{{.Label "com.docker.compose.project.working_dir"}}'
    try:
        out = subprocess.run(['docker', 'ps', '--format', fmt], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError) as exc:
        print('docker недоступен: %s' % exc, file=sys.stderr)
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


def cmd_scan(args):
    root = os.path.abspath(args.path)
    service = args.service or os.path.basename(root.rstrip('/'))
    findings = scanner.scan(root, exclude=args.exclude)
    for f in findings:
        if f.get('autofix'):
            fix = autofix.autofix(root, f)
            if fix:
                f['autofix_diff'] = autofix.unified_diff(fix['file'], fix['before'], fix['after'])
    counts = {}
    for f in findings:
        counts[f['severity']] = counts.get(f['severity'], 0) + 1
    print('файлы: %s' % json.dumps(scanner.languages(root, args.exclude), ensure_ascii=False))
    print('находки: %s' % json.dumps(counts, ensure_ascii=False))
    for f in findings[:args.show]:
        print('  [%s] %s  %s:%d  %s' % (f['severity'], f['rule'], f['file'], f['line'], f['snippet'][:100]))
    if args.out:
        with open(args.out, 'w', encoding='utf-8') as handle:
            json.dump(findings, handle, ensure_ascii=False, indent=1)
        print('отчёт: %s' % args.out)
    source = 'scan'
    if args.codeql:
        from ..agent import codeql
        if not codeql.available():
            print('codeql не установлен — пропускаю (быстрый скан уже выполнен)')
        else:
            print('CodeQL: собираю базу и анализирую (может занять минуты)…')
            try:
                extra = codeql.analyze(root)
                findings.extend(extra)
                source = 'scan+codeql'
                print('CodeQL добавил находок: %d' % len(extra))
            except (RuntimeError, OSError) as exc:
                print('CodeQL не отработал: %s' % exc)
    if args.push:
        panel = P.Panel()
        panel.post('/agent/services', {'services': [{'name': service, 'kind': args.kind, 'path': root}]})
        result = panel.post('/agent/findings', {'service': service, 'findings': findings, 'source': source})
        files = [{'path': p, 'content': c} for p, c in scanner.sources(root, args.exclude)]
        panel.post('/agent/sources', {'service': service, 'files': files, 'replace': True})
        print('в панель: новых %d, всего %d; исходников %d' % (result['new'], result['total'], len(files)))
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


def _backup(patch_id, rel, root):
    src = os.path.join(root, rel)
    dest = os.path.join(backup_root(), str(patch_id), rel)
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    if os.path.exists(src):
        shutil.copy2(src, dest)
        return True
    open(dest + '.absent', 'w').close()
    return False


def _patch(root, diff, reverse=False, dry=False):
    cmd = ['patch', '-p1', '--forward', '--batch', '--no-backup-if-mismatch', '-d', root]
    if reverse:
        cmd.append('-R')
    if dry:
        cmd.append('--dry-run')
    return subprocess.run(cmd, input=diff, capture_output=True, text=True, timeout=60)


def apply_patch(task):
    """Применить одобренный патч: проверка хэшей, резервная копия, dry-run, применение."""
    root = task['path']
    if not root or not os.path.isdir(root):
        return 'failed', 'каталог сервиса не найден: %s' % root
    for item in task.get('files') or []:
        full = os.path.join(root, item['path'])
        if item.get('sha_before') and os.path.exists(full):
            with open(full, encoding='utf-8', errors='surrogateescape') as handle:
                if _sha(handle.read()) != item['sha_before']:
                    return 'failed', 'файл %s изменился после создания патча: применение отменено' % item['path']
    dry = _patch(root, task['diff'], dry=True)
    if dry.returncode != 0:
        return 'failed', 'патч не ложится на текущий код:\n' + (dry.stdout + dry.stderr)[-2000:]
    for item in task.get('files') or []:
        _backup(task['patch_id'], item['path'], root)
    done = _patch(root, task['diff'])
    if done.returncode != 0:
        return 'failed', 'ошибка применения:\n' + (done.stdout + done.stderr)[-2000:]
    restart = task.get('container')
    note = done.stdout[-1500:]
    if restart:
        r = subprocess.run(['docker', 'restart', restart], capture_output=True, text=True, timeout=120)
        note += '\nперезапуск %s: код %d' % (restart, r.returncode)
    return 'done', note


def revert_patch(task):
    root = task['path']
    base = os.path.join(backup_root(), str(task['patch_id']))
    if not os.path.isdir(base):
        return 'failed', 'резервной копии нет'
    restored = []
    for dirpath, _, files in os.walk(base):
        for name in files:
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, base)
            target = os.path.join(root, rel)
            if name.endswith('.absent'):
                rel = os.path.relpath(full[:-len('.absent')], base)
                target = os.path.join(root, rel)
                if os.path.exists(target):
                    os.remove(target)
            else:
                os.makedirs(os.path.dirname(target), exist_ok=True)
                shutil.copy2(full, target)
            restored.append(rel)
    if task.get('container'):
        subprocess.run(['docker', 'restart', task['container']], capture_output=True, timeout=120)
    return 'done', 'восстановлено файлов: %d' % len(restored)


def cmd_sync(args):
    panel = P.Panel()
    while True:
        tasks = panel.get('/agent/tasks')
        for task in tasks:
            payload = json.loads(task.get('payload') or '{}')
            try:
                panel.post('/agent/tasks/%d' % task['id'], {'status': 'running'})
                if task['kind'] == 'apply_patch':
                    status, text = apply_patch(payload)
                elif task['kind'] == 'revert_patch':
                    status, text = revert_patch(payload)
                else:
                    status, text = 'failed', 'неизвестная задача %s' % task['kind']
            except Exception as exc:  # задача не должна ронять агент
                status, text = 'failed', '%s: %s' % (type(exc).__name__, exc)
            print('задача #%d %s: %s' % (task['id'], task['kind'], status))
            panel.post('/agent/tasks/%d' % task['id'], {'status': status, 'result': text})
        if args.once:
            return 0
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
        print('  [%s] %s  (%s)' % (ev['severity'], ev['summary'], ev['signature']))
    if args.push and events:
        result = P.Panel().post('/agent/attacks', {'events': events})
        print('в панель: новых групп %d, флагов ушло по известным группам %d'
              % (result['new'], result['flag_alerts']))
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
    c.set_defaults(fn=cmd_scan)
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
