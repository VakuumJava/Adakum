"""Ферма A/D: запуск включённых эксплойтов по командам игры и сдача флагов.

Ограничения, которые соблюдает ферма (проверяются и в коде, и в тестах):
- цели только из игровых подсетей (allowed_cidrs из панели), наша команда исключается;
- каждый эксплойт — отдельный процесс в пустом каталоге, с лимитом времени, памяти и файлов;
- stdout эксплойта читается с ограничением размера, флаги выбираются по формату из настроек;
- сдача флагов — тем способом, который задан в панели (ForcAD HTTP, TCP или внешняя команда).
Эксплойты пишут участники команды и проверяют перед включением: ферма их не редактирует.
"""
import base64
import ipaddress
import json
import os
import re
import shutil
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from ..common import forcad
from ..common import process

MAX_OUTPUT = 256 * 1024
MEM_LIMIT = 512 * 1024 * 1024
STATE = os.environ.get('ADKIT_FARM_STATE') or os.path.expanduser('~/.adkit-farm-state.json')


# Запускатель: лимиты памяти и файлов ставятся внутри дочернего процесса (preexec_fn в потоках небезопасен).
LAUNCHER = """
import resource, runpy, sys
resource.setrlimit(resource.RLIMIT_AS, (%d, %d))
resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name='__main__')
""" % (MEM_LIMIT, MEM_LIMIT)


def in_game_network(ip, cidrs, our_ip=''):
    """IP входит в игровую подсеть и не принадлежит нашей команде."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        if our_ip and addr == ipaddress.ip_address(our_ip):
            return False
        networks = [ipaddress.ip_network(c, strict=False) for c in cidrs.replace(',', ' ').split()]
        return any(addr in network for network in networks)
    except (ValueError, AttributeError, TypeError):
        return False


def run_exploit(code, target_ip, timeout, flag_regex, attack_data=None, service='', port=None):
    """Один запуск эксплойта: (флаги, ошибка, длительность). Код — байты скрипта."""
    if not code:
        return [], 'пустой эксплойт', 0.0
    try:
        timeout = float(timeout)
        if not 0 < timeout <= 120:
            raise ValueError('таймаут должен быть от 0 до 120 секунд')
        pattern = re.compile(flag_regex)
    except (TypeError, ValueError, re.error) as exc:
        return [], 'неверные параметры запуска: ' + str(exc), 0.0
    folder = tempfile.mkdtemp(prefix='adkit-run-')
    try:
        path = os.path.join(folder, 'exploit.py')
        with open(path, 'wb') as handle:
            handle.write(code)
        os.chmod(path, 0o600)
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': folder, 'TMPDIR': folder,
               'ATTACK_DATA': json.dumps(attack_data or {}), 'TARGET_SERVICE': service, 'TARGET_IP': target_ip,
               'PYTHONDONTWRITEBYTECODE': '1'}
        args = [sys.executable, '-I', '-c', LAUNCHER, path, target_ip] + ([str(port)] if port else [])
        result = process.run(args, cwd=folder, env=env, timeout=timeout, max_output=MAX_OUTPUT)
        error = ('таймаут %s с' % timeout if result.error == 'timeout' else
                 'превышен лимит вывода' if result.error == 'output_limit' else
                 'код %s: %s' % (result.returncode, result.stderr[-200:].decode('utf-8', 'replace')) if result.returncode else '')
        text = result.stdout.decode('utf-8', 'replace')
        flags = []
        for match in pattern.finditer(text):
            if match.group() not in flags:
                flags.append(match.group())
        return flags, error, result.duration
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def load_state():
    try:
        with open(STATE, encoding='utf-8') as handle:
            state = json.load(handle)
            if not isinstance(state, dict) or not isinstance(state.get('submitted', {}), dict):
                raise ValueError('invalid farm state')
            return state
    except (OSError, ValueError):
        return {'submitted': {}}


def save_state(state):
    os.makedirs(os.path.dirname(os.path.abspath(STATE)), exist_ok=True)
    tmp = STATE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
        os.chmod(tmp, 0o600)
        json.dump(state, handle)
    os.replace(tmp, STATE)


def run_round(panel_cfg, exploits, targets, settings, round_no, workers=16, queue=None):
    """Один раунд: все включённые эксплойты против всех допустимых команд, затем сдача флагов.

    panel_cfg — settings из панели (farm), targets — ответ /farm/targets, exploits — /farm/exploits.
    Возвращает {'runs': [...], 'flags': [...]} для отправки в /farm/report.
    """
    cidrs = settings.get('allowed_cidrs', '')
    our = settings.get('our_ip', '')
    regex = settings.get('flag_regex') or forcad.FLAG_RE
    timeout = max(3, min(120, int(panel_cfg.get('timeout', 30))))
    state = load_state()
    known = state.setdefault('submitted', {})
    jobs = []
    for exploit in exploits:
        for team in targets.get('teams', []):
            if not in_game_network(team['ip'], cidrs, our):
                continue
            jobs.append((exploit, team))

    def work(job):
        exploit, team = job
        try:
            code = base64.b64decode(exploit.get('code_b64', ''), validate=True)
            flags, error, seconds = run_exploit(code, team['ip'], exploit.get('timeout') or timeout, regex,
                                                targets.get('attack_data'), exploit.get('service', ''))
        except (OSError, ValueError, TypeError) as exc:
            flags, error, seconds = [], 'ошибка запуска: ' + type(exc).__name__, 0.0
        return exploit, team, flags, error, seconds

    runs, found = [], {}
    with ThreadPoolExecutor(max_workers=max(1, min(workers, len(jobs) or 1))) as pool:
        for exploit, team, flags, error, seconds in pool.map(work, jobs):
            runs.append({'exploit_id': exploit['id'], 'team_ip': team['ip'], 'flags': len(flags),
                         'ok': not error, 'error': error, 'duration': round(seconds, 3)})
            for flag in flags:
                if flag not in known:
                    found.setdefault(flag, {'flag': flag, 'exploit_id': exploit['id'], 'team_ip': team['ip'],
                                            'service': exploit.get('service', ''), 'round': round_no,
                                            'source': 'farm'})
    for item in (queue or []):
        found.setdefault(item['flag'], dict(item, source=item.get('source', 'manual')))
    pending = [f for f in found if f not in known]
    flags_out = []
    if pending:
        results = submit(settings, pending)
        for flag, status, msg in results:
            info = found[flag]
            info.update(status=status, msg=msg[:300])
            flags_out.append(info)
            if status in ('accepted', 'npc', 'old', 'own', 'dup', 'invalid'):
                known[flag] = status
    report = {'runs': runs, 'flags': flags_out, 'round': round_no}
    # Keep the report until the panel acknowledges it, together with deduplication state.
    state['pending_report'] = report
    save_state(state)
    return report


def submit(settings, flags):
    """Сдача пачкой; при ошибке связи все флаги получают статус retry (повторятся в следующем раунде)."""
    try:
        return forcad.submit(settings, flags)
    except forcad.GameError as exc:
        return [(flag, 'retry', str(exc)[:300]) for flag in flags]
