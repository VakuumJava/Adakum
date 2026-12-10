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
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

from ..common import forcad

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
    if our_ip and ip == our_ip:
        return False
    return any(addr in ipaddress.ip_network(c.strip(), strict=False)
               for c in cidrs.replace(',', ' ').split() if c.strip())


def run_exploit(code, target_ip, timeout, flag_regex, attack_data=None, service='', port=None):
    """Один запуск эксплойта: (флаги, ошибка, длительность). Код — байты скрипта."""
    if not code:
        return [], 'пустой эксплойт', 0.0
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
        started = time.monotonic()
        proc = subprocess.Popen(args, cwd=folder, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        try:
            out, err = proc.communicate(timeout=timeout)
            error = '' if proc.returncode == 0 else 'код %s: %s' % (proc.returncode, err[-200:].decode('utf-8', 'replace'))
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, 9)
            except OSError:
                pass
            out, err = proc.communicate()
            error = 'таймаут %d с' % timeout
        text = out[:MAX_OUTPUT].decode('utf-8', 'replace')
        flags = []
        for match in re.finditer(flag_regex, text):
            if match.group() not in flags:
                flags.append(match.group())
        return flags, error, time.monotonic() - started
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def load_state():
    try:
        with open(STATE, encoding='utf-8') as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {'submitted': {}}


def save_state(state):
    tmp = STATE + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as handle:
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
        code = base64.b64decode(exploit.get('code_b64', ''))
        for team in targets.get('teams', []):
            if not in_game_network(team['ip'], cidrs, our):
                continue
            jobs.append((exploit, team, code))

    def work(job):
        exploit, team, code = job
        flags, error, seconds = run_exploit(code, team['ip'], exploit.get('timeout') or timeout, regex,
                                            targets.get('attack_data'), exploit.get('service', ''))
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
    save_state(state)
    return {'runs': runs, 'flags': flags_out, 'round': round_no}


def submit(settings, flags):
    """Сдача пачкой; при ошибке связи все флаги получают статус retry (повторятся в следующем раунде)."""
    try:
        return forcad.submit(settings, flags)
    except forcad.GameError as exc:
        return [(flag, 'retry', str(exc)[:300]) for flag in flags]
