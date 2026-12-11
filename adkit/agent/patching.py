"""Verified patch transactions with durable manifests and conflict-aware rollback.

Syntax checks never execute source. Optional commands/health checks come only
from an operator-owned local policy, never from the panel task payload.
"""
import ast
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import time
import urllib.request

from ..common import diffs, process

MAX_FILE = 2 * 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest() if data is not None else None


def target(root, rel):
    diffs.safe_path(rel)
    path = root
    for part in rel.split('/'):
        path = path / part
        if path.is_symlink():
            raise ValueError('символическая ссылка запрещена: ' + rel)
    if path.exists() and not path.is_file():
        raise ValueError('ожидается обычный файл: ' + rel)
    return path


def read(path):
    if not path.exists():
        return None
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, 'rb') as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE:
            raise ValueError('необычный или слишком большой файл')
        data = handle.read(MAX_FILE + 1)
        if len(data) > MAX_FILE:
            raise ValueError('слишком большой файл')
        return data


def atomic(path, data, mode=0o600, owner=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    if data is None:
        path.unlink(missing_ok=True)
    else:
        fd, name = tempfile.mkstemp(prefix='.adkit-', dir=str(path.parent))
        try:
            with os.fdopen(fd, 'wb') as handle:
                if owner is not None:
                    os.fchown(handle.fileno(), *owner)
                os.fchmod(handle.fileno(), mode)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(name, path)
        finally:
            if os.path.exists(name):
                os.unlink(name)
    directory = os.open(str(path.parent), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def save(base, manifest):
    atomic(base / 'manifest.json', json.dumps(manifest, ensure_ascii=False, indent=2).encode())


def context(task, backups):
    pid = str(task.get('patch_id', ''))
    if not pid.isdigit() or int(pid) < 1:
        raise ValueError('некорректный номер патча')
    raw = Path(task.get('path') or '')
    if not task.get('path') or raw.is_symlink() or not raw.is_dir():
        raise ValueError('каталог сервиса не найден или является ссылкой')
    root = raw.resolve()
    backups = Path(backups).resolve()
    if backups == root or root in backups.parents:
        raise ValueError('резервные копии должны находиться вне каталога сервиса')
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    base = backups / pid
    if base.is_symlink():
        raise ValueError('каталог резервной копии является ссылкой')
    return root, backups, base


@contextmanager
def locked(root, backups):
    path = backups / ('.lock-' + hashlib.sha256(str(root).encode()).hexdigest())
    fd = os.open(str(path), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        # Fail instead of waiting forever behind a stuck agent.
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError('для сервиса уже выполняется другой патч')
        yield
    finally:
        os.close(fd)


def policy(root, service):
    file = os.environ.get('ADKIT_PATCH_POLICY')
    if not file:
        return {}
    data = json.loads(Path(file).read_text())
    profile = data.get('services', {}).get(service, {})
    if profile and Path(profile.get('root', '')).resolve() != root:
        raise ValueError('корень сервиса не совпадает с локальной политикой проверок')
    return profile


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def health(profile, semantic=True):
    rule = profile.get('health')
    if not rule:
        return
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    attempts = max(1, min(int(rule.get('attempts', 3)), 10))
    for attempt in range(attempts):
        try:
            with opener.open(rule['url'], timeout=3) as response:
                if response.status != int(rule.get('status', 200)):
                    raise ValueError('неожиданный HTTP-статус')
                if semantic and rule.get('json_equals'):
                    body = response.read(65537)
                    if len(body) > 65536:
                        raise ValueError('слишком большой ответ проверки')
                    obj = json.loads(body)
                    if not isinstance(obj, dict) or any(obj.get(k) != v for k, v in rule['json_equals'].items()):
                        raise ValueError('ответ health-check не соответствует ожиданиям')
                return
        except (OSError, ValueError):
            if attempt + 1 == attempts:
                raise ValueError('health-check не прошёл')
            time.sleep(.2)


def restart(container):
    if container:
        if not isinstance(container, str) or container.startswith('-'):
            raise ValueError('некорректное имя контейнера')
        result = process.run(['docker', 'restart', container], timeout=120, max_output=65536)
        if result.error or result.returncode:
            raise ValueError('перезапуск контейнера не выполнен')


def verify_syntax(path, data):
    if data is None:
        return
    if path.endswith('.py'):
        ast.parse(data, filename=path)
    elif path.endswith('.json'):
        json.loads(data.decode('utf-8'))


def check_commands(profile, root):
    for argv in profile.get('checks', []):
        if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x for x in argv):
            raise ValueError('проверка должна быть массивом аргументов без shell')
        env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'}
        result = process.run(argv, cwd=str(root), env=env,
                             timeout=max(1, min(int(profile.get('timeout', 30)), 120)), max_output=262144)
        if result.error or result.returncode:
            raise ValueError('локальная проверка не прошла: %s (код %s, %s)' % (argv[0], result.returncode, result.error))


def load_manifest(base, root):
    file = base / 'manifest.json'
    if not file.exists():
        return None
    manifest = json.loads(read(file))
    if manifest.get('schema') != 1 or manifest.get('root') != str(root):
        raise ValueError('резервная копия принадлежит другому сервису или имеет неизвестный формат')
    return manifest


def restore(root, base, manifest):
    # Check every path and backup before changing any file; preserve later edits.
    prepared = []
    for item in manifest['files']:
        path = target(root, item['path'])
        current = digest(read(path))
        if current not in (item['before'], item['after']):
            raise ValueError('откат отменён: файл изменён после патча: ' + item['path'])
        data = read(target(base, item['backup'])) if item['before'] is not None else None
        if digest(data) != item['before']:
            raise ValueError('резервная копия повреждена: ' + item['path'])
        prepared.append((path, data, item['mode'], (item['uid'], item['gid']), current))
    manifest['state'] = 'rolling_back'
    save(base, manifest)
    for path, data, mode, owner, current in prepared:
        target(root, path.relative_to(root).as_posix())
        if digest(read(path)) != current:
            raise ValueError('файл изменился во время отката: ' + str(path))
        if current != digest(data):
            atomic(path, data, mode, owner)
    manifest['state'] = 'rolled_back'
    save(base, manifest)


def apply(task, backups):
    try:
        root, backups, base = context(task, backups)
        with locked(root, backups):
            manifest = load_manifest(base, root)
            diff_hash = digest(task['diff'].encode('utf-8'))
            if manifest:
                if manifest['diff_sha256'] != diff_hash:
                    raise ValueError('номер патча уже занят другим diff')
                if manifest['state'] == 'applied':
                    if all(digest(read(target(root, f['path']))) == f['after'] for f in manifest['files']):
                        return 'done', 'патч уже применён; резервная копия сохранена'
                    raise ValueError('содержимое изменилось после применения патча')
                if manifest['state'] in ('prepared', 'rolling_back'):
                    restore(root, base, manifest)
                    restart(task.get('container'))
                    health(policy(root, task.get('service', '')), semantic=False)
                    return 'failed', 'прерванное применение восстановлено; требуется повторное применение'
            elif base.exists() and any(base.iterdir()):
                raise ValueError('найдена резервная копия старого формата; перезапись запрещена')
            changes = diffs.parse(task['diff'])
            supplied = task.get('files') or []
            expected = {f['path']: f for f in supplied}
            if len(expected) != len(supplied) or set(expected) != {c['path'] for c in changes}:
                raise ValueError('список файлов задания не совпадает с diff')
            profile = policy(root, task.get('service', ''))
            staged, total = [], 0
            for change in changes:
                path = target(root, change['path'])
                before = read(path)
                total += len(before or b'')
                if total > 16 * MAX_FILE:
                    raise ValueError('превышен суммарный размер файлов патча')
                if change['old'] and (not expected[change['path']].get('sha_before') or
                        digest(before) != expected[change['path']]['sha_before']):
                    raise ValueError('файл изменился после создания патча: ' + change['path'])
                after = diffs.apply(change, before.decode('utf-8') if before is not None else None)
                after = after.encode('utf-8') if after is not None else None
                if len(after or b'') > MAX_FILE:
                    raise ValueError('результат патча слишком большой')
                verify_syntax(change['path'], after)
                mode = stat.S_IMODE(path.stat().st_mode) if before is not None else 0o644
                owner = (path.stat().st_uid, path.stat().st_gid) if before is not None else (os.geteuid(), os.getegid())
                staged.append((change['path'], before, after, mode, owner))
            health(profile, semantic=False)
            base.mkdir(parents=True, exist_ok=True, mode=0o700)
            manifest = {'schema': 1, 'root': str(root), 'diff_sha256': diff_hash, 'state': 'prepared',
                        'patch_id': int(task['patch_id']), 'files': []}
            for n, (rel, before, after, mode, owner) in enumerate(staged):
                backup = 'before/%04d' % n
                if before is not None:
                    atomic(base / backup, before)
                manifest['files'].append({'path': rel, 'backup': backup, 'before': digest(before),
                                          'after': digest(after), 'mode': mode, 'uid': owner[0], 'gid': owner[1]})
            save(base, manifest)
            try:
                for rel, before, after, mode, owner in staged:
                    path = target(root, rel)
                    if digest(read(path)) != digest(before):
                        raise ValueError('файл изменился во время применения: ' + rel)
                    atomic(path, after, mode, owner)
                restart(task.get('container'))
                check_commands(profile, root)
                health(profile)
                # Checks are allowed to execute local tests, but not silently
                # change the reviewed files and still report the diff applied.
                if any(digest(read(target(root, rel))) != digest(after) for rel, _, after, _, _ in staged):
                    raise ValueError('проверка изменила файл патча')
                manifest['state'] = 'applied'
                save(base, manifest)
            except Exception as exc:
                try:
                    restore(root, base, manifest)
                    restart(task.get('container'))
                    health(profile, semantic=False)
                    return 'failed', '%s; изменения автоматически откачены' % type(exc).__name__ + ': ' + str(exc)
                except Exception as recovery:
                    return 'failed', 'ошибка: %s; откат требует внимания: %s' % (exc, recovery)
            note = 'проверены хэши и синтаксис Python/JSON; применено файлов: %d' % len(staged)
            note += ('; локальные проверки пройдены' if profile.get('checks') or profile.get('health')
                     else '; функциональная проверка не настроена')
            return 'done', note
    except (OSError, ValueError, KeyError, SyntaxError) as exc:
        return 'failed', str(exc)


def revert(task, backups):
    try:
        root, backups, base = context(task, backups)
        with locked(root, backups):
            manifest = load_manifest(base, root)
            if not manifest:
                raise ValueError('нет проверяемого manifest.json; старая копия требует ручного восстановления')
            restore(root, base, manifest)
            restart(task.get('container'))
            health(policy(root, task.get('service', '')), semantic=False)
            return 'done', 'восстановлено файлов: %d' % len(manifest['files'])
    except (OSError, ValueError, KeyError) as exc:
        return 'failed', str(exc)
