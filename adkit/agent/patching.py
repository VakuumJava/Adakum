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
import re
import shutil
import stat
import tempfile

from ..common import diffs, process
from . import readiness
from .readiness import health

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
    sync_directory(path.parent)


def sync_directory(path):
    directory = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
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


def read_policy(file=None):
    file = file or os.environ.get('ADKIT_PATCH_POLICY')
    if not file:
        return {'services': {}}
    data = readiness.parse_json(Path(file).read_bytes())
    if not isinstance(data, dict) or not isinstance(data.get('services'), dict):
        raise ValueError('в политике проверок нужен объект services')
    for key in ('require_record_check', 'require_health'):
        if key in data and not isinstance(data[key], bool):
            raise ValueError('%s должен быть логическим значением' % key)
    return data


def policy(root, service, data=None):
    if data is None:
        data = read_policy()
    profile = data['services'].get(service, {})
    if not isinstance(profile, dict):
        raise ValueError('неверный профиль проверок сервиса')
    if profile and (not isinstance(profile.get('root'), str) or not Path(profile['root']).is_absolute()
                    or Path(profile['root']).resolve() != root):
        raise ValueError('корень сервиса не совпадает с локальной политикой проверок')
    if 'timeout' in profile and (type(profile['timeout']) is not int or not 1 <= profile['timeout'] <= 120):
        raise ValueError('timeout должен быть целым числом секунд от 1 до 120')
    if data.get('require_health') and not profile.get('health'):
        raise ValueError('для сервиса не задана обязательная проверка доступности')
    if data.get('require_record_check') and not profile.get('record_check'):
        raise ValueError('для сервиса не задана обязательная проверка записи и чтения')
    if 'record_check' in profile:
        validate_command(profile['record_check'])
    if not isinstance(profile.get('checks', []), list):
        raise ValueError('checks должен быть списком команд')
    for argv in profile.get('checks', []):
        validate_command(argv)
    if 'health' in profile:
        readiness.validate(profile['health'])
    return profile


def profile_kind(profile):
    if profile.get('record_check'):
        return 'records'
    if profile.get('checks'):
        return 'tests'
    if profile.get('health'):
        return 'json' if profile['health'].get('json_equals') else 'http'
    return 'none'


def check_kind(service):
    """Report capabilities only. Never send commands, file names or test data."""
    try:
        if not service.get('path'):
            return 'none'
        profile = policy(Path(service['path']).resolve(), service['name'])
        return profile_kind(profile)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return 'error'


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


def validate_command(argv):
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x and '\x00' not in x for x in argv):
        raise ValueError('проверка должна быть массивом аргументов без shell')


def run_check(profile, root, argv, label, extra_env=None):
    validate_command(argv)
    env = {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'PYTHONDONTWRITEBYTECODE': '1'}
    env.update(extra_env or {})
    try:
        result = process.run(argv, cwd=str(root), env=env, timeout=profile.get('timeout', 30), max_output=262144)
    except OSError as exc:
        raise ValueError('%s не запустилась (%s)' % (label, type(exc).__name__)) from None
    if result.error or result.returncode:
        # stdout, stderr and arguments can include data from the service.
        raise ValueError('%s не прошла (%s)' % (label, result.error or 'код %s' % result.returncode))


def check_commands(profile, root):
    for argv in profile.get('checks', []):
        run_check(profile, root, argv, 'локальная проверка')


def record_check(profile, root, state, phase):
    """One operator-owned command, one private temporary state file per transaction."""
    if not profile.get('record_check'):
        return
    label = {'before': 'проверка записи и чтения до патча', 'after': 'проверка данных после патча',
             'restored': 'проверка данных после отката'}[phase]
    run_check(profile, root, profile['record_check'], label,
              {'ADKIT_CHECK_STATE': str(state), 'ADKIT_CHECK_PHASE': phase})
    if phase == 'before' and (state.is_symlink() or not state.is_file() or not state.stat().st_size):
        raise ValueError('проверка не сохранила контрольную запись')


@contextmanager
def record_state(backups, task):
    """Keep the private marker discoverable across an abrupt agent exit."""
    delivery = task.get('_delivery')
    if not delivery:
        with tempfile.TemporaryDirectory(prefix='.check-', dir=str(backups)) as scratch:
            yield Path(scratch) / 'record'
        return
    if not re.fullmatch('[0-9a-f]{32}', delivery):
        raise ValueError('неверный номер доставки')
    directory = backups / ('.check-' + delivery)
    if directory.is_symlink():
        raise ValueError('ошибка каталога контрольной записи')
    directory.mkdir(mode=0o700, exist_ok=bool(task.get('_resume')))
    state = directory / 'record'
    try:
        yield state
    finally:
        # A local checker may leave auxiliary files next to the marker.
        # Cleanup must not change the outcome of an already committed patch.
        shutil.rmtree(directory, ignore_errors=True)


def load_manifest(base, root):
    file = base / 'manifest.json'
    if not file.exists():
        return None
    manifest = json.loads(read(file))
    if (not isinstance(manifest, dict) or manifest.get('schema') != 1 or manifest.get('root') != str(root)
            or str(manifest.get('patch_id')) != base.name or not isinstance(manifest.get('files'), list)
            or not manifest['files'] or manifest.get('state') not in (
                'staging', 'prepared', 'rolling_back', 'applied', 'rolled_back')):
        raise ValueError('резервная копия принадлежит другому сервису или имеет неизвестный формат')
    return manifest


def needs_recovery(task, backups):
    """Only this delivery's durable preparation can require a recovery job."""
    try:
        pid = str(int(task['patch_id']))
        base = Path(backups) / pid
        if base.is_symlink() or not task.get('_delivery'):
            return False
        manifest = load_manifest(base, Path(task['path']).resolve())
        return bool(manifest and manifest.get('delivery') == task['_delivery']
                    and manifest['state'] in ('prepared', 'rolling_back'))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return False


def _matches(root, manifest, version):
    return all(digest(read(target(root, f['path']))) == f[version] for f in manifest['files'])


def _prepare(base, root, staged, task, diff_hash):
    """A partial backup must be distinguishable from an older unknown format."""
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    sync_directory(base.parent)
    manifest = {'schema': 1, 'root': str(root), 'diff_sha256': diff_hash, 'state': 'staging',
                'delivery': task.get('_delivery'), 'service': task.get('service', ''),
                'container': task.get('container'), 'patch_id': int(task['patch_id']), 'files': []}
    for n, (rel, before, after, mode, owner) in enumerate(staged):
        manifest['files'].append({'path': rel, 'backup': 'before/%04d' % n, 'before': digest(before),
                                  'after': digest(after), 'mode': mode, 'uid': owner[0], 'gid': owner[1]})
    save(base, manifest)
    for item, (_, before, _, _, _) in zip(manifest['files'], staged):
        if before is not None:
            path = target(base, item['backup'])
            atomic(path, before)
            if digest(read(path)) != item['before']:
                raise ValueError('не удалось проверить резервную копию: ' + item['path'])
    manifest['state'] = 'prepared'
    save(base, manifest)
    return manifest


def restore(root, base, manifest, task, profile, state=None):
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
    # If restart or verification is interrupted, a retry must finish recovery
    # before another application can start.
    restart(manifest.get('container', task.get('container')))
    health(profile, semantic=False)
    if state is not None:
        record_check(profile, root, state, 'restored')
    elif profile.get('record_check'):
        # The pre-apply marker is deliberately temporary. On an explicit revert
        # or process restart check a fresh round trip on the restored version.
        with tempfile.TemporaryDirectory(prefix='.check-', dir=str(base.parent)) as scratch:
            fresh = Path(scratch) / 'record'
            record_check(profile, root, fresh, 'before')
            record_check(profile, root, fresh, 'restored')
    if not _matches(root, manifest, 'before'):
        raise ValueError('файлы изменились при проверке отката')
    manifest['state'] = 'rolled_back'
    save(base, manifest)


def apply(task, backups):
    try:
        root, backups, base = context(task, backups)
        with locked(root, backups), record_state(backups, task) as state:
            manifest = load_manifest(base, root)
            diff_hash = digest(task['diff'].encode('utf-8'))
            if task.get('_resume') and (not manifest or manifest.get('delivery') != task.get('_delivery')):
                return 'failed', 'Применение прервано до записи манифеста. Требуется новое одобрение.'
            if manifest:
                if manifest['diff_sha256'] != diff_hash:
                    raise ValueError('номер патча уже занят другим diff')
                if manifest['state'] == 'applied':
                    if (manifest.get('delivery') and task.get('_delivery')
                            and manifest['delivery'] != task['_delivery']):
                        raise ValueError('патч уже применён в другом задании')
                    if _matches(root, manifest, 'after'):
                        return 'done', 'патч уже применён; резервная копия сохранена'
                    raise ValueError('содержимое изменилось после применения патча')
                if manifest['state'] in ('prepared', 'rolling_back'):
                    previous = state if task.get('_resume') and state.is_file() and not state.is_symlink() else None
                    profile = policy(root, manifest.get('service', task.get('service', '')))
                    restore(root, base, manifest, task, profile, previous)
                    return 'failed', 'прерванное применение восстановлено; требуется повторное применение'
                if task.get('_resume'):
                    if manifest['state'] == 'staging':
                        return 'failed', 'Создание резервной копии прервано. Файлы сервиса не изменены.'
                    return 'failed', 'При предыдущей попытке изменения уже откачены.'
            elif base.exists() and any(base.iterdir()):
                raise ValueError('найдена резервная копия старого формата; перезапись запрещена')
            changes = diffs.parse(task['diff'])
            supplied = task.get('files') or []
            expected = {f['path']: f for f in supplied}
            if len(expected) != len(supplied) or set(expected) != {c['path'] for c in changes}:
                raise ValueError('список файлов задания не совпадает с diff')
            profile = policy(root, task.get('service', ''))
            if 'incident' in task:
                kind = profile_kind(profile)
                if kind == 'none' or task['incident'].get('checks') != kind:
                    raise ValueError('отложенное применение остановлено, изменились локальные проверки сервиса')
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
            record_check(profile, root, state, 'before')
            manifest = _prepare(base, root, staged, task, diff_hash)
            try:
                for rel, before, after, mode, owner in staged:
                    path = target(root, rel)
                    if digest(read(path)) != digest(before):
                        raise ValueError('файл изменился во время применения: ' + rel)
                    atomic(path, after, mode, owner)
                restart(task.get('container'))
                health(profile)
                check_commands(profile, root)
                record_check(profile, root, state, 'after')
                # Checks are allowed to execute local tests, but not silently
                # change the reviewed files and still report the diff applied.
                if not _matches(root, manifest, 'after'):
                    raise ValueError('проверка изменила файл патча')
                manifest['state'] = 'applied'
                save(base, manifest)
            except Exception as exc:
                try:
                    restore(root, base, manifest, task, profile, state)
                    return 'failed', 'Изменения автоматически откачены. %s' % exc
                except Exception as recovery:
                    if str(recovery) == str(exc):
                        return 'failed', 'Откат требует внимания. Ошибка повторилась при восстановлении. %s' % recovery
                    return 'failed', 'Откат требует внимания. %s. Причина отката — %s' % (recovery, exc)
            note = 'Хэши проверены. Изменено файлов — %d. ' % len(staged)
            if profile.get('record_check'):
                note += 'Проверены запись и чтение до и после патча.'
            elif profile.get('checks'):
                note += 'Локальные тесты пройдены. Сохранность данных отдельно не проверялась.'
            elif profile.get('health'):
                note += 'Проверена доступность HTTP. Запись и чтение не проверялись.'
            else:
                note += 'Функциональная проверка не настроена.'
            return 'done', note
    except (OSError, ValueError, KeyError, TypeError, SyntaxError) as exc:
        return 'failed', str(exc)


def revert(task, backups):
    try:
        root, backups, base = context(task, backups)
        with locked(root, backups):
            manifest = load_manifest(base, root)
            if not manifest:
                raise ValueError('нет проверяемого manifest.json; старая копия требует ручного восстановления')
            if manifest['state'] == 'staging':
                raise ValueError('резервная копия не была завершена, патч не применялся')
            if (task.get('applied_delivery') and manifest.get('delivery')
                    and task['applied_delivery'] != manifest['delivery']):
                raise ValueError('резервная копия относится к другому применению патча')
            if manifest['state'] == 'rolled_back':
                if _matches(root, manifest, 'before'):
                    return 'done', 'откат уже выполнен'
                raise ValueError('содержимое изменилось после отката')
            profile = policy(root, manifest.get('service', task.get('service', '')))
            restore(root, base, manifest, task, profile)
            return 'done', 'восстановлено файлов: %d' % len(manifest['files'])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        return 'failed', str(exc)
