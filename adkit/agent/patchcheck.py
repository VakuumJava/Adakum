"""Local readiness and record checks. This command never applies a patch."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time

from . import patching


def _inspect(name, config, mode):
    profile = config['services'][name]
    if not isinstance(profile, dict) or not isinstance(profile.get('root'), str) or not profile['root']:
        raise ValueError('не задан каталог сервиса')
    root = Path(profile['root'])
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError('нужен существующий абсолютный каталог сервиса без ссылки')
    checked = patching.policy(root.resolve(), name, config)
    kind = patching.profile_kind(checked)
    if mode == 'validate':
        if kind == 'none':
            raise ValueError('не настроена функциональная проверка')
        return 'профиль прочитан, без запуска'
    if mode == 'health':
        if not checked.get('health'):
            raise ValueError('не настроена проверка доступности')
        return patching.health(checked)
    if not checked.get('record_check'):
        raise ValueError('не настроена проверка записи и чтения')
    with tempfile.TemporaryDirectory(prefix='adkit-record-') as directory:
        state = Path(directory) / 'record'
        patching.health(checked, semantic=False)
        patching.record_check(checked, root, state, 'before')
        patching.record_check(checked, root, state, 'after')
    return 'запись, чтение и повторное чтение прошли'


def inspect_service(name, config, mode):
    start = time.monotonic()
    try:
        detail = _inspect(name, config, mode)
        ok = True
    except ValueError as exc:
        ok, detail = False, str(exc)
    except (OSError, TypeError, KeyError, RuntimeError) as exc:
        ok, detail = False, 'локальная проверка недоступна (%s)' % type(exc).__name__
    return {'name': name, 'ok': ok, 'detail': detail,
            'elapsed_ms': round((time.monotonic() - start) * 1000, 1)}


def main(argv=None):
    parser = argparse.ArgumentParser(description='Проверка локальных профилей патчей без применения изменений')
    parser.add_argument('--policy', default=os.environ.get('ADKIT_PATCH_POLICY'), help='файл политики')
    parser.add_argument('--service', help='только этот сервис')
    parser.add_argument('--json', action='store_true', help='машиночитаемый отчёт без адресов и команд')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--health', dest='mode', action='store_const', const='health',
                      help='проверить только HTTP и ожидаемый JSON без запуска команд')
    mode.add_argument('--run', dest='mode', action='store_const', const='records',
                      help='выполнить проверку с созданием тестовых записей')
    parser.set_defaults(mode='validate')
    args = parser.parse_args(argv)
    report = {'schema': 1, 'mode': args.mode, 'ok': False, 'services': []}
    try:
        if not args.policy:
            raise ValueError('укажите --policy или ADKIT_PATCH_POLICY')
        config = patching.read_policy(args.policy)
        services = config['services']
        if not services:
            raise ValueError('список services пуст')
        if args.service and args.service not in services:
            raise ValueError('сервис не найден в политике')
    except (OSError, ValueError, RuntimeError) as exc:
        error = str(exc) if isinstance(exc, ValueError) else 'не удалось прочитать политику'
        if not args.json:
            parser.error(error)
        print(json.dumps(dict(report, error=error), ensure_ascii=False))
        return 2
    for name in [args.service] if args.service else sorted(services):
        result = inspect_service(name, config, args.mode)
        report['services'].append(result)
        if not args.json:
            print('%s — %s%s' % (name, '' if result['ok'] else 'ошибка проверки. ', result['detail']))
    report['ok'] = all(r['ok'] for r in report['services'])
    if args.json:
        print(json.dumps(report, ensure_ascii=False))
    return int(not report['ok'])


if __name__ == '__main__':
    raise SystemExit(main())
