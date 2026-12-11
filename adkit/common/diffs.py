"""Strict text-only unified diffs, shared by panel and agent.

No fuzzy offsets, renames, binary patches, arbitrary paths or external commands.
"""
from pathlib import PurePosixPath
import difflib
import ast
import json
import re

MAX_DIFF = 2 * 1024 * 1024
MAX_FILES = 100
HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(?:.*)$')


def safe_path(value):
    if not isinstance(value, str) or not value or any(c in value for c in ('\\', '\x00', '\n', '\r', '\t')):
        raise ValueError('некорректный путь в diff')
    path = PurePosixPath(value)
    if path.is_absolute() or any(p in ('', '.', '..') for p in value.split('/')) or str(path) != value:
        raise ValueError('путь должен быть относительным и оставаться внутри сервиса')
    return value


def _header(line, prefix):
    value = line[4:].rstrip('\r\n').split('\t', 1)[0]
    if value == '/dev/null':
        return None
    if not value.startswith(prefix + '/'):
        raise ValueError('ожидается путь %s/ в diff' % prefix)
    return safe_path(value[2:])


def parse(diff):
    if not isinstance(diff, str) or len(diff.encode('utf-8')) > MAX_DIFF:
        raise ValueError('diff слишком большой или имеет неверный формат')
    lines, i, files, seen = diff.splitlines(True), 0, [], set()
    while i < len(lines):
        if not lines[i].strip() or lines[i].startswith(('diff --git ', 'index ')):
            i += 1
            continue
        if not lines[i].startswith('--- ') or i + 1 >= len(lines) or not lines[i + 1].startswith('+++ '):
            raise ValueError('ожидаются заголовки --- a/ и +++ b/')
        old, new = _header(lines[i], 'a'), _header(lines[i + 1], 'b')
        path = new or old
        if path is None or (old and new and old != new) or path in seen:
            raise ValueError('пустой, повторный путь или переименование в diff')
        seen.add(path)
        if len(seen) > MAX_FILES:
            raise ValueError('слишком много файлов в одном патче')
        i += 2
        hunks = []
        while i < len(lines) and lines[i].startswith('@@ '):
            match = HUNK.match(lines[i].rstrip('\r\n'))
            if not match:
                raise ValueError('некорректный заголовок hunk')
            a, ac, b, bc = (int(v) if v is not None else 1 for v in match.groups())
            if (ac and a < 1) or (bc and b < 1):
                raise ValueError('некорректная нумерация строк')
            i += 1
            entries, old_count, new_count = [], 0, 0
            while old_count < ac or new_count < bc:
                if i >= len(lines) or not lines[i] or lines[i][0] not in ' +-':
                    raise ValueError('обрезанное тело hunk')
                tag, text = lines[i][0], lines[i][1:]
                old_count += tag in ' -'
                new_count += tag in ' +'
                if old_count > ac or new_count > bc:
                    raise ValueError('число строк не совпадает с заголовком hunk')
                entries.append([tag, text])
                i += 1
                if i < len(lines) and lines[i].startswith('\\ No newline at end of file'):
                    if not entries[-1][1].endswith('\n'):
                        raise ValueError('некорректная отметка конца файла')
                    entries[-1][1] = entries[-1][1][:-1]
                    i += 1
            hunks.append({'old_start': a, 'old_count': ac, 'new_start': b, 'new_count': bc, 'lines': entries})
        if not hunks:
            raise ValueError('нет изменений строк в diff')
        files.append({'path': path, 'old': old, 'new': new, 'hunks': hunks})
    if not files:
        raise ValueError('пустой diff')
    return files


def apply(change, before):
    if change['old'] is None and before is not None:
        raise ValueError('создаваемый файл уже существует: ' + change['path'])
    if change['old'] is not None and before is None:
        raise ValueError('исходный файл отсутствует: ' + change['path'])
    lines = (before or '').splitlines(True)
    out, cursor = [], 0
    for hunk in change['hunks']:
        pos = hunk['old_start'] - (1 if hunk['old_count'] else 0)
        if pos < cursor or pos > len(lines):
            raise ValueError('перекрывающиеся или смещённые изменения')
        out.extend(lines[cursor:pos])
        if hunk['new_start'] != len(out) + (1 if hunk['new_count'] else 0):
            raise ValueError('новая нумерация строк не совпадает с diff')
        cursor = pos
        for tag, text in hunk['lines']:
            if tag in ' -':
                if cursor >= len(lines) or lines[cursor] != text:
                    raise ValueError('контекст изменился: ' + change['path'])
                cursor += 1
            if tag in ' +':
                out.append(text)
    out.extend(lines[cursor:])
    after = ''.join(out)
    if change['new'] is None:
        if after:
            raise ValueError('удаление файла оставляет строки')
        return None
    return after


def unified(path, before, after):
    safe_path(path)
    out = []
    for line in difflib.unified_diff((before or '').splitlines(True), (after or '').splitlines(True),
            '/dev/null' if before is None else 'a/' + path,
            '/dev/null' if after is None else 'b/' + path, n=3):
        out.append(line if line.endswith('\n') else line + '\n\\ No newline at end of file\n')
    return ''.join(out)


def validate(path, text):
    if text is None:
        return
    if path.endswith('.py'):
        try:
            ast.parse(text.encode('utf-8'), filename=path)
        except SyntaxError as exc:
            raise ValueError('некорректный синтаксис Python: %s:%s' % (path, exc.lineno))
    elif path.endswith('.json'):
        json.loads(text)
