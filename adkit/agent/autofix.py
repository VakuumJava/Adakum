"""Механические исправления с полным diff, включая необходимый импорт shlex.

Каждое преобразование принимает (строки файла, индекс строки, полный текст) и возвращает
новый текст строки или None, если исправление не уверено. Исправленная строка больше не
срабатывает на то же правило (проверяется тестами). Бизнес-логику не переписываем:
SQL-параметризацию делает отдельный модуль, здесь её нет.
"""
import ast
import re

from . import rules as R


def _declared_array(text, name):
    """Размер массива char name[N] в файле или None."""
    m = re.search(r'\bchar\s+%s\s*\[\s*(\d+)\s*\]' % re.escape(name), text)
    return int(m.group(1)) if m else None


def _has_import(text, module):
    return re.search(r'^\s*import\s+%s\b|^\s*from\s+%s\s+import' % (module, module), text, re.M) is not None


def py_yaml_safe(line, lines, idx, text):
    if 'yaml.load(' not in line:
        return None
    new = re.sub(r'yaml\.load\(\s*([^,()]+(?:\([^()]*\))?[^,()]*?)\s*(?:,\s*Loader\s*=\s*[\w.]+\s*)?\)',
                 r'yaml.safe_load(\1)', line)
    return new if new != line else None


def py_debug_off(line, lines, idx, text):
    """Only replace a literal in the selected assignment or call argument."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None
    positions = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
        elif isinstance(node, ast.AnnAssign):
            target = node.target
        elif isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == 'debug' and kw.lineno == idx + 1:
                    positions.append(kw.value)
            continue
        else:
            continue
        if isinstance(target, ast.Name) and target.id in ('DEBUG', 'debug') and target.lineno == idx + 1:
            positions.append(node.value)
    literals = [v for v in positions if isinstance(v, ast.Constant) and v.value is True and v.lineno == idx + 1]
    if len(literals) != 1:
        return None
    # Python reports UTF-8 byte offsets, even when the source includes Cyrillic.
    start, end = literals[0].col_offset, literals[0].end_col_offset
    raw = line.encode('utf-8')
    if raw[start:end] != b'True':
        return None
    return (raw[:start] + b'False' + raw[end:]).decode('utf-8')


def py_jinja_safe(line, lines, idx, text):
    new = re.sub(r'\s*\|\s*safe\b', '', line)
    return new if new != line else None


def py_shell_quote(line, lines, idx, text):
    """os.system(f"cmd {x}") → shlex.quote() вокруг простых выражений в f-строке."""
    m = re.search(r'(f)(["\'])(.*?)\2', line)
    if not m or not re.search(r'os\.system|os\.popen|shell\s*=\s*True', line):
        return None
    body = m.group(3)
    if re.search(r"['\"]", body):
        return None
    names = re.findall(r'\{([A-Za-z_][\w.]{0,60})\}', body)
    remainder = re.sub(r'\{([A-Za-z_][\w.]{0,60})\}', '', body)
    if not names or '{' in remainder or '}' in remainder:
        return None
    new_body = re.sub(r'\{([A-Za-z_][\w.]{0,60})\}', r'{shlex.quote(str(\1))}', body)
    new = line[:m.start()] + 'f' + m.group(2) + new_body + m.group(2) + line[m.end():]
    return new


def php_htmlspecialchars(line, lines, idx, text):
    m = re.search(r'\b(echo|print)\s+(\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]{1,60}\])\s*;', line)
    if not m or len(re.findall(r'\becho\s+\$_|\bprint\s+\$_', line)) != 1:
        return None
    wrapped = 'htmlspecialchars(%s, ENT_QUOTES, \'UTF-8\')' % m.group(2)
    return line[:m.start()] + m.group(1) + ' ' + wrapped + ';' + line[m.end():]


def php_escapeshellarg(line, lines, idx, text):
    if not re.search(r'\b(?:system|exec|shell_exec|passthru|popen)\s*\(', line):
        return None
    hits = list(re.finditer(r'\$_(?:GET|POST|REQUEST|COOKIE)\[[^\]]{1,60}\]', line))
    if len(hits) != 1:
        return None
    hit = hits[0]
    return line[:hit.start()] + 'escapeshellarg(' + hit.group(0) + ')' + line[hit.end():]


def php_unserialize(line, lines, idx, text):
    m = re.search(r'\bunserialize\(\s*(\$[^,()]{1,80})\s*\)', line)
    if not m:
        return None
    return line[:m.start()] + "unserialize(%s, ['allowed_classes' => false])" % m.group(1) + line[m.end():]


def c_gets(line, lines, idx, text):
    m = re.search(r'\bgets\s*\(\s*(\w+)\s*\)', line)
    if not m or not _has_import(text, 'stdio.h') and '#include <stdio.h>' not in text and '#include "stdio.h"' not in text:
        return None
    buf = m.group(1)
    if _declared_array(text, buf) is None:
        return None
    return line[:m.start()] + 'fgets(%s, sizeof(%s), stdin)' % (buf, buf) + line[m.end():]


def c_scanf_width(line, lines, idx, text):
    m = re.search(r'scanf\s*\(\s*"%s"\s*,\s*(\w+)\s*\)', line)
    if not m:
        return None
    size = _declared_array(text, m.group(1))
    if not size or size < 2:
        return None
    return line[:m.start()] + 'scanf("%%%ds", %s)' % (size - 1, m.group(1)) + line[m.end():]


def c_printf_fmt(line, lines, idx, text):
    m = re.search(r'\b(printf|fprintf|syslog|dprintf)\s*\(((?:[^,()]{1,40},\s*)?)([A-Za-z_]\w*)\s*\)', line)
    if not m or m.group(3) in ('stdout', 'stderr', 'NULL'):
        return None
    fmt_arg = m.group(3)
    if m.group(1) == 'fprintf' and not m.group(2):
        return None
    if m.group(1) in ('fprintf', 'dprintf', 'syslog') and not m.group(2):
        return None
    head = m.group(2)
    return line[:m.start()] + '%s(%s"%%s", %s)' % (m.group(1), head, fmt_arg) + line[m.end():]


def c_strcpy(line, lines, idx, text):
    m = re.search(r'\b(strcpy|sprintf)\s*\(\s*(\w+)\s*,\s*(.+?)\s*\)\s*;', line)
    if not m:
        return None
    size = _declared_array(text, m.group(2))
    if not size:
        return None
    if m.group(1) == 'strcpy':
        repl = 'snprintf(%s, sizeof(%s), "%%s", %s);' % (m.group(2), m.group(2), m.group(3))
    else:
        if '"' not in m.group(3) and not m.group(3).startswith('"'):
            return None
        repl = 'snprintf(%s, sizeof(%s), %s);' % (m.group(2), m.group(2), m.group(3))
    return line[:m.start()] + repl + line[m.end():]


def c_read_size(line, lines, idx, text):
    m = re.search(r'\bread\s*\(\s*(\w+)\s*,\s*(\w+)\s*,\s*(\d{3,})\s*\)', line)
    if not m:
        return None
    size = _declared_array(text, m.group(2))
    if not size or int(m.group(3)) <= size:
        return None
    return line[:m.start()] + 'read(%s, %s, sizeof(%s))' % (m.group(1), m.group(2), m.group(2)) + line[m.end():]


TRANSFORMS = {
    'py-yaml-safe': py_yaml_safe, 'py-debug-off': py_debug_off, 'py-jinja-safe': py_jinja_safe,
    'py-shell-quote': py_shell_quote, 'php-htmlspecialchars': php_htmlspecialchars,
    'php-escapeshellarg': php_escapeshellarg, 'php-unserialize': php_unserialize, 'c-gets': c_gets,
    'c-scanf-width': c_scanf_width, 'c-printf-fmt': c_printf_fmt, 'c-strcpy': c_strcpy, 'c-read-size': c_read_size,
}
_RULE_FIX = {r[0]: r[7] for r in R.RULES}


def _apply(text, idx, transform):
    lines = text.split('\n')
    if not 0 <= idx < len(lines):
        return None
    new = transform(lines[idx], lines, idx, text)
    if new is None or new == lines[idx]:
        return None
    lines[idx] = new
    return '\n'.join(lines)


def available(root, finding, text):
    """Имя исправления, если оно применимо к этой строке (иначе None). Используется сканером."""
    name = _RULE_FIX.get(finding['rule'])
    if not name or name not in TRANSFORMS:
        return None
    result = _apply(text, finding['line'] - 1, TRANSFORMS[name])
    return name if result is not None else None


def autofix(root, finding, text=None):
    """{'file', 'before', 'after', 'title'} для находки или None.

    text — текст файла, если он уже прочитан (иначе читаем из root/file)."""
    name = finding.get('autofix') or _RULE_FIX.get(finding.get('rule'))
    if not name or name not in TRANSFORMS:
        return None
    if text is None:
        import os
        with open(os.path.join(root, finding['file']), encoding='utf-8', errors='replace') as handle:
            text = handle.read()
    after = _apply(text, finding['line'] - 1, TRANSFORMS[name])
    if after is None:
        return None
    if name == 'py-shell-quote':
        try:
            tree = ast.parse(text)
            bindings = {'shlex', 'str'}
            if any((isinstance(n, ast.Name) and n.id in bindings and isinstance(n.ctx, ast.Store)) or
                   (isinstance(n, ast.arg) and n.arg in bindings) or
                   (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name in bindings) or
                   (isinstance(n, ast.ImportFrom) and any((a.asname or a.name) in bindings | {'*'} for a in n.names)) or
                   (isinstance(n, ast.Import) and any((a.asname or a.name) in bindings and
                        (a.name != 'shlex' or (a.asname or a.name) != 'shlex') for a in n.names))
                   for n in ast.walk(tree)):
                return None
            imported = any(isinstance(n, ast.Import) and n.lineno < finding['line'] and any(a.name == 'shlex' and a.asname in (None, 'shlex')
                           for a in n.names) for n in tree.body)
            if not imported:
                position = 0
                for n in tree.body:
                    if (isinstance(n, ast.Expr) and isinstance(n.value, (ast.Str, ast.Constant)) and
                            isinstance(getattr(n.value, 'value', getattr(n.value, 's', None)), str)) or (
                            isinstance(n, ast.ImportFrom) and n.module == '__future__'):
                        position = n.end_lineno
                    else:
                        break
                lines = after.splitlines(True)
                # Keep shebang/encoding comments before the import as well.
                while position < len(lines) and (lines[position].startswith('#') or not lines[position].strip()):
                    position += 1
                lines.insert(position, 'import shlex\n')
                after = ''.join(lines)
            ast.parse(after)
        except SyntaxError:
            return None
    return {'file': finding['file'], 'before': text, 'after': after,
            'title': 'Автоисправление %s: %s:%d' % (name, finding['file'], finding['line'])}


def unified_diff(relpath, before, after):
    from ..common.diffs import unified
    return unified(relpath, before, after)
