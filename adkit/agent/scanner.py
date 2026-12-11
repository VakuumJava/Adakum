"""Статический скан исходников: правила из rules.py по строкам, уверенность по входным данным.

Не выполняет код проекта и не открывает сеть. Пропускает зависимости, сборочные каталоги,
минифицированные файлы, бинарники и файлы больше max_bytes.
"""
import fnmatch
import hashlib
import os
import re

from . import rules as R

LANG_BY_EXT = {
    '.py': 'python', '.php': 'php', '.phtml': 'php', '.inc': 'php', '.js': 'javascript', '.mjs': 'javascript',
    '.cjs': 'javascript', '.jsx': 'javascript', '.ts': 'javascript', '.tsx': 'javascript', '.vue': 'template',
    '.go': 'go', '.java': 'java', '.kt': 'java', '.rb': 'ruby', '.erb': 'ruby', '.c': 'c', '.h': 'c',
    '.cc': 'c', '.cpp': 'c', '.hpp': 'c', '.cs': 'csharp', '.rs': 'rust', '.pl': 'perl', '.pm': 'perl',
    '.html': 'template', '.htm': 'template', '.j2': 'template', '.jinja': 'template', '.jinja2': 'template',
    '.twig': 'template', '.ejs': 'template', '.hbs': 'template', '.tpl': 'template', '.sh': 'shell',
    '.conf': 'config', '.yml': 'config', '.yaml': 'config', '.ini': 'config', '.toml': 'config',
    '.json': 'config', '.env': 'config', '.xml': 'config',
}
LANG_BY_NAME = {'dockerfile': 'config', 'docker-compose.yml': 'config', 'docker-compose.yaml': 'config',
                'nginx.conf': 'config', 'compose.yml': 'config', 'compose.yaml': 'config'}
SKIP_DIRS = {'.git', '.hg', '.svn', 'node_modules', 'vendor', 'venv', '.venv', '__pycache__', 'dist', 'build',
             'target', '.idea', '.vscode', 'site-packages', 'bower_components', '.gradle', '.next', '.lab', '.uimix'}
DEFAULT_MAX = 1000000
SOURCE_MAX = 262144
SOURCE_TOTAL = 8 * 1024 * 1024
SEVERITY_DOWN = {'high': 'medium'}
SINK_CLASSES = {'sqli', 'nosqli', 'cmdi', 'lfi', 'ssti', 'xss', 'xxe', 'ssrf', 'eval', 'deser', 'upload', 'redirect'}
COMMENT = re.compile(r'^\s*(?:#(?!\[)|//|/\*|\*|--|;)')

INPUT = {
    'python': re.compile(R.PY_INPUT), 'php': re.compile(R.PHP_INPUT), 'javascript': re.compile(R.JS_INPUT),
    'go': re.compile(R.GO_INPUT), 'java': re.compile(R.JAVA_INPUT), 'ruby': re.compile(R.RUBY_INPUT),
    'c': re.compile(R.C_INPUT), 'template': re.compile(r'request|params|\$_GET|req\.'),
}
_COMPILED = {}


def language(path):
    name = os.path.basename(path).lower()
    if name in LANG_BY_NAME:
        return LANG_BY_NAME[name]
    if name.startswith('dockerfile'):
        return 'config'
    return LANG_BY_EXT.get(os.path.splitext(name)[1])


def _excluded(rel, exclude):
    return any(fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(os.path.basename(rel), pat) for pat in exclude)


def walk(root, exclude=(), max_bytes=DEFAULT_MAX, max_files=20000):
    """Yield (relative posix path, absolute path) для текстовых файлов, которые стоит читать."""
    root = os.path.abspath(root)
    count = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not os.path.islink(os.path.join(directory, d)))
        for name in sorted(files):
            full = os.path.join(directory, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, root).replace(os.sep, '/')
            if name.endswith('.min.js') or _excluded(rel, exclude):
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > max_bytes:
                continue
            count += 1
            if count > max_files:
                return
            yield rel, full


def _text(full):
    with open(full, 'rb') as handle:
        head = handle.read(8192)
        if b'\x00' in head:
            return None
        rest = handle.read(DEFAULT_MAX + 1 - len(head))
    data = head + rest
    if len(data) > DEFAULT_MAX:
        return None
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return data.decode('utf-8', 'replace')


def languages(root, exclude=()):
    counts = {}
    for rel, full in walk(root, exclude):
        lang = language(rel)
        if lang:
            counts[lang] = counts.get(lang, 0) + 1
    return counts


def sources(root, exclude=(), max_file=SOURCE_MAX, max_total=SOURCE_TOTAL):
    """Исходники и конфиги для панели: (путь, текст). Бинарники и большие файлы не берём."""
    out, total = [], 0
    for rel, full in walk(root, exclude, max_bytes=max_file):
        if not language(rel):
            continue
        text = _text(full)
        if text is None:
            continue
        total += len(text)
        if total > max_total:
            break
        out.append((rel, text))
    return out


def _compiled(rule):
    key = rule[0]
    if key not in _COMPILED:
        _COMPILED[key] = re.compile(rule[4])
    return _COMPILED[key]


def fingerprint(rule_id, rel, snippet):
    norm = re.sub(r'\s+', ' ', snippet).strip()
    return hashlib.sha1(('%s|%s|%s' % (rule_id, rel, norm)).encode('utf-8', 'surrogatepass')).hexdigest()


def scan_text(rel, text, lang):
    """Находки одного файла (без автоисправлений)."""
    found = []
    rules = R.for_language(lang)
    if not rules:
        return found
    has_input = bool(INPUT.get(lang) and INPUT[lang].search(text))
    lines = text.splitlines()
    seen = set()
    for number, line in enumerate(lines, 1):
        if len(line) > 4000:
            line = line[:4000]
        if not line.strip() or COMMENT.match(line):
            continue
        for rule in rules:
            match = _compiled(rule).search(line)
            if not match:
                continue
            key = (rule[0], number)
            if key in seen:
                continue
            seen.add(key)
            severity, confidence = rule[2], 'medium'
            if rule[1] in SINK_CLASSES:
                if has_input:
                    confidence = 'high'
                elif severity in SEVERITY_DOWN:
                    severity = SEVERITY_DOWN[severity]
            elif rule[1] in ('bof', 'fmt', 'cmdi', 'deser', 'eval', 'secret', 'auth', 'crypto', 'debug', 'misc'):
                confidence = 'high'
            snippet = line.strip()[:300]
            found.append({
                'rule': rule[0], 'vclass': rule[1], 'severity': severity, 'confidence': confidence, 'lang': lang,
                'file': rel, 'line': number, 'col': match.start() + 1,
                'snippet': '[скрыто: возможный секрет]' if rule[1] == 'secret' else snippet,
                'message': rule[5], 'fix': rule[6], 'fingerprint': fingerprint(rule[0], rel, snippet),
                'autofix': None,
            })
    return found


def scan(root, exclude=(), max_bytes=DEFAULT_MAX, max_files=20000, progress=None):
    """Все находки каталога, отсортированные по важности, затем по файлу и строке."""
    from . import autofix
    out = []
    for rel, full in walk(root, exclude, max_bytes, max_files):
        lang = language(rel)
        if not lang:
            continue
        if progress:
            progress(rel)
        text = _text(full)
        if not text:
            continue
        for item in scan_text(rel, text, lang):
            name = autofix.available(root, item, text)
            item['autofix'] = name
            out.append(item)
    order = {'critical': 0, 'high': 1, 'medium': 2, 'low': 3, 'info': 4}
    out.sort(key=lambda f: (order.get(f['severity'], 5), f['file'], f['line']))
    return out
