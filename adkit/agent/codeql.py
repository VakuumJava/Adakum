"""Необязательная интеграция CodeQL: если установлен `codeql`, собирает базу и гоняет
стандартные query-suite по безопасности, затем приводит SARIF к формату находок adkit.

CodeQL во время игры обычно нет (нужен интернет и время на сборку БД), поэтому это
дополнение к быстрому regex-скану, а не замена. Всё опционально и офлайн после установки.
"""
import json
import os
import shutil
import tempfile

from ..common import process

# Язык проекта → идентификатор языка CodeQL и его suite по безопасности.
LANGS = {
    'python': 'python', 'javascript': 'javascript', 'java': 'java', 'go': 'go', 'c': 'cpp', 'csharp': 'csharp',
    'ruby': 'ruby',
}
SUITE = '%s-security-extended.qls'
SEVERITY = {'error': 'high', 'warning': 'medium', 'note': 'low', 'recommendation': 'low'}
# Сопоставление правил CodeQL с нашими классами уязвимостей по подстроке в id правила.
VCLASS = [('sql', 'sqli'), ('command', 'cmdi'), ('path-injection', 'lfi'), ('zipslip', 'lfi'),
          ('tainted-path', 'lfi'), ('xss', 'xss'), ('template', 'ssti'), ('xxe', 'xxe'), ('ssrf', 'ssrf'),
          ('request-forgery', 'ssrf'), ('deserial', 'deser'), ('unsafe-deserialization', 'deser'),
          ('code-injection', 'eval'), ('jwt', 'auth'), ('hardcoded', 'secret'), ('clear-text', 'secret'),
          ('weak', 'crypto'), ('insecure-rand', 'crypto'), ('redirect', 'redirect'), ('format', 'fmt'),
          ('buffer', 'bof'), ('overflow', 'bof')]


def available():
    return shutil.which('codeql') is not None


def _vclass(rule_id):
    low = (rule_id or '').lower()
    for needle, vclass in VCLASS:
        if needle in low:
            return vclass
    return 'misc'


def _primary_language(root):
    from . import scanner
    counts = {}
    for lang, n in scanner.languages(root).items():
        if lang in LANGS:
            counts[LANGS[lang]] = counts.get(LANGS[lang], 0) + n
    return max(counts, key=counts.get) if counts else None


def analyze(root, language=None, timeout=1800, workdir=None, allow_build=False):
    """Запустить CodeQL и вернуть находки adkit (или []). Бросает RuntimeError при ошибке инструмента."""
    if not available():
        raise RuntimeError('codeql не установлен (скачайте CodeQL CLI и добавьте в PATH)')
    language = language or _primary_language(root)
    if not language:
        return []
    if not allow_build and language not in ('python', 'javascript', 'ruby', 'cpp', 'csharp', 'java'):
        raise RuntimeError('для этого языка CodeQL требуется явное --allow-codeql-build')
    tmp = workdir or tempfile.mkdtemp(prefix='adkit-codeql-')
    db = os.path.join(tmp, 'db')
    sarif = os.path.join(tmp, 'out.sarif')
    try:
        create = ['codeql', 'database', 'create', db, '--language=' + language, '--source-root=' + root, '--overwrite']
        if not allow_build and language in ('cpp', 'csharp', 'java'):
            create.append('--build-mode=none')
        r = process.run(create, timeout=timeout)
        if r.error or r.returncode != 0:
            raise RuntimeError('codeql database create: ' + (r.error or str(r.returncode)))
        analyze_cmd = ['codeql', 'database', 'analyze', db, SUITE % language, '--format=sarifv2.1.0',
                       '--output=' + sarif, '--rerun']
        r = process.run(analyze_cmd, timeout=timeout)
        if r.error or r.returncode != 0:
            raise RuntimeError('codeql database analyze: ' + (r.error or str(r.returncode)))
        from . import tooling
        found, rejected = tooling.sarif(tooling.read_json(sarif), root)
        if rejected:
            raise RuntimeError('CodeQL: отклонено находок с неверным форматом или путём: %d' % rejected)
        return found
    finally:
        if workdir is None:
            shutil.rmtree(tmp, ignore_errors=True)


def parse_sarif(path):
    """SARIF 2.1.0 → список находок adkit (тот же формат, что у scanner.scan)."""
    import hashlib
    with open(path, encoding='utf-8') as handle:
        doc = json.load(handle)
    out = []
    for run in doc.get('runs', []):
        rules = {}
        for rule in run.get('tool', {}).get('driver', {}).get('rules', []):
            props = rule.get('properties', {})
            rules[rule.get('id')] = (props.get('problem.severity') or rule.get('defaultConfiguration', {}).get('level', 'warning'),
                                     rule.get('shortDescription', {}).get('text', ''))
        for result in run.get('results', []):
            rule_id = result.get('ruleId', '')
            level = result.get('level') or rules.get(rule_id, ('warning', ''))[0]
            message = result.get('message', {}).get('text', '')
            for loc in result.get('locations', [])[:1]:
                phys = loc.get('physicalLocation', {})
                rel = phys.get('artifactLocation', {}).get('uri', '')
                line = phys.get('region', {}).get('startLine', 0)
                col = phys.get('region', {}).get('startColumn', 1)
                snippet = (phys.get('region', {}).get('snippet', {}) or {}).get('text', '')[:300]
                fp = hashlib.sha1(('codeql|%s|%s|%d' % (rule_id, rel, line)).encode()).hexdigest()
                out.append({
                    'rule': 'codeql:' + rule_id, 'vclass': _vclass(rule_id),
                    'severity': SEVERITY.get(level, 'medium'), 'confidence': 'high', 'lang': 'codeql',
                    'file': rel, 'line': line, 'col': col, 'snippet': snippet or message[:120],
                    'message': message[:1000], 'fix': rules.get(rule_id, ('', ''))[1][:1000] or 'См. описание CodeQL.',
                    'fingerprint': fp, 'autofix': None,
                })
    return out
