"""Optional local analyzers and SARIF import with explicit execution outcomes."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import urllib.parse

from . import scanner, codeql
from ..common import diffs, process

TOOLS = ('bandit', 'semgrep', 'gitleaks')
MAX_REPORT = 8 * 1024 * 1024
MAX_SNAPSHOT = 64 * 1024 * 1024


def executable(name):
    found = shutil.which(name)
    adjacent = Path(sys.executable).parent / name
    return found or (str(adjacent) if adjacent.is_file() else None)


def environment(home):
    return {'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'HOME': str(home),
            'TMPDIR': str(home), 'LANG': 'C.UTF-8', 'PYTHONDONTWRITEBYTECODE': '1',
            'SEMGREP_SEND_METRICS': 'off', 'SEMGREP_ENABLE_VERSION_CHECK': '0', 'NO_COLOR': '1'}


def doctor():
    rows = []
    with tempfile.TemporaryDirectory(prefix='adkit-tool-info-') as directory:
        for name in TOOLS + ('trivy', 'pip-audit', 'codeql', 'nmap'):
            binary = executable(name)
            row = {'tool': name, 'installed': bool(binary), 'path': binary, 'version': None}
            if binary:
                args = [binary, 'version'] if name in ('gitleaks', 'codeql') else [binary, '--version']
                try:
                    result = process.run(args, env=environment(directory), timeout=15, max_output=16384)
                    row['version'] = result.stdout.decode('utf-8', 'replace').splitlines()[:2]
                    row['status'] = 'ready' if not result.error and result.returncode == 0 else 'error'
                except OSError as exc:
                    row['status'] = 'error'
                    row['error'] = type(exc).__name__
            else:
                row['status'] = 'missing'
            rows.append(row)
    return rows


def relative(value, root):
    if not isinstance(value, str) or not value:
        raise ValueError('неверный путь находки')
    value = urllib.parse.unquote(value)
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme and parsed.scheme != 'file':
        raise ValueError('находка ссылается не на локальный файл')
    if parsed.netloc:
        raise ValueError('удалённый путь в отчёте')
    path = Path(parsed.path)
    if not path.is_absolute():
        path = Path(root) / path
    try:
        rel = path.resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        raise ValueError('путь находки вне каталога сканирования')
    diffs.safe_path(rel)
    return rel


def finding(tool, rule, file, line, message, severity='medium', confidence='medium', snippet='', vclass=None):
    rule = str(rule)[:240]
    vclass = vclass or codeql._vclass(rule + ' ' + str(message))
    if vclass == 'secret':
        snippet = '[скрыто: возможный секрет]'
        # Secret scanners may include the literal value in their descriptions.
        message = 'Возможный секрет; проверьте файл локально и замените скомпрометированное значение.'
    return {'rule': tool + ':' + rule, 'source': tool, 'file': file, 'line': max(0, int(line or 0)),
            'col': 1, 'severity': severity if severity in ('critical', 'high', 'medium', 'low', 'info') else 'medium',
            'confidence': confidence if confidence in ('high', 'medium', 'low') else 'medium',
            'vclass': vclass, 'lang': scanner.language(file) or 'other', 'snippet': str(snippet)[:300],
            'message': str(message)[:1000], 'fix': 'Проверьте контекст и описание правила %s.' % rule,
            'fingerprint': hashlib.sha256(('%s|%s|%s|%s' % (tool, rule, file, line)).encode()).hexdigest(),
            'autofix': None}


def parse_report(tool, document, root):
    out, rejected = [], 0
    if tool != 'gitleaks' and not isinstance(document, dict):
        raise ValueError('ожидается объект отчёта')
    if tool == 'bandit':
        records = document.get('results', [])
    elif tool == 'semgrep':
        records = document.get('results', [])
    elif tool == 'gitleaks':
        records = document
    else:
        raise ValueError('неизвестный инструмент')
    if not isinstance(records, list):
        raise ValueError('неверный формат списка находок')
    for row in records[:20000]:
        try:
            if tool == 'bandit':
                file = relative(row['filename'], root)
                out.append(finding(tool, row['test_id'], file, row['line_number'], row['issue_text'],
                    row['issue_severity'].lower(), row['issue_confidence'].lower(), row.get('code', ''),
                    codeql._vclass(row.get('test_name', '') + ' ' + row['issue_text'])))
            elif tool == 'semgrep':
                extra = row.get('extra', {})
                level = {'ERROR': 'high', 'WARNING': 'medium', 'INFO': 'low'}.get(extra.get('severity'), 'medium')
                out.append(finding(tool, row['check_id'], relative(row['path'], root), row['start']['line'],
                    extra.get('message', ''), level, 'medium', extra.get('lines', ''),
                    extra.get('metadata', {}).get('vclass')))
            else:
                out.append(finding(tool, row['RuleID'], relative(row['File'], root), row['StartLine'],
                                   '', 'high', 'medium', vclass='secret'))
        except (KeyError, ValueError, TypeError, AttributeError):
            rejected += 1
    return out, rejected + max(0, len(records) - 20000)


def sarif(document, root):
    out, rejected = [], 0
    if not isinstance(document, dict) or not isinstance(document.get('runs'), list):
        raise ValueError('ожидается SARIF с массивом runs')
    for run in document['runs']:
        if not isinstance(run, dict) or not isinstance(run.get('tool'), dict):
            raise ValueError('неверный формат SARIF run')
        driver = run.get('tool', {}).get('driver', {})
        if not isinstance(driver, dict) or not isinstance(driver.get('rules', []), list):
            raise ValueError('неверный формат SARIF driver')
        tool = re.sub('[^a-z0-9_-]', '-', str(driver.get('name', 'sarif')).lower())[:60]
        rules = {str(r.get('id')): r for r in driver.get('rules', []) if isinstance(r, dict)}
        results = run.get('results', [])
        if not isinstance(results, list):
            raise ValueError('неверный формат SARIF results')
        if len(results) > 20000:
            raise ValueError('SARIF содержит слишком много находок')
        for result in results:
            try:
                physical = result['locations'][0]['physicalLocation']
                location = physical['artifactLocation']
                uri = location.get('uri')
                if uri is None:
                    uri = run['artifacts'][location['index']]['location']['uri']
                file = relative(uri, root)
                rule = result.get('ruleId', 'unknown')
                metadata = rules.get(rule, {})
                props = metadata.get('properties', {})
                score = float(props.get('security-severity', 0))
                level = result.get('level', metadata.get('defaultConfiguration', {}).get('level', 'warning'))
                severity = ('critical' if score >= 9 else 'high' if score >= 7 else
                            'medium' if score >= 4 else codeql.SEVERITY.get(level, 'medium'))
                region = physical.get('region', {})
                message = result.get('message', {}).get('text', result.get('message', {}).get('markdown', ''))
                out.append(finding(tool, rule, file, region.get('startLine', 0), message, severity,
                                   snippet=region.get('snippet', {}).get('text', ''),
                                   vclass='secret' if 'gitleaks' in tool else None))
            except (KeyError, ValueError, TypeError, IndexError, AttributeError):
                rejected += 1
            if len(out) >= 20000:
                raise ValueError('SARIF содержит слишком много находок')
    return out, rejected


def read_json(path):
    with open(path, 'rb') as handle:
        data = handle.read(MAX_REPORT + 1)
    if len(data) > MAX_REPORT:
        raise ValueError('отчёт больше 8 MiB')
    return json.loads(data)


def snapshot(root, destination, exclude):
    copied, total = 0, 0
    for inspected, (rel, file) in enumerate(scanner.walk(root, exclude, max_files=20001), 1):
        if inspected > 20000:
            raise ValueError('больше 20000 файлов; сузьте область сканирования')
        if Path(rel).name in ('.gitleaks.toml', '.gitleaksignore', '.bandit', '.semgrepignore'):
            continue
        data = scanner._text(file)
        if data is None:
            continue
        encoded = data.encode('utf-8')
        total += len(encoded)
        if total > MAX_SNAPSHOT:
            raise ValueError('снимок больше 64 MiB; сузьте область сканирования')
        target = destination / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encoded)
        copied += 1
    return copied


def analyze(root, tools, exclude=(), timeout=120, semgrep_config=None):
    findings, runs = [], []
    if not tools:
        return findings, runs
    with tempfile.TemporaryDirectory(prefix='adkit-scan-') as directory:
        home = Path(directory)
        source = home / 'source'
        source.mkdir()
        copied = snapshot(root, source, exclude)
        config = Path(semgrep_config).resolve() if semgrep_config else Path(__file__).parent / 'tool_rules/security.yml'
        if 'semgrep' in tools and not config.is_file():
            raise ValueError('нужен локальный файл правил Semgrep')
        (home / 'empty.ini').write_text('')
        for tool in dict.fromkeys(tools):
            binary = executable(tool)
            row = {'tool': tool, 'status': 'missing', 'findings': 0, 'files': copied}
            runs.append(row)
            if not binary:
                row['error'] = 'инструмент не установлен'
                continue
            report = home / (tool + '.json')
            if tool == 'bandit':
                argv = [binary, '-r', '.', '-f', 'json', '-q', '--ini', str(home / 'empty.ini'), '--ignore-nosec']
            elif tool == 'semgrep':
                argv = [binary, 'scan', '--config', str(config), '--json', '--metrics=off',
                        '--disable-version-check', '--no-rewrite-rule-ids', '--no-git-ignore', '--timeout', '5', '.']
            elif tool == 'gitleaks':
                argv = [binary, 'dir', '.', '--redact=100', '--report-format=json', '--report-path', str(report), '--no-banner']
            else:
                raise ValueError('неизвестный инструмент: ' + tool)
            try:
                result = process.run(argv, cwd=str(source), env=environment(home), timeout=timeout, max_output=MAX_REPORT)
                row.update(duration=round(result.duration, 3), exit_code=result.returncode)
                if result.error:
                    row.update(status='error', error=result.error)
                    continue
                if result.returncode not in (0, 1):
                    row.update(status='error', error='ошибка инструмента, код %d' % result.returncode)
                    continue
                document = read_json(report) if tool == 'gitleaks' else json.loads(result.stdout)
                found, rejected = parse_report(tool, document, source)
                errors = document.get('errors', []) if isinstance(document, dict) else []
                row.update(status='partial' if rejected or errors else 'completed', findings=len(found), rejected=rejected,
                           errors=len(errors), version=document.get('version') if isinstance(document, dict) else None)
                findings.extend(found)
            except (OSError, ValueError, TypeError) as exc:
                row.update(status='error', error=type(exc).__name__)
    return findings, runs
