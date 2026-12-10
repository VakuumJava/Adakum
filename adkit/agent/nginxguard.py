"""Защитные надстройки nginx для A/D: журнал POST/PUT и необязательный WAF-слой.

Генерирует drop-in конфиг, применяет его с резервной копией и `nginx -t`. Если проверка не
прошла — откат. WAF-правила намеренно осторожны (блокируют только явные инъекции в URI/аргументах),
чтобы не сломать свой же сервис и SLA: по умолчанию выключены.
"""
import os
import shutil
import subprocess
import time

LOGGING = r'''# adkit: журнал POST/PUT с телом запроса (JSON, одна строка на запрос).
client_body_buffer_size 64k;

map $request_method $adkit_body {
    default     "";
    POST        $request_body;
    PUT         $request_body;
    PATCH       $request_body;
}

log_format adkit_json escape=json
    '{"ts":"$time_iso8601","remote":"$remote_addr","method":"$request_method",'
    '"uri":"$request_uri","status":$status,"host":"$server_addr","port":"$server_port",'
    '"ua":"$http_user_agent","ct":"$content_type","rlen":$request_length,'
    '"body":"$adkit_body"}';

access_log /var/log/nginx/adkit-json.log adkit_json;
'''

# Осторожный WAF: явные инъекции в строке запроса. Пороги мягкие, чтобы не рубить свой трафик.
WAF = r'''# adkit: мягкий WAF. Включайте, только если уверены, что он не ломает ваш сервис (следите за SLA).
map $query_string $adkit_block {
    default 0;
    "~*(?:union[^a-z]+select|sleep\(|benchmark\(|/etc/passwd|\.\./\.\./|<script>|\$\{jndi:)" 1;
}

limit_req_zone $binary_remote_addr zone=adkit_rl:10m rate=50r/s;
'''

GUARD_HINT = r'''# Чтобы WAF и лимит частоты заработали, добавьте в нужный server/location:
#   limit_req zone=adkit_rl burst=100 nodelay;
#   if ($adkit_block) { return 444; }
'''


def render(waf=False):
    parts = [LOGGING]
    if waf:
        parts.append(WAF)
        parts.append(GUARD_HINT)
    return '\n'.join(parts)


def nginx_test(binary='nginx'):
    if not shutil.which(binary) and not os.path.exists(binary):
        return True, 'nginx не найден — проверка пропущена'
    r = subprocess.run([binary, '-t'], capture_output=True, text=True, timeout=30)
    return r.returncode == 0, (r.stderr or r.stdout)[-500:]


def apply(dest, waf=False, reload=False, binary='nginx'):
    """Записать конфиг с резервной копией и проверить nginx -t; при ошибке откатить.

    Возвращает (ok, сообщение). reload=True перезагружает nginx после успешной проверки.
    """
    content = render(waf)
    backup = None
    if os.path.exists(dest):
        backup = '%s.adkit-bak-%d' % (dest, int(time.time()))
        shutil.copy2(dest, backup)
    os.makedirs(os.path.dirname(dest) or '.', exist_ok=True)
    with open(dest, 'w', encoding='utf-8') as handle:
        handle.write(content)
    ok, detail = nginx_test(binary)
    if not ok:
        if backup:
            shutil.copy2(backup, dest)
        else:
            os.remove(dest)
        return False, 'nginx -t не прошёл, откат:\n' + detail
    if reload:
        r = subprocess.run([binary, '-s', 'reload'], capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return False, 'конфиг валиден, но reload не удался:\n' + (r.stderr or r.stdout)[-300:]
    return True, 'готово%s%s' % (' (reload выполнен)' if reload else '', ' · бэкап: %s' % backup if backup else '')
