#!/usr/bin/env python3
"""Reproducible local training: actual ForcAD + 3 teams × 3 services + adkit.

Ports default to localhost; --domain generates HTTPS routes for an existing Caddy.
The farm attacks only the two training opponents on an isolated game network.
Generated configuration and credentials stay in the ignored .lab directory.
"""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
STATE = Path(os.environ.get('ADKIT_LAB_DIR', str(ROOT / '.lab'))).resolve()
UPSTREAM = STATE / 'ForcAD'
REVISION = '31d43ce2cf310e92dce4fe3ed9ef22ad4da6cbe9'
PROJECT = 'adkit-training'
PORTS = {'notes': 8101, 'vault': 8102, 'tasks': 8103}
TEAMS = ('alpha', 'bravo', 'charlie')
GAME_SUBNET = '172.30.77.0/24'
TEAM_IPS = {team: '172.30.77.%d' % (11 + index) for index, team in enumerate(TEAMS)}
PANEL = 'http://127.0.0.1:18081'
BOARD = 'http://127.0.0.1:18080'


def write_json(path, value, private=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + '.tmp')
    tmp.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n')
    if private:
        tmp.chmod(0o600)
    tmp.replace(path)


def compose(*args, capture=False):
    command = ['docker', 'compose', '-p', PROJECT, '-f', str(STATE / 'compose.json'), *args]
    return subprocess.run(command, check=True, text=True, capture_output=capture)


def domain_name(value):
    if not isinstance(value, str) or len(value) > 253 or '.' not in value:
        raise ValueError('Expected a DNS domain such as vakuum.cc')
    if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part)
           for part in value.split('.')):
        raise ValueError('Invalid DNS domain')
    return value


def prepare(public_domain=None, edge_network='vakuum-space_edge'):
    from adkit.server import auth, logic
    from adkit.server.db import DB

    saved_public = STATE / 'public.json'
    if public_domain is None and saved_public.exists():
        saved = json.loads(saved_public.read_text())
        public_domain, edge_network = saved['domain'], saved['edge_network']
    if public_domain is not None:
        domain_name(public_domain)
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not (UPSTREAM / '.git').is_dir():
        subprocess.run(['git', 'clone', '--depth', '1', '--branch', 'v1.4.0',
                        'https://github.com/pomo-mondreganto/ForcAD.git', str(UPSTREAM)], check=True)
    revision = subprocess.check_output(['git', '-C', str(UPSTREAM), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION:
        raise RuntimeError('Unexpected ForcAD revision: ' + revision)
    shutil.copy2(ROOT / 'lab' / 'forcad-requirements.txt', UPSTREAM / 'adkit-requirements.txt')
    credentials_file = STATE / 'credentials.json'
    if credentials_file.exists():
        credentials = json.loads(credentials_file.read_text())
    else:
        credentials = {'panel_password': secrets.token_urlsafe(20),
                       'forcad_username': 'trainer', 'forcad_password': secrets.token_urlsafe(20)}
    db = DB(STATE / 'panel' / 'adkit.db')
    auth.ensure_password(db, credentials['panel_password'])
    if not credentials.get('agent_token'):
        credentials['agent_token'] = auth.create_agent(db, 'Учебный вулнбокс', 'vulnbox')
    if not credentials.get('farm_token'):
        credentials['farm_token'] = auth.create_agent(db, 'Учебная ферма', 'farm')
    write_json(credentials_file, credentials, True)
    primary = (STATE / 'primary.json').exists()
    write_json(STATE / 'agent.json', {'panel': 'http://nginx:8082' if primary else 'http://panel:8080',
        'token': credentials['primary_vulnbox_token'] if primary else credentials['agent_token']}, True)
    write_json(STATE / 'farm.json', {'panel': 'http://nginx:8082' if primary else 'http://panel:8080',
        'token': credentials['primary_farm_token'] if primary else credentials['farm_token']}, True)
    logic.update_settings(db, {'our_name': 'Alpha · наша команда', 'our_ip': TEAM_IPS['alpha'],
                              'forcad_url': 'http://nginx', 'round_time': 30,
                              'allowed_cidrs': ','.join(TEAM_IPS[t] + '/32' for t in ('bravo', 'charlie')),
                              'farm_workers': 4, 'farm_timeout': 10}, 'lab')
    code = (ROOT / 'lab' / 'training_exploit.py').read_bytes()
    for name, port in PORTS.items():
        script = code.replace(b'TRAINING_PORT', str(port).encode())
        # Preserve operator edits, disabled state and existing history on repeated prepare.
        if not db.one('SELECT id FROM exploits WHERE name=?', ('training-' + name,)):
            from adkit.server.db import now
            db.run('INSERT INTO exploits(name,service,filename,code,sha,enabled,timeout,notes,author,created,updated) '
                   'VALUES(?,?,?,?,?,1,10,?,?,?,?)', ('training-' + name, name, name + '.py', script,
                   logic.sha(script.decode()), 'Учебный debug endpoint во внутренней сети; DEBUG=False закрывает утечку.',
                   'lab', now(), now()))
    for team in TEAMS:
        for name, port in PORTS.items():
            source = STATE / 'teams' / team / 'source' / name
            data = STATE / 'teams' / team / 'data' / name
            source.mkdir(parents=True, exist_ok=True)
            data.mkdir(parents=True, exist_ok=True)
            settings = source / 'settings.py'
            if not settings.exists():
                settings.write_text('# Учебная настройка: отключите отладочную метку через патч.\nDEBUG = True\n')
            if team == 'alpha':
                logic.upsert_services(db, [{'name': name, 'kind': 'web', 'port': port, 'proto': 'http',
                                           'path': '/services/' + name}], 'lab')
    db.con().close()
    checkers = STATE / 'checkers'
    checkers.mkdir(exist_ok=True)
    shutil.copy2(ROOT / 'lab' / 'checker.py', checkers / 'checker.py')
    for name, port in PORTS.items():
        wrapper = checkers / (name + '.py')
        wrapper.write_text('#!/usr/bin/env python3\nimport sys\nfrom checker import run\nsys.exit(run(%d))\n' % port)
        wrapper.chmod(0o755)
    config_path = STATE / 'forcad.json'
    if not config_path.exists():
        write_json(config_path, {
            'admin': {'username': credentials['forcad_username'], 'password': credentials['forcad_password']},
            'game': {'mode': 'classic', 'round_time': 30, 'start_time':
                     (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime('%Y-%m-%d %H:%M:%S'),
                     'timezone': 'UTC', 'default_score': 2500, 'flag_lifetime': 5,
                     'game_hardness': 10, 'inflation': True, 'checkers_path': '/checkers/', 'env_path': ''},
            'tasks': [{'name': name, 'checker': name + '.py', 'checker_timeout': 8,
                       'checker_type': 'hackerdom', 'places': 1, 'puts': 1, 'gets': 1} for name in PORTS],
            'teams': [{'name': 'Alpha · наша команда' if team == 'alpha' else team.title(),
                       'ip': TEAM_IPS[team], 'highlighted': team == 'alpha'} for team in TEAMS]
        }, True)
    # Upstream PyYAML expects a datetime value, which quoted JSON cannot express.
    config = json.loads(config_path.read_text())
    for team, item in zip(TEAMS, config['teams']):
        item['ip'] = TEAM_IPS[team]
    write_json(config_path, config, True)
    lines = ['game:']
    for key, value in config['game'].items():
        lines.append('  %s: %s' % (key, value if key == 'start_time' else json.dumps(value)))
    for key in ('admin', 'tasks', 'teams'):
        lines.append('%s: %s' % (key, json.dumps(config[key], ensure_ascii=False)))
    yaml_path = STATE / 'forcad.yml'
    yaml_path.write_text('\n'.join(lines) + '\n')
    yaml_path.chmod(0o600)
    generate_compose(credentials, public_domain, edge_network)
    print('Prepared ForcAD v1.4.0 (%s), 3 teams, 9 service instances.' % REVISION[:12])


def generate_compose(credentials, public_domain=None, edge_network='vakuum-space_edge'):
    if public_domain is not None:
        domain_name(public_domain)
    password = credentials['forcad_password']
    env = {'POSTGRES_HOST': 'postgres', 'POSTGRES_PORT': '5432', 'POSTGRES_USER': 'trainer',
           'POSTGRES_PASSWORD': password, 'POSTGRES_DB': 'forcad',
           'REDIS_HOST': 'redis', 'REDIS_PORT': '6379', 'REDIS_PASSWORD': password,
           'RABBITMQ_HOST': 'rabbitmq', 'RABBITMQ_PORT': '5672', 'RABBITMQ_DEFAULT_USER': 'trainer',
           'RABBITMQ_DEFAULT_PASS': password, 'RABBITMQ_DEFAULT_VHOST': 'forcad',
           'ADMIN_USERNAME': 'trainer', 'ADMIN_PASSWORD': password}
    base = {'image': 'adkit-forcad:v1.4.0',
            'restart': 'unless-stopped', 'environment': env, 'mem_limit': '512m',
            'security_opt': ['no-new-privileges:true'], 'cap_drop': ['ALL']}
    app = {'image': 'adkit-training:local',
           'restart': 'unless-stopped', 'read_only': True, 'tmpfs': ['/tmp'],
           'security_opt': ['no-new-privileges:true'], 'cap_drop': ['ALL'], 'mem_limit': '256m'}
    if public_domain:
        # Bind mounts belong to the host operator; root with all capabilities
        # dropped cannot read their private files on a rootful Docker daemon.
        base['user'] = app['user'] = '%d:%d' % (os.getuid(), os.getgid())
    services = {
        'postgres': {'image': 'postgres:17.12-alpine', 'environment': env,
                     'volumes': ['postgres-data:/var/lib/postgresql/data'], 'restart': 'unless-stopped'},
        'redis': {'image': 'redis:7.4-alpine', 'environment': {'REDIS_PASSWORD': password},
                  'command': ['sh', '-c', 'exec redis-server --requirepass "$REDIS_PASSWORD"'],
                  'restart': 'unless-stopped', 'volumes': ['redis-data:/data']},
        'rabbitmq': {'image': 'rabbitmq:3.13-alpine', 'environment': env, 'hostname': 'rabbitmq',
                     'volumes': ['rabbitmq-data:/var/lib/rabbitmq'], 'restart': 'unless-stopped'},
        'initializer': {**base, 'environment': {**env, 'CONFIG_PATH': '/config.yml'}, 'restart': 'on-failure',
                        'volumes': [str(STATE / 'forcad.yml') + ':/config.yml:ro'],
                        'command': ['/forcad-docker/initializer/entrypoint.sh']},
        'celery': {**base, 'user': '65534:65534', 'volumes': [str(STATE / 'checkers') + ':/checkers:ro'],
                   'command': ['bash', '-ec', '/await_start.sh; cd /app/services; exec celery -A tasks.app worker -E -l warning --pool=solo --concurrency=1']},
        'panel': {**app, 'volumes': [str(STATE / 'panel') + ':/data'],
                  'command': ['python3', '-m', 'adkit.server', '--host', '0.0.0.0', '--data', '/data']},
    }
    for service, role in [('ticker', 'ticker'), ('client-api', 'api'), ('admin-api', 'admin'),
                          ('events', 'events'), ('monitoring', 'monitoring'), ('http-receiver', 'http_receiver')]:
        services[service] = {**base, 'environment': {**env, 'SERVICE': role},
                             'command': ['/forcad-docker/services/entrypoint.sh']}
    services['initializer']['build'] = {'context': str(UPSTREAM), 'dockerfile': str(ROOT / 'lab' / 'forcad.Dockerfile')}
    services['panel']['build'] = {'context': str(ROOT), 'dockerfile': 'lab/Dockerfile'}
    nginx = '''events {}\nhttp {\n include /etc/nginx/mime.types;\n resolver 127.0.0.11 valid=10s ipv6=off;\n server {\n listen 80;\n root /var/www/front;\n'''
    for route, backend in [('/api/client', 'client-api'), ('/api/admin', 'admin-api'),
                            ('/api/metrics', 'monitoring'), ('/api/events', 'events'),
                            ('/socket.io', 'events'), ('/flags', 'http-receiver')]:
        nginx += (' location %s { set $backend %s:5000; proxy_pass http://$backend; '
                  'proxy_http_version 1.1; proxy_set_header Host $host; '
                  'proxy_set_header Upgrade $http_upgrade; proxy_set_header Connection "upgrade"; }\n') % (route, backend)
    nginx += ' location / { try_files $uri /index.html; }\n }\n'
    nginx += (' server { listen 8081; client_max_body_size 24m; location / { set $backend panel:8080; '
              'proxy_pass http://$backend; proxy_http_version 1.1; proxy_set_header Host $http_host; '
              'proxy_buffering off; proxy_read_timeout 3600s; } }\n')
    if (STATE / 'primary.json').exists():
        nginx += (' server { listen 8082; client_max_body_size 24m; location / { set $backend adkit:8080; '
                  'proxy_pass http://$backend; proxy_http_version 1.1; proxy_buffering off; } }\n')
    proxy_routes = []
    for index, team in enumerate(TEAMS if public_domain else ('alpha',)):
        for name, port in PORTS.items():
            listener = port + index * 1000
            nginx += (' server { listen %d; location /debug/ { return 404; } location / { set $backend team-%s:%d; '
                      'proxy_pass http://$backend; } }\n') % (listener, team, port)
            proxy_routes.append((team, name, listener))
    nginx += '}\n'
    (STATE / 'nginx.conf').write_text(nginx)
    services['nginx'] = {'image': 'nginx:1.28-alpine', 'networks': ['default', 'edge'],
                          'ports': ['127.0.0.1:18080:80', '127.0.0.1:18081:8081'] +
                                   ['127.0.0.1:%d:%d' % (10000 + port, port) for port in PORTS.values()],
                          'restart': 'unless-stopped', 'volumes': [str(STATE / 'nginx.conf') + ':/etc/nginx/nginx.conf:ro',
                          str(UPSTREAM / 'front' / 'dist') + ':/var/www/front:ro']}
    networks = {'default': {'internal': True}, 'edge': {},
                'game': {'internal': True, 'ipam': {'config': [{'subnet': GAME_SUBNET}]}}}
    if public_domain:
        services['panel']['command'] += ['--trust-proxy', '--secure-cookies']
        services['nginx']['ports'] = []
        services['nginx']['networks'] = {'default': {}, 'edge': {'aliases': ['adkit-lab-gateway']}}
        networks['edge'] = {'external': True, 'name': edge_network}
        sites = [('ad-lab.' + public_domain, 8081), ('forcad.' + public_domain, 80)]
        sites += [('%s-%s.%s' % (team, name, public_domain), port) for team, name, port in proxy_routes]
        blocks = []
        for host, port in sites:
            blocks.append('%s {\n\tencode zstd gzip\n\theader {\n'
                          '\t\tStrict-Transport-Security "max-age=31536000"\n'
                          '\t\tX-Content-Type-Options "nosniff"\n'
                          '\t\tReferrer-Policy "no-referrer"\n'
                          '\t\tX-Robots-Tag "noindex, nofollow"\n'
                          '\t\t-Server\n\t}\n\treverse_proxy adkit-lab-gateway:%d\n}\n' % (host, port))
        (STATE / 'lab.caddy').write_text('\n'.join(blocks))
        write_json(STATE / 'public.json', {'domain': public_domain, 'edge_network': edge_network,
            'panel': 'https://ad-lab.' + public_domain, 'board': 'https://forcad.' + public_domain,
            'services': [{'team': team, 'service': name, 'url': 'https://%s-%s.%s' % (team, name, public_domain)}
                         for team, name, _ in proxy_routes]})
    for team in TEAMS:
        services['team-' + team] = {**app, 'command': ['python3', '-m', 'lab.service'],
            'environment': {'ADKIT_TRAINING_DEBUG': '1'},
            'networks': {'default': {}, 'game': {'ipv4_address': TEAM_IPS[team]}},
            'volumes': [str(STATE / 'teams' / team / 'source') + ':/services:ro',
                        str(STATE / 'teams' / team / 'data') + ':/data']}
    services['agent'] = {**app, 'network_mode': 'service:team-alpha', 'depends_on': ['team-alpha', 'panel'],
        'volumes': [str(STATE / 'teams' / 'alpha' / 'source') + ':/services',
                    str(STATE / 'agent.json') + ':/config/agent.json:ro',
                    str(STATE / 'patch-policy.json') + ':/config/patch-policy.json:ro',
                    str(STATE / 'backups') + ':/backups'],
        'environment': {'ADKIT_CONFIG': '/config/agent.json', 'ADKIT_BACKUPS':
                        '/backups/primary' if (STATE / 'primary.json').exists() else '/backups',
                        'ADKIT_PATCH_POLICY': '/config/patch-policy.json'},
        'command': ['python3', '-m', 'adkit.agent', 'run', '--forcad', 'http://nginx', '--scan-interval', '60']}
    services['celery']['networks'] = ['default', 'game']
    # Independent solo processes do not share the legacy PostgreSQL pool.
    # One worker cannot keep up with all checker chains in a 30-second round.
    services['celery']['deploy'] = {'replicas': 4}
    (STATE / 'farm-state').mkdir(exist_ok=True)
    services['farm'] = {**app, 'depends_on': ['panel', 'nginx'], 'networks': ['default', 'game'],
        'volumes': [str(STATE / 'farm.json') + ':/config/farm.json:ro',
                    str(STATE / 'farm-state') + ':/state'],
        'environment': {'ADKIT_CONFIG': '/config/farm.json', 'ADKIT_FARM_STATE':
                        '/state/primary-state.json' if (STATE / 'primary.json').exists() else '/state/state.json'},
        'command': ['python3', '-m', 'adkit.farm', 'run', '--poll', '3']}
    (STATE / 'backups').mkdir(exist_ok=True)
    policy_file = STATE / 'patch-policy.json'
    if not policy_file.exists():
        from lab.record_check import profile
        write_json(policy_file, {'require_record_check': True, 'services': {
            name: profile(name, port) for name, port in PORTS.items()}}, True)
    # Compose interpolation must preserve the environment expansion for the Redis shell.
    services['redis']['command'][-1] = 'exec redis-server --requirepass "$$REDIS_PASSWORD"'
    write_json(STATE / 'compose.json', {'services': services, 'networks': networks,
                                      'volumes': {'postgres-data': {}, 'redis-data': {}, 'rabbitmq-data': {}}}, True)


def fetch(url):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=5) as res:
        return json.load(res)


def wait_ready(timeout=180):
    board_url = public_urls().get('board', BOARD)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            board = fetch(board_url + '/api/client/scoreboard/')
            if len(board.get('teams', [])) == 3:
                return board
        except (OSError, ValueError):
            pass
        time.sleep(2)
    raise RuntimeError('ForcAD did not become ready. Run: python3 lab/manage.py logs')


def scan():
    for name in PORTS:
        compose('exec', '-T', 'agent', 'python3', '-m', 'adkit.agent', 'scan', '/services/' + name,
                '--service', name, '--push')


def connect_farm():
    """Synchronize training team IPs and the real Alpha submission token without printing it."""
    from adkit.server import logic
    from adkit.server.db import DB
    script = '''import json
from lib import storage
teams = sorted(storage.teams.get_all_teams(), key=lambda t: t.id)
addresses = %r
token = None
for team, address in zip(teams, addresses):
    team.ip = address
    storage.teams.update_team(team)
    if address == addresses[0]: token = team.token
print(json.dumps({'token': token}))
''' % list(TEAM_IPS.values())
    result = compose('exec', '-T', 'client-api', 'python3', '-c', script, capture=True)
    token = json.loads(result.stdout)['token']
    if not token:
        raise RuntimeError('Alpha submission token not found')
    db = DB(STATE / 'panel' / 'adkit.db')
    logic.update_settings(db, {'team_token': token, 'submit_mode': 'forcad',
                              'submit_url': 'http://nginx/flags/'}, 'lab')
    db.con().close()
    print('Farm connected: Alpha token configured, Bravo and Charlie allowed.')


def public_urls():
    path = STATE / 'public.json'
    urls = json.loads(path.read_text()) if path.exists() else {}
    primary = STATE / 'primary.json'
    if primary.exists():
        urls['panel'] = json.loads(primary.read_text())['panel']
    return urls


def status():
    compose('ps')
    urls = public_urls()
    try:
        board = fetch(urls.get('board', BOARD) + '/api/client/scoreboard/')
        print('ForcAD round:', board.get('state', {}).get('round'))
        print('Teams:', len(board.get('teams', [])), 'services:', len(board.get('tasks', [])))
    except (OSError, ValueError) as exc:
        print('ForcAD not ready:', type(exc).__name__)
    print('adkit:', urls.get('panel', PANEL))
    print('ForcAD:', urls.get('board', BOARD))
    print('Credentials:', STATE / 'credentials.json')


def fault(team, service, mode):
    write_json(STATE / 'teams' / team / 'data' / service / 'fault.json', {'mode': mode})
    print('%s / %s: %s (checker result follows within 1–2 rounds)' % (team, service, mode))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['up', 'prepare', 'connect-farm', 'status', 'down', 'logs', 'scan', 'fault', 'recover', 'verify'])
    parser.add_argument('--team', choices=TEAMS, default='alpha')
    parser.add_argument('--service', choices=list(PORTS), default='notes')
    parser.add_argument('--mode', choices=['unavailable', 'degraded', 'corrupt'], default='unavailable')
    parser.add_argument('--domain', help='publish the lab through Caddy on subdomains of this DNS domain')
    parser.add_argument('--edge-network', default='vakuum-space_edge', help='existing Caddy Docker network')
    args = parser.parse_args(argv)
    if args.action in ('up', 'prepare'):
        prepare(args.domain, args.edge_network)
        if args.action == 'up':
            compose('build', 'panel', 'initializer')
            compose('up', '-d', '--no-build')
            wait_ready()
            connect_farm()
            scan()
            status()
    elif args.action == 'status':
        status()
    elif args.action == 'down':
        compose('down')
    elif args.action == 'logs':
        compose('logs', '--tail', '50')
    elif args.action == 'scan':
        scan()
    elif args.action == 'connect-farm':
        connect_farm()
    elif args.action in ('fault', 'recover'):
        fault(args.team, args.service, args.mode if args.action == 'fault' else 'normal')
    elif args.action == 'verify':
        from lab.verify import main as verify
        verify()


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, subprocess.CalledProcessError, OSError, ValueError) as exc:
        print('Lab error:', exc, file=sys.stderr)
        sys.exit(1)
