"""CLI фермы A/D: раунд за раундом берёт эксплойты и цели из панели, запускает и сдаёт флаги.

  adkit-farm setup --panel https://ad.vakuum.cc --token adkf_...
  adkit-farm run                 # цикл по раундам
  adkit-farm run --once          # один проход (для проверки)
"""
import argparse
import sys
import time

from ..common import panel as P
from . import farm


def _round_no(panel):
    try:
        return int((panel.get('/farm/targets') or {}).get('round') or 0)
    except P.PanelError:
        return 0


def once(panel, settings):
    farm_cfg = panel.get('/farm/settings')
    exploits = panel.get('/farm/exploits')
    targets = panel.get('/farm/targets')
    queue = panel.get('/farm/queue')
    round_no = int(targets.get('round') or 0)
    merged = dict(settings, **{k: farm_cfg.get(k, settings.get(k)) for k in
                               ('allowed_cidrs', 'our_ip', 'flag_regex', 'submit_mode', 'submit_url', 'submit_addr',
                                'submit_command', 'team_token', 'forcad_url')})
    report = farm.run_round(farm_cfg, exploits, targets, merged, round_no,
                            workers=int(farm_cfg.get('farm_workers') or 16), queue=queue)
    accepted = sum(1 for f in report['flags'] if f.get('status') == 'accepted')
    panel.post('/farm/report', report)
    print('раунд %d: эксплойтов %d, целей %d, прогонов %d, флагов сдано %d (принято %d)' % (
        round_no, len(exploits), len(targets.get('teams', [])), len(report['runs']),
        len(report['flags']), accepted), flush=True)
    return round_no


import base64


def run_testjobs(panel):
    """Разовые пробные прогоны эксплойтов, заказанные из браузера."""
    settings = panel.get('/farm/settings')
    regex = settings.get('flag_regex') or farm.forcad.FLAG_RE
    for job in panel.get('/farm/testjobs'):
        if not farm.in_game_network(job['target_ip'], settings.get('allowed_cidrs', ''), settings.get('our_ip', '')):
            panel.post('/farm/testjobs/%d' % job['id'], {'status': 'failed', 'flags': 0,
                       'result': 'цель не входит в текущую разрешённую сеть или принадлежит нашей команде'})
            continue
        panel.post('/farm/testjobs/%d' % job['id'], {'status': 'running'})
        try:
            code = base64.b64decode(job.get('code_b64', ''), validate=True)
            flags, error, seconds = farm.run_exploit(code, job['target_ip'], job.get('timeout') or 30, regex)
        except (OSError, ValueError, TypeError) as exc:
            flags, error, seconds = [], 'ошибка запуска: ' + type(exc).__name__, 0.0
        panel.post('/farm/testjobs/%d' % job['id'], {
            'status': 'failed' if error and not flags else 'done', 'flags': len(flags),
            'result': ('ошибка: ' + error if error else 'флагов: %d за %.1f с\n' % (len(flags), seconds)) + '\n'.join(flags)})
        print('тест эксплойта #%s по %s: флагов %d%s' % (job['exploit_id'], job['target_ip'], len(flags),
                                                          ' (' + error + ')' if error else ''))


def cmd_run(args):
    panel = P.Panel()
    settings = panel.get('/farm/settings')
    if args.once:
        once(panel, settings)
        return 0
    last = -1
    while True:
        try:
            run_testjobs(panel)
        except P.PanelError as exc:
            print('тест-задачи: %s' % exc, file=sys.stderr)
        current = _round_no(panel)
        if current != last and current > 0:
            try:
                once(panel, panel.get('/farm/settings'))
            except P.PanelError as exc:
                print('ошибка раунда: %s' % exc, file=sys.stderr)
            last = current
        time.sleep(args.poll)


def cmd_setup(args):
    cfg = P.load_config()
    if args.panel:
        cfg['panel'] = args.panel.rstrip('/')
    if args.token:
        cfg['token'] = args.token
    if args.insecure:
        cfg['insecure'] = True
    path = P.save_config(cfg)
    hello = P.Panel().post('/agent/hello', {'role': 'farm'})
    print('сохранено: %s · агент %s (%s)' % (path, hello.get('name'), hello.get('kind')))
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog='adkit-farm', description='Ферма эксплойтов A/D')
    sub = ap.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('setup')
    s.add_argument('--panel')
    s.add_argument('--token')
    s.add_argument('--insecure', action='store_true')
    s.set_defaults(fn=cmd_setup)
    r = sub.add_parser('run', help='цикл по раундам (или --once)')
    r.add_argument('--once', action='store_true')
    r.add_argument('--poll', type=int, default=10, help='как часто проверять смену раунда, с')
    r.set_defaults(fn=cmd_run)
    args = ap.parse_args(argv)
    try:
        return args.fn(args) or 0
    except P.PanelError as exc:
        print('ошибка: %s' % exc, file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
