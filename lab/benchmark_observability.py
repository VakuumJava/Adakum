#!/usr/bin/env python3
"""Local read-only reporting benchmark on a disposable synthetic SLA archive.

No network requests, exploit execution or flag submission. Never opens the live DB.
"""
import argparse
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from adkit.server import logic, observability  # noqa: E402
from adkit.server.db import DB  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='adkit-report-benchmark-') as directory:
        db = DB(Path(directory) / 'benchmark.db')
        for i in range(50):
            logic.service_id(db, 'service-%02d' % i)
        with db.write() as con:
            con.executemany('INSERT INTO sla(round,service,status,message,source,ts) VALUES(?,?,?,?,?,?)',
                ((rnd, 'service-%02d' % i, 104 if rnd % 47 == 0 else 101, '', 'forcad', float(rnd))
                 for i in range(50) for rnd in range(1, 2001)))
        results = {'fixture': {'services': 50, 'rounds': 2000, 'records': 100000}, 'samples': 30, 'queries': {}}
        for name, call in [('latest_histories', lambda: logic.our_sla(db, 60)),
                           ('sla_window_300', lambda: observability.sla_report(db, {'window': '300'})),
                           ('diagnostics', lambda: observability.diagnostics(db))]:
            call()  # warm the process and page cache
            timings = []
            for _ in range(results['samples']):
                start = time.perf_counter()
                value = call()
                timings.append((time.perf_counter() - start) * 1000)
            if name == 'latest_histories':
                assert len(value) == 50 and all(len(s['history']) == 60 for s in value)
            elif name == 'sla_window_300':
                assert len(value['services']) == 50 and all(len(s['history']) == 300 for s in value['services'])
            ordered = sorted(timings)
            results['queries'][name] = {'median_ms': round(statistics.median(timings), 2),
                'p95_ms': round(ordered[int(len(ordered) * .95)], 2), 'max_ms': round(max(timings), 2)}
        db.con().close()
    text = json.dumps(results, indent=2) + '\n'
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text)
    print(text)


if __name__ == '__main__':
    main()
