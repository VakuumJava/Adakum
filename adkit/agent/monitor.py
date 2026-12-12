"""Independent heartbeat and bounded in-memory delivery of event metadata."""
from collections import deque
import threading
import time

from ..common.incidents import reports
from ..common.panel import PanelError


class ReportBuffer:
    """Hold only sanitized reports. A delayed retry cannot initiate a patch."""
    def __init__(self, monitor, limit=4000):
        self.monitor = monitor
        self.limit = limit
        self.pending = deque()
        self.size = 0
        self.dropped = 0

    def add(self, events, *, panel=None):
        """Flush each fresh batch promptly. Only a failed delivery needs a backlog."""
        live = not self.pending
        for report in reports(events):
            report['live'] = live
            self.pending.append(report)
            self.size += len(report['events'])
            while self.size > self.limit:
                removed = len(self.pending.popleft()['events'])
                self.size -= removed
                self.dropped += removed
            self.monitor.queue(self.size, self.dropped)
            if panel is not None and live:
                # A failure makes the rest of this series history-only. Retry
                # once on the next worker cycle, not once per remaining batch.
                live = self.flush(panel)
        return not self.pending

    def flush(self, panel):
        while self.pending:
            report = self.pending[0]
            try:
                panel.post('/agent/attacks', report, retries=0)
            except PanelError:
                for item in self.pending:
                    item['live'] = False
                self.monitor.update('delivery_error')
                return False
            self.size -= len(self.pending.popleft()['events'])
            self.monitor.queue(self.size, self.dropped)
        return True


class Monitor:
    def __init__(self, enabled, rotation):
        self.lock = threading.Lock()
        self.rotation = max(1, rotation)
        self.status = 'starting' if enabled else 'disabled'
        self.tick = time.monotonic()
        self.completed = None
        self.pending = self.dropped = 0

    def queue(self, pending, dropped):
        with self.lock:
            self.pending, self.dropped = pending, dropped

    def update(self, status=None):
        with self.lock:
            self.tick = time.monotonic()
            if status:
                self.status = status
            if status == 'active':
                self.completed = self.tick

    def snapshot(self):
        with self.lock:
            current = time.monotonic()
            state = self.status
            age = None if self.completed is None else max(0, int(current - self.completed))
            if state in ('starting', 'waiting', 'active'):
                if current - self.tick > 60:
                    state = 'stalled'
                elif state == 'active' and age is not None and age > max(60, 3 * self.rotation):
                    state = 'waiting'
            report = {'state': state, 'processed_age': age}
            if self.pending or self.dropped:
                report.update(pending=self.pending, dropped=self.dropped)
            return report

    def run(self, panel, stop, log):
        # Independent from service checks. A slow probe must not impersonate
        # a dead monitor, and a live supervisor must not hide a dead worker.
        lost = False
        while not stop.is_set():
            try:
                panel.post('/agent/monitor', self.snapshot(), retries=0)
                lost = False
            except PanelError:
                if not lost:
                    log('нет подтверждения статуса мониторинга')
                lost = True
            stop.wait(15)
