/* adkit: панель защиты команды. Без сторонних библиотек; весь текст выводится через textContent. */
(() => {
  'use strict';
  const S = { csrf: '', user: null, es: null, toastTimer: null, issuedToken: null, refreshSeq: 0,
    pendingPatch: null, savingPolicy: false };
  const $ = (sel) => document.querySelector(sel);
  const SEV = { critical: 'критично', high: 'высокая', medium: 'средняя', low: 'низкая', info: 'инфо' };
  const VCLASS = {
    sqli: 'SQL-инъекция', nosqli: 'NoSQL', cmdi: 'Команды ОС', lfi: 'Обход путей', upload: 'Загрузка файлов',
    ssti: 'SSTI', xss: 'XSS', xxe: 'XXE', ssrf: 'SSRF', deser: 'Десериализация', eval: 'Выполнение кода',
    auth: 'Авторизация', crypto: 'Криптография', idor: 'IDOR', redirect: 'Редирект', proto: 'Прототипы',
    secret: 'Секреты', debug: 'Отладка', bof: 'Переполнение', fmt: 'Форматная строка', race: 'Гонки', misc: 'Прочее'
  };
  const STATUS = { 101: 'UP', 102: 'CORRUPT', 103: 'MUMBLE', 104: 'DOWN', 110: 'CHECK_FAILED' };
  const CHECK = { todo: 'не проверено', checking: 'проверяю', clean: 'чисто', vuln: 'уязвимо', patched: 'закрыто', exploited: 'эксплуатировано' };
  const FINDING = { new: 'новая', confirmed: 'подтверждена', false_positive: 'ложная', patched: 'закрыта', wontfix: 'не чиним' };
  const ATTACK = { new: 'новая', known: 'известная', patched: 'закрыта', ignored: 'игнор' };
  const PATCH = { draft: 'черновик', approved: 'одобрен', applying: 'применяется', applied: 'применён', failed: 'ошибка',
    recovery_required: 'нужно восстановление', revert_requested: 'откат запрошен',
    reverted: 'откачен', discarded: 'отброшен' };
  const FLAG = { queued: 'в очереди', retry: 'повтор', accepted: 'принят', npc: 'NPC', old: 'устарел',
    own: 'свой', dup: 'повтор', invalid: 'неверный', error: 'ошибка', manual: 'вручную' };
  const NAV = { overview: 'overview', services: 'services', service: 'services', findings: 'findings', finding: 'findings',
    patches: 'patches', patch: 'patches', attacks: 'attacks', attack: 'attacks', exploits: 'exploits',
    exploit: 'exploits', flags: 'flags', board: 'board', chat: 'chat', sla: 'sla', team: 'team', help: 'help', ops: 'ops', farm: 'farm' };
  const CRUMBS = { overview: 'Обзор', services: 'Сервисы', service: 'Сервисы / карточка', findings: 'Находки',
    finding: 'Находки / карточка', patches: 'Патчи', patch: 'Патч', attacks: 'Атаки на нас',
    attack: 'Атаки / группа', exploits: 'Эксплойты', exploit: 'Эксплойты / редактор', flags: 'Флаги',
    board: 'Табло', chat: 'Чат команды', sla: 'SLA', team: 'Команда', help: 'Помощь', ops: 'Диагностика', farm: 'Ферма' };
  const VIEWS = { overview, services, service, findings, finding, patches, patch, attacks, attack,
    exploits, exploit, flags, board, chat, sla, team, help, ops, farm };
  const FARM_STATE = { ready: 'Автоатаки включены', missing: 'Ферма не подключена', offline: 'Ферма не на связи',
    paused: 'Автоатаки на паузе', waiting_game: 'Ожидаем актуальное табло', no_targets: 'Нет разрешённых целей',
    no_exploits: 'Нет включённых эксплойтов', unconfigured: 'Не настроена сдача флагов' };

  // ------------------------------------------------------------ DOM
  function el(tag, attrs, ...kids) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = String(v);
      else if (k === 'style') {
        // CSSOM properties work with style-src 'self'; inline attributes do not.
        for (const [property, value] of Object.entries(v)) node.style.setProperty(property, value);
      }
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else if (k === 'value') node.value = v;
      else node.setAttribute(k, v === true ? '' : String(v));
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      node.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
    }
    return node;
  }
  function ago(ts) {
    if (!ts) return '—';
    const d = Math.max(0, Date.now() / 1000 - ts);
    if (d < 60) return Math.floor(d) + ' с назад';
    if (d < 3600) return Math.floor(d / 60) + ' мин назад';
    if (d < 86400) return Math.floor(d / 3600) + ' ч назад';
    return new Date(ts * 1000).toLocaleDateString('ru-RU');
  }
  function clock(ts) {
    return new Date(ts * 1000).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }
  function sev(s) { return el('span', { class: 'pill sev-' + s, text: SEV[s] || s }); }
  function toast(text, bad) {
    const t = $('#toast');
    t.className = 'toast' + (bad ? ' bad' : '');
    t.textContent = text;
    clearTimeout(S.toastTimer);
    S.toastTimer = setTimeout(() => t.classList.add('hidden'), 3500);
  }
  function statusCell(code) {
    if (code === undefined || code === null) return el('span', { class: 'muted', text: 'нет данных' });
    const cls = code === 101 ? 'up' : code === 104 ? 'down' : code === 102 ? 'corrupt' : 'warn';
    return el('span', {}, el('span', { class: 'dot ' + cls }), STATUS[code] || String(code));
  }
  function slaBar(p) {
    if (p === null || p === undefined) return el('span', { class: 'muted', text: '—' });
    return el('div', { class: 'row' }, el('div', { class: 'sla-bar', style: { width: '120px' } }, el('span', { style: { width: Math.max(0, Math.min(100, Number(p))) + '%' } })),
      el('span', { class: 'mono', text: p + '%' }));
  }
  function renderDiff(text) {
    return el('div', { class: 'diff' }, String(text || '').split('\n').map((line) => {
      let cls = '';
      if (line.startsWith('+++') || line.startsWith('---')) cls = 'meta';
      else if (line.startsWith('@@')) cls = 'hunk';
      else if (line.startsWith('+')) cls = 'add';
      else if (line.startsWith('-')) cls = 'del';
      return el('div', { class: cls, text: line || ' ' });
    }));
  }
  function table(head, rows, onRow, rowKey) {
    return el('div', { class: 'table-wrap' }, el('table', {},
      el('thead', {}, el('tr', {}, head.map((h) => el('th', { text: h })))),
      el('tbody', {}, rows.map((cells, i) => el('tr', onRow ? { class: 'click', tabindex: '0',
        'data-focus-key': rowKey ? rowKey(i) : null, onclick: () => onRow(i),
        onkeydown: (ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onRow(i); } } } : {},
        cells.map((c) => el('td', {}, c)))))));
  }

  // ------------------------------------------------------------ сеть
  async function api(method, path, body) {
    const opts = { method, headers: { Accept: 'application/json' }, credentials: 'same-origin' };
    if (body !== undefined) { opts.headers['Content-Type'] = 'application/json'; opts.body = JSON.stringify(body); }
    if (method !== 'GET') opts.headers['X-CSRF'] = S.csrf;
    let res;
    try { res = await fetch(path, opts); }
    catch (_) { throw new Error('Нет связи с панелью. Проверьте подключение и повторите.'); }
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (res.status === 401 && path !== '/api/login') { showLogin(); throw new Error('нужен вход'); }
    if (!res.ok) throw new Error((data && data.error) || ('HTTP ' + res.status));
    return data;
  }
  const GET = (p) => api('GET', p);
  const POST = (p, b) => api('POST', p, b || {});
  const PATCHM = (p, b) => api('PATCH', p, b || {});
  const DEL = (p) => api('DELETE', p);

  // ------------------------------------------------------------ вход и поток
  function showLogin() {
    S.user = null;
    S.issuedToken = null;
    if (S.es) { S.es.close(); S.es = null; }
    $('#app').classList.add('hidden');
    $('#login').classList.remove('hidden');
  }
  async function start() {
    try {
      S.user = await GET('/api/me');
      S.csrf = S.user.csrf;
      $('#login').classList.add('hidden');
      $('#app').classList.remove('hidden');
      $('#me').textContent = S.user.name;
      connect();
      route();
    } catch (_) {
      showLogin();
    }
  }
  function connect() {
    if (S.es) S.es.close();
    const es = new EventSource('/api/stream');
    S.es = es;
    es.onopen = () => setLive(true);
    es.onerror = () => setLive(false);
    es.onmessage = (ev) => {
      let msg; try { msg = JSON.parse(ev.data); } catch (_) { return; }
      if (msg.kind === 'overview' || msg.kind === 'game') updateRound();
      const current = parseHash().name;
      if (msg.kind === 'chat') {
        chatPing();
        if (current === 'chat') appendChat();
        return;
      }
      const names = { overview: ['overview', 'attacks', 'findings', 'patches', 'services', 'health', 'sla', 'game', 'flags', 'exploits'],
        services: ['services', 'checklist', 'health', 'sources'], service: ['checklist', 'findings', 'patches', 'attacks', 'notes', 'sources'],
        findings: ['findings'], patches: ['patches', 'game', 'settings'], patch: ['patches', 'game', 'health', 'settings'],
        attacks: ['attacks', 'monitor', 'settings', 'agents'], attack: ['attacks', 'patches', 'settings', 'agents'],
        exploits: ['exploits', 'testjobs'], exploit: ['testjobs', 'exploits'], flags: ['flags'],
        board: ['game'], team: ['settings', 'activity', 'notes', 'agents'], sla: ['game', 'sla'],
        farm: ['farm', 'scans', 'game', 'settings', 'exploits', 'flags', 'agents'],
        ops: ['farm', 'scans', 'game', 'health', 'agents', 'patches', 'monitor', 'attacks', 'settings'] };
      if ((names[current] || []).includes(msg.kind)) refresh(true);
    };
  }
  function setLive(on) {
    const l = $('#live');
    l.textContent = on ? '● связь с панелью' : '● переподключение…';
    l.className = 'live' + (on ? ' on' : '');
  }
  function chatPing() {
    const current = (location.hash.replace(/^#\/?/, '').split('/')[0]) || 'overview';
    if (current === 'chat') return;
    const link = document.querySelector('#nav a[data-r="chat"]');
    if (link && !link.querySelector('.badge')) link.append(el('span', { class: 'badge', text: '●' }));
  }
  async function updateRound() {
    if (!S.user) return;
    try {
      const o = await GET('/api/game');
      const r = o.round || {};
      const stale = r.seen && Date.now() / 1000 - r.seen > Math.max(45, Number((o.config || {}).round_time || 30) * 2);
      $('#round').textContent = r.round > 0 ? 'Раунд ' + r.round + ' · ' + (stale ? 'данные устарели' : ago(r.seen)) : 'Ожидаем данные игры';
      $('#round').classList.toggle('st-warn', Boolean(stale));
    } catch (_) { /* тихо */ }
  }

  // ------------------------------------------------------------ маршруты
  function parseHash() {
    const raw = location.hash.replace(/^#\/?/, '') || 'overview';
    const [path, query] = raw.split('?');
    const [name, id] = path.split('/');
    return { name, id, query: new URLSearchParams(query || '') };
  }
  function route() {
    if (!S.user) return;
    const { name } = parseHash();
    for (const a of document.querySelectorAll('#nav a')) a.classList.toggle('on', a.dataset.r === NAV[name]);
    if (name === 'chat') {
      const badge = document.querySelector('#nav a[data-r="chat"] .badge');
      if (badge) badge.remove();
    }
    refresh();
    if (window.matchMedia('(max-width: 860px)').matches) setNavigation(false);
  }
  async function refresh(background = false) {
    if (background && $('#view :is(.patch-view,.patch-policy,.incident-view) [aria-busy="true"]')) return;
    if (background && $('#view form[data-dirty="true"]')) return;
    if (background && document.activeElement && document.activeElement.closest('#view') && document.activeElement.matches('input, textarea, select')) return;
    const seq = ++S.refreshSeq, hash = location.hash;
    const r = parseHash();
    const view = VIEWS[r.name] || overview;
    $('#view').setAttribute('aria-busy', 'true');
    if (!background && !$('#view').children.length) $('#view').append(el('p', { role: 'status', text: 'Загружаем данные…' }));
    try {
      const node = await view(r);
      if (seq !== S.refreshSeq || location.hash !== hash) return;
      if (background && $('#view form[data-dirty="true"]')) return;
      if (background && document.activeElement && document.activeElement.closest('#view') && document.activeElement.matches('input, textarea, select')) return;
      if (background && $('#view :is(.patch-view,.patch-policy,.incident-view) [aria-busy="true"]')) return;
      const focusKey = background && document.activeElement?.dataset.focusKey;
      $('#view').replaceChildren(node);
      if (focusKey) {
        const next = Array.from(node.querySelectorAll('[data-focus-key]')).find(n => n.dataset.focusKey === focusKey);
        if (next) next.focus({ preventScroll: true });
      }
    } catch (err) {
      if (seq === S.refreshSeq && location.hash === hash && err.message !== 'нужен вход' &&
          !(background && $('#view form[data-dirty="true"]'))) {
        const retry = el('button', { class: 'btn', text: 'Повторить', onclick: () => {
          retry.disabled = true;
          retry.textContent = 'Загружаем данные…';
          refresh();
        } });
        const filters = Array.from(r.query.keys()).some(key => key !== 'tab');
        const reset = r.name === 'ops' && r.query.get('tab') === 'journal' ? '#/ops?tab=journal' : '#/' + r.name;
        $('#view').replaceChildren(el('div', { class: 'empty', role: 'alert' },
          el('p', { text: err.message }), el('div', { class: 'row retry-actions' }, retry,
            filters && !r.id ? el('a', { class: 'btn ghost', href: reset, text: 'Сбросить фильтры' }) : null)));
      }
    } finally {
      if (seq === S.refreshSeq) $('#view').setAttribute('aria-busy', 'false');
    }
    $('#crumbs').textContent = r.id ? (CRUMBS[r.name] || r.name) + ' #' + r.id : '';
    updateRound();
  }
  window.addEventListener('hashchange', route);
  for (const event of ['input', 'change']) $('#view').addEventListener(event, (ev) => {
    const form = ev.target.closest('form');
    if (form) form.dataset.dirty = 'true';
  });
  function setNavigation(open) {
    $('#app').classList.toggle('nav-collapsed', !open);
    $('#menuToggle').setAttribute('aria-expanded', String(open));
    if (!open && $('#sidebar').contains(document.activeElement)) $('#menuToggle').focus();
    if (open && S.user && window.matchMedia('(max-width: 860px)').matches) $('#nav a').focus();
  }
  $('#menuToggle').addEventListener('click', () => setNavigation($('#app').classList.contains('nav-collapsed')));
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && window.matchMedia('(max-width: 860px)').matches &&
        !$('#app').classList.contains('nav-collapsed')) {
      setNavigation(false);
      $('#menuToggle').focus();
    }
  });
  setNavigation(!window.matchMedia('(max-width: 860px)').matches);
  window.matchMedia('(max-width: 860px)').addEventListener('change', (ev) => setNavigation(!ev.matches));
  setInterval(updateRound, 15000);
  setInterval(() => { if (S.user && ['sla', 'ops', 'farm', 'patch', 'patches', 'attacks', 'attack'].includes(parseHash().name)) refresh(true); }, 15000);

  function healthCell(h) {
    if (!h) return el('span', { class: 'muted', text: 'нет проверки' });
    const stale = Date.now() / 1000 - h.ts > 60;
    return el('div', {}, el('span', { class: stale ? 'st-warn' : h.ok ? 'st-ok' : 'st-bad',
      text: stale ? 'устарело' : h.ok ? 'доступен' : 'сбой' }),
      el('div', { class: 'small muted', text: h.latency + ' мс · ' + ago(h.ts), title: h.detail }));
  }
  function roundHistory(history) {
    return el('div', { class: 'round-history', 'aria-label': 'История проверок' }, (history || []).slice(-12).map((h) =>
      el('span', { class: 'round-cell status-' + h.status, title: 'Раунд ' + h.round + ': ' + (STATUS[h.status] || 'нет данных'),
        'aria-label': 'Раунд ' + h.round + ': ' + (STATUS[h.status] || 'нет данных'),
        text: h.status === 101 ? '·' : '!' })));
  }

  // ------------------------------------------------------------ обзор
  async function overview() {
    const o = await GET('/api/overview');
    const services = o.services || [];
    const up = services.filter((s) => s.sla && s.sla.current === 101).length;
    const down = services.filter((s) => s.sla && [102, 103, 104].includes(s.sla.current)).length;
    const checked = up + down;
    const crit = services.reduce((n, s) => n + (s.findings || 0), 0);
    const stat = (label, value, cls) => el('div', { class: 'card' },
      el('div', { class: 'stat ' + (cls || ''), text: String(value) }), el('div', { class: 'stat-label', text: label }));
    const svc = table(['Сервис', 'Чекер', 'Локально', 'SLA', 'Последние раунды', 'Находки'], services.map((s) => [
      el('div', {}, el('b', { text: s.name }), el('div', { class: 'small muted', text: s.port ? 'порт ' + s.port : 'порт не задан' })),
      statusCell(s.sla && s.sla.current), healthCell(s.health), slaBar(s.sla && s.sla.sla),
      roundHistory(s.sla && s.sla.history),
      el('span', { class: s.findings ? 'st-bad' : '', text: String(s.findings || 0) })]),
      (i) => { location.hash = '#/service/' + services[i].id; });
    const attacks = (o.attacks || []);
    return el('div', { class: 'grid' },
      el('div', {}, el('h1', { text: 'Обзор' }), el('div', { class: 'muted', text: 'Состояние нашей команды и история проверок' })),
      el('div', { class: 'session-strip' },
        el('span', { text: o.settings.our_name || 'Команда ещё не настроена' }),
        el('a', { href: '#/farm', text: FARM_STATE[o.farm.state] || 'Ферма' }),
        el('span', { class: 'muted', text: 'Агенты на связи: ' + (o.agents || []).filter((a) => o.now - a.last_seen < 60).length + ' / ' + (o.agents || []).length }),
        el('a', { href: '#/ops', text: 'Диагностика подключения' })),
      el('div', { class: 'grid overview-metrics' },
        stat('Сервисов UP', checked ? up + ' / ' + services.length : '—', checked ? (up === services.length ? 'st-ok' : 'st-warn') : ''),
        stat('Сбоев по чекеру', checked ? down : '—', down ? 'st-bad' : ''),
        stat('Важных находок', crit, crit ? 'st-bad' : ''),
        stat('Атак в ленте', attacks.length, attacks.length ? 'st-warn' : '')),
      el('div', { class: 'card' }, el('h2', { text: 'Сервисы' }), services.length ? svc : el('div', { class: 'empty', text: 'Добавьте сервис или отправьте первый скан агента.' })),
      el('div', { class: 'card' }, el('h2', { text: 'Последние изменения' }),
        (o.activity || []).length ? feed(o.activity.slice(0, 8)) : el('span', { class: 'muted', text: 'Событий пока нет' })),
      el('div', { class: 'card' }, el('h2', { text: 'Последние атаки на нас' }),
        attacks.length ? table(['Важность', 'Что', 'Классы', 'Повторов', 'Когда'], attacks.map((a) => [
          sev(a.severity), a.summary || a.endpoint, a.vclasses, String(a.count), el('span', { class: 'muted', text: ago(a.last_ts) })]),
          (i) => { location.hash = '#/attack/' + attacks[i].id; }) : el('div', { class: 'empty', text: 'Атак не зафиксировано' })));
  }
  function feed(items) {
    return el('div', { class: 'feed' }, items.map((item) => {
      const cls = item.level === 'alert' ? 'alert' : item.level === 'warn' ? 'warn' : item.level === 'ok' ? 'ok' : '';
      const node = el('div', { class: 'feed-item ' + cls },
        el('div', { class: 'feed-time', text: clock(item.ts) }),
        el('div', {}, el('div', { text: item.text }), el('div', { class: 'feed-who', text: (item.user || 'система') + ' · ' + item.kind })));
      const [kind, id] = (item.ref || '').split(':');
      const map = { service: 'service', finding: 'finding', patch: 'patch', attack: 'attack' };
      if (map[kind] && id) {
        node.style.cursor = 'pointer';
        node.addEventListener('click', () => { location.hash = '#/' + map[kind] + '/' + id; });
      }
      return node;
    }));
  }

  async function farm() {
    const f = await GET('/api/farm');
    const hint = {
      missing: 'Выдайте токен типа «ферма» в разделе «Команда» и запустите adkit-farm run.',
      offline: 'Проверьте процесс adkit-farm и доступ к панели.',
      waiting_game: 'Агент должен получать свежие раунды ForcAD.',
      no_targets: 'Проверьте игровые подсети и адрес нашей команды в настройках.',
      no_exploits: 'Добавьте и включите проверенный эксплойт.',
      unconfigured: 'Укажите адрес сдачи и токен команды в настройках игры.',
      paused: 'Новые автоматические прогоны остановлены. Начатый прогон завершится; очередь флагов продолжает сдаваться.',
      ready: 'Включённые эксплойты выполняются при смене раунда. Своя команда исключена из целей.'
    };
    const last = f.last_report;
    const toggle = el('button', { class: 'btn ' + (f.enabled ? '' : 'primary'), type: 'button',
      text: f.enabled ? 'Приостановить автоатаки' : 'Включить автоатаки', onclick: async () => {
        toggle.disabled = true;
        try { await PATCHM('/api/settings', { farm_enabled: f.enabled ? '0' : '1' }); await refresh(); }
        catch (e) { toast(e.message, true); toggle.disabled = false; }
      } });
    const metric = (label, value, href) => el('div', { class: 'farm-metric' },
      el('strong', { text: String(value) }), href ? el('a', { href, text: label }) : el('span', { text: label }));
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: 'Ферма' }),
        el('p', { class: 'muted', text: 'Автоскан → эксплойты → цели → флаги' })), toggle),
      el('section', { class: 'farm-status', 'aria-label': 'Состояние фермы' },
        el('strong', { class: f.state === 'ready' ? 'st-ok' : 'st-warn', text: FARM_STATE[f.state] }),
        el('p', { text: hint[f.state] }),
        el('div', { class: 'row' }, el('span', { class: 'muted', text: last ?
          'Последний отчёт: раунд ' + last.round + ' · ' + ago(last.ts) : 'Отчётов фермы пока нет' }),
          el('a', { href: '#/team', text: 'Настройки подключения' }))),
      el('div', { class: 'farm-metrics' },
        metric('агентов на связи', f.agents.filter(a => a.online).length),
        metric('целей', f.targets.length), metric('эксплойтов включено', f.exploits_enabled, '#/exploits'),
        metric('флагов принято', f.flags.by_status.accepted || 0, '#/flags')),
      el('section', { class: 'farm-runs' }, el('h2', { text: 'Последние 12 прогонов' }), f.runs.length ?
        table(['Раунд', 'Эксплойт', 'Цель', 'Флаги', 'Время', 'Результат'], f.runs.slice(0, 12).map(r => [
          String(r.round), el('a', { href: '#/exploit/' + r.exploit_id, text: r.name || '#' + r.exploit_id }),
          el('span', { class: 'mono', text: r.team_ip }), String(r.flags), Number(r.duration).toFixed(2) + ' с',
          el('span', { class: r.ok ? 'st-ok' : 'st-bad', text: r.ok ? 'Выполнен' : r.error || 'Ошибка' })])) :
        el('div', { class: 'empty', text: 'Прогонов пока нет. После подключения и включения эксплойтов здесь появится результат каждого раунда.' })),
      el('div', { class: 'grid g2' },
        el('section', {}, el('h2', { text: 'Автоскан наших сервисов' }), f.scans.length ?
          table(['Сервис', 'Последний скан', 'Находки', 'Результат'], f.scans.map(s => [s.service, ago(s.ts), String(s.findings),
            el('span', { class: s.status === 'completed' && f.generated_at - s.ts < 900 ? 'st-ok' : 'st-warn',
              text: s.status === 'error' ? s.error || 'Ошибка' : s.status === 'partial' ? 'Частично' :
                f.generated_at - s.ts >= 900 ? 'Данные устарели' : 'Завершён' })])) :
          el('div', { class: 'empty', text: 'Нет отчётов сканирования. Укажите каталоги сервисов; агент проверяет их автоматически.' }),
          el('p', {}, el('a', { href: '#/findings', text: 'Открыть находки и исправления' }))),
        el('section', {}, el('h2', { text: 'Разрешённые цели' }), f.targets.length ?
          table(['Команда', 'IP'], f.targets.map(t => [t.name, el('span', { class: 'mono', text: t.ip })])) :
          el('div', { class: 'empty', text: 'В текущем табло нет соперников из разрешённых подсетей.' }),
          el('p', { class: 'muted small', text: 'Сдача флагов: ' + (f.submission_configured ? 'настроена' : 'требует настройки') }))),
      el('section', {}, el('h2', { text: 'Агенты фермы' }), f.agents.length ?
        table(['Имя', 'Связь', 'Последний запрос'], f.agents.map(a => [a.name,
          el('span', { class: a.online ? 'st-ok' : 'st-warn', text: a.online ? 'На связи' : 'Нет связи' }), ago(a.last_seen)])) :
        el('div', { class: 'empty' }, 'Агентов нет. ', el('a', { href: '#/team', text: 'Выдать токен фермы' }))));
  }

  // ------------------------------------------------------------ сервисы
  async function services() {
    const list = await GET('/api/services');
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: 'Сервисы' }),
        el('div', { class: 'muted', text: 'Чек-лист, находки, патчи и атаки по каждому сервису' })),
        el('button', { class: 'btn primary', onclick: addService, text: '+ Сервис' })),
      list.length ? table(['Имя', 'Тип', 'Порт', 'Владелец', 'Статус', 'Обновлён'], list.map((s) => [
        el('b', { text: s.name }), s.kind, s.port || '—', s.owner || '—', s.status, el('span', { class: 'muted', text: ago(s.updated) })]),
        (i) => { location.hash = '#/service/' + list[i].id; }) : el('div', { class: 'empty', text: 'Сервисов пока нет. Добавьте вручную или дождитесь скана вулнбокса.' }));
  }
  async function addService() {
    const name = prompt('Имя сервиса (как в ForcAD)');
    if (!name) return;
    const kind = prompt('Тип: web, binary, crypto, other', 'web') || 'web';
    try { const r = await POST('/api/services', { name, kind }); location.hash = '#/service/' + r.id; }
    catch (e) { toast(e.message, true); }
  }
  function serviceSettings(s) {
    const inputs = {};
    const fields = [['port', 'Порт на машине агента', 'number'], ['path', 'Каталог исходников', 'text'],
      ['owner', 'Ответственный', 'text'], ['forcad_task', 'Имя сервиса в ForcAD', 'text'],
      ['container', 'Контейнер для перезапуска', 'text']];
    const error = el('div', { class: 'error', role: 'alert' });
    const save = el('button', { class: 'btn primary', type: 'submit', text: 'Сохранить настройки' });
    const form = el('form', {}, el('div', { class: 'grid g2' }, fields.map(([key, label, type]) => {
      const input = el('input', { type, value: s[key] == null ? '' : s[key], min: type === 'number' ? '1' : null,
        max: type === 'number' ? '65535' : null, autocomplete: 'off' });
      inputs[key] = input;
      return el('label', {}, label, input);
    })));
    const proto = el('select', {}, ['http', 'tcp'].map((value) => el('option', { value, selected: s.proto === value, text: value.toUpperCase() })));
    form.append(el('label', {}, 'Проверка доступности', proto),
      el('p', { class: 'small muted', text: 'Путь относится к машине агента. Указанный контейнер перезапускается после применения и отката патча.' }), error, save);
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      error.textContent = '';
      save.disabled = true;
      save.textContent = 'Сохраняем…';
      const body = { proto: proto.value };
      for (const [key, input] of Object.entries(inputs)) body[key] = input.value.trim();
      try { await PATCHM('/api/services/' + s.id, body); toast('Настройки сохранены'); await refresh(); }
      catch (err) { error.textContent = err.message; }
      finally { save.disabled = false; save.textContent = 'Сохранить настройки'; }
    });
    return el('details', { class: 'card service-settings' }, el('summary', { text: 'Настройки сервиса' }), form);
  }
  async function service(r) {
    const s = await GET('/api/services/' + r.id);
    const checklist = el('div', { class: 'checklist' }, (s.checklist || []).map((c) => el('div', { class: 'check ' + c.status },
      el('div', {}, el('div', { text: c.item }), el('div', { class: 'small muted', text: VCLASS[c.vclass] || c.vclass })),
      el('select', { class: 'status', onchange: (ev) => setCheck(c.id, ev.target.value) },
        Object.entries(CHECK).map(([k, v]) => el('option', { value: k, selected: k === c.status, text: v }))))));
    const fixable = (s.findings || []).filter((f) => f.has_fix && ['new', 'confirmed'].includes(f.status)).length;
    const findings = el('div', {},
      fixable ? el('div', { class: 'row', style: { 'margin-bottom': '12px' } },
        el('button', { class: 'btn primary small', onclick: () => autofixAll(s.id), text: 'Патч из всех автоисправлений (' + fixable + ')' }),
        el('span', { class: 'muted small', text: 'соберёт один патч на проверку' })) : null,
      table(['Важность', 'Правило', 'Место', 'Статус', ''], (s.findings || []).slice(0, 300).map((f) => [
        sev(f.severity), f.rule, f.file + ':' + f.line, FINDING[f.status] || f.status, f.has_fix ? el('span', { class: 'pill', text: 'есть автофикс' }) : '']),
        (i) => { location.hash = '#/finding/' + s.findings[i].id; }));
    const attacks = el('div', { class: 'feed' }, (s.attacks || []).slice(0, 40).map((a) => el('div', { class: 'feed-item ' + (a.flags_out ? 'alert' : '') },
      el('div', { class: 'feed-time', text: ago(a.last_ts).replace(' назад', '') }),
      el('div', {}, el('a', { href: '#/attack/' + a.id, text: a.summary || a.endpoint }),
        el('div', { class: 'feed-who', text: 'наблюдений ' + a.count + (a.flags_out ? ' · совпадений ' + a.flags_out : '') })))));
    const patches = table(['#', 'Название', 'Статус', 'Подозрение', 'Автор'], (s.patches || []).map((p) => [
      '#' + p.id, p.title, PATCH[p.status] || p.status, el('span', { class: 'st-warn', text: p.suspect || '' }), p.author]),
      (i) => { location.hash = '#/patch/' + s.patches[i].id; });
    const notes = el('div', {}, el('textarea', { id: 'noteText', placeholder: 'Что нашли, что сделали, что проверить' }),
      el('button', { class: 'btn small', style: { 'margin-top': '8px' }, onclick: () => addNote(s.id), text: 'Добавить заметку' }),
      el('div', { class: 'feed', style: { 'margin-top': '12px' } }, (s.notes || []).map((n) => el('div', { class: 'feed-item' },
        el('div', { class: 'feed-time', text: clock(n.ts) }), el('div', {}, el('div', { text: n.text }), el('div', { class: 'feed-who', text: n.user }))))));
    const sla = s.sla ? el('div', {}, el('div', { class: 'row' }, statusCell(s.sla.current), el('span', { class: 'muted', text: s.sla.message || '' })),
      el('div', { style: { 'margin-top': '12px' } }, slaBar(s.sla.sla))) : el('div', { class: 'muted', text: 'SLA ещё не получен (нужна связь с ForcAD)' });
    const info = el('dl', { class: 'kv' },
      el('dt', { text: 'Тип' }), el('dd', { text: s.kind }),
      el('dt', { text: 'Порт / протокол' }), el('dd', { text: (s.port || '—') + ' · ' + s.proto }),
      el('dt', { text: 'Путь на вулнбоксе' }), el('dd', { class: 'mono', text: s.path || '—' }),
      el('dt', { text: 'Задача ForcAD' }), el('dd', { text: s.forcad_task || s.name }),
      el('dt', { text: 'Здоровье' }), el('dd', { text: s.health ? (s.health.ok ? 'ок' : 'сбой: ' + s.health.detail) : '—' }),
      el('dt', { text: 'Исходники' }), el('dd', { text: (s.files || 0) + ' файлов' }));
    const panes = { check: checklist, findings, attacks, patches, notes };
    const tabs = [['check', 'Чек-лист'], ['findings', 'Находки · ' + (s.findings || []).length],
      ['attacks', 'Атаки · ' + (s.attacks || []).length], ['patches', 'Патчи · ' + (s.patches || []).length], ['notes', 'Заметки']];
    const tabBar = el('div', { class: 'tabs' });
    const body = el('div');
    const show = (key) => {
      tabBar.replaceChildren(...tabs.map(([k, label]) => el('button', { class: 'tab' + (k === key ? ' on' : ''), onclick: () => show(k), text: label })));
      body.replaceChildren(panes[key]);
    };
    show('check');
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: s.name }), el('div', { class: 'muted', text: 'Карточка сервиса' })),
        el('div', { class: 'row' }, el('a', { class: 'btn small', href: '#/services', text: '← к списку' }),
          el('button', { class: 'btn small danger', onclick: () => delService(s.id), text: 'Удалить' }))),
      el('div', { class: 'grid g2' }, el('div', { class: 'card' }, el('h2', { text: 'Состояние' }), sla),
        el('div', { class: 'card' }, el('h2', { text: 'Сведения' }), info)),
      serviceSettings(s),
      el('div', { class: 'card' }, tabBar, body));
  }
  async function setCheck(id, status) {
    try { await PATCHM('/api/checklist/' + id, { status }); toast('Сохранено'); } catch (e) { toast(e.message, true); }
  }
  async function addNote(sid) {
    const text = $('#noteText').value.trim();
    if (!text) return;
    try { await POST('/api/notes', { service_id: sid, text }); toast('Заметка сохранена'); refresh(); }
    catch (e) { toast(e.message, true); }
  }
  async function delService(id) {
    if (!confirm('Удалить сервис вместе с находками и чек-листом?')) return;
    try { await DEL('/api/services/' + id); location.hash = '#/services'; } catch (e) { toast(e.message, true); }
  }
  async function autofixAll(id) {
    try { const r = await POST('/api/services/' + id + '/autofix'); toast('Патч #' + r.id + ' из ' + r.applied + ' исправлений'); location.hash = '#/patch/' + r.id; }
    catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ находки
  async function findings() {
    const rows = await GET('/api/findings');
    const counts = {};
    rows.forEach((r) => { counts[r.severity] = (counts[r.severity] || 0) + 1; });
    return el('div', { class: 'grid' },
      el('div', {}, el('h1', { text: 'Находки статического скана' }),
        el('div', { class: 'muted', text: 'Из скана исходников вулнбокса. Подтвердите, закройте или сделайте патч из автоисправления.' })),
      el('div', { class: 'row' }, Object.keys(SEV).map((k) => el('span', { class: 'pill sev-' + k, text: SEV[k] + ': ' + (counts[k] || 0) }))),
      rows.length ? table(['Важность', 'Сервис', 'Класс', 'Место', 'Сообщение', 'Статус'], rows.slice(0, 800).map((f) => [
        sev(f.severity), f.service, VCLASS[f.vclass] || f.vclass, f.file + ':' + f.line, f.message, FINDING[f.status] || f.status]),
        (i) => { location.hash = '#/finding/' + rows[i].id; }) : el('div', { class: 'empty', text: 'Находок нет. Запустите скан на вулнбоксе.' }));
  }
  async function finding(r) {
    const f = await GET('/api/findings/' + r.id);
    const ctx = f.context ? el('div', { class: 'code' }, f.context.lines.map((line, i) => {
      const n = f.context.start + i;
      return el('div', { class: 'ln' + (n === f.line ? ' hit' : '') }, el('span', { text: String(n) }), el('span', { text: line }));
    })) : el('div', { class: 'muted', text: 'Исходник не загружен' });
    const status = el('select', { class: 'status', onchange: (ev) => setFinding(f.id, { status: ev.target.value }) },
      Object.entries(FINDING).map(([k, v]) => el('option', { value: k, selected: k === f.status, text: v })));
    const assignee = el('input', { id: 'findAssignee', value: f.assignee || '' });
    const note = el('textarea', { id: 'findNote', style: { 'min-height': '70px' } });
    note.value = f.note || '';
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: f.rule }),
        el('div', { class: 'muted mono', text: f.service + ' · ' + f.file + ':' + f.line })),
        el('a', { class: 'btn small', href: '#/findings', text: '← к списку' })),
      el('div', { class: 'grid g2' },
        el('div', { class: 'card' }, el('h2', { text: 'Что не так' }),
          el('div', {}, sev(f.severity), ' ', el('span', { class: 'pill', text: VCLASS[f.vclass] || f.vclass })),
          el('p', { text: f.message }), el('h2', { text: 'Как чинить' }), el('p', { text: f.fix || '—' })),
        el('div', { class: 'card' }, el('h2', { text: 'Статус' }), status,
          el('label', {}, 'Ответственный', assignee), el('label', {}, 'Заметка', note),
          el('div', { class: 'row' },
            el('button', { class: 'btn small', onclick: () => setFinding(f.id, { assignee: assignee.value, note: note.value }), text: 'Сохранить' }),
            f.autofix_diff ? el('button', { class: 'btn primary small', onclick: () => makePatch(f.id), text: 'Создать патч из автоисправления' }) : null))),
      el('div', { class: 'card' }, el('h2', { text: 'Код' }), ctx),
      f.autofix_diff ? el('div', { class: 'card' }, el('h2', { text: 'Предлагаемое исправление' }), renderDiff(f.autofix_diff)) : null);
  }
  async function setFinding(id, body) {
    try { await PATCHM('/api/findings/' + id, body); toast('Сохранено'); refresh(); } catch (e) { toast(e.message, true); }
  }
  async function makePatch(id) {
    try { const r = await POST('/api/findings/' + id + '/patch'); toast('Патч #' + r.id + ' создан'); location.hash = '#/patch/' + r.id; }
    catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ патчи
  const CHECK_POLICY = {
    records: 'Агент проверит запись и чтение до и после патча.',
    tests: 'Есть локальные тесты. Сохранность данных проверьте отдельно.',
    http: 'Проверяется только статус HTTP. Проверьте запись и чтение вручную.',
    json: 'Проверяется ответ HTTP. Проверьте запись и чтение вручную.',
    none: 'Функциональные проверки не настроены.',
    stale: 'Данные проверок устарели. Проверьте связь с агентом.',
    error: 'Ошибка в локальной политике проверок.',
    unknown: 'Защитный агент пока не сообщил о проверках.'
  };
  function watchSummary(watch) {
    const good = watch.rounds.filter(r => r.state === 'up').length;
    const state = { ok: ['st-ok', '2 из 2 UP'], failed: ['st-bad', 'Сбой сервиса'],
      incomplete: ['st-warn', 'Нет полного вердикта'], waiting: ['muted', good ? '1 из 2 UP' : 'Ждём раунды'] }[watch.state];
    return el('strong', { class: state[0], text: state[1] });
  }
  function rollbackFailed(p) {
    return p.status === 'recovery_required' || (p.status === 'failed' && Boolean(p.applied_at));
  }
  function patchLabel(p) {
    if (p.response?.approval?.patch_id === p.id) return 'ждёт повтора';
    if (p.armed_until) return 'ждёт повтора до ' + clock(p.armed_until);
    return p.status === 'failed' && p.applied_at ? 'ошибка отката' : PATCH[p.status] || p.status;
  }
  function patchWatch(p) {
    const watch = p.watch;
    const service = encodeURIComponent(watch.service);
    return el('section', { class: 'patch-watch', 'aria-label': 'Вердикты после патча' },
      el('div', { class: 'row spread' }, el('h2', { text: 'Два раунда после патча' }),
        el('div', { role: 'status' }, watchSummary(watch))),
      watch.rounds.length ? el('div', { class: 'watch-rounds' }, watch.rounds.map(r => {
        const text = r.state === 'missing' ? 'Пропуск' : r.state === 'waiting' ? 'Ожидание' : STATUS[r.code] || 'Нет вердикта';
        const cls = { up: 'st-ok', failed: 'st-bad', unknown: 'st-warn', missing: 'st-warn', waiting: 'muted' }[r.state];
        return el('div', { class: 'watch-round' },
          el('span', { class: 'mono muted', text: 'Раунд ' + r.round }),
          el('strong', { class: cls, text }));
      })) : el('div', { class: 'muted', text: 'Ожидаем первое наблюдение ForcAD по сервису.' }),
      el('div', { class: 'row spread small' },
        el('span', { class: p.auto_revert ? 'st-warn' : 'muted', text: 'Автооткат по SLA ' + (p.auto_revert ? 'включён' : 'выключен') }),
        el('a', { href: '#/sla?service=' + service, 'data-focus-key': 'patch-sla-' + p.id, text: 'История SLA' })));
  }
  function patchPolicy(enabled) {
    const verb = enabled ? 'Выключить' : 'Включить';
    const button = el('button', { type: 'button', class: 'btn', 'data-focus-key': 'sla-policy',
      'aria-label': verb + ' автооткат по SLA', text: verb });
    button.addEventListener('click', async () => {
      if (S.savingPolicy) return;
      const message = enabled ? 'Уже запрошенные откаты останутся в очереди.' :
        'Переход с UP на DOWN, MUMBLE или CORRUPT в одном из двух следующих раундов может запустить откат без нового подтверждения.';
      if (!confirm(verb + ' автооткат по SLA для всех сервисов команды?\n' + message)) return;
      S.savingPolicy = true;
      button.disabled = true;
      button.setAttribute('aria-busy', 'true');
      button.textContent = 'Сохраняем…';
      try {
        const result = await PATCHM('/api/settings', { auto_revert: enabled ? '0' : '1' });
        if (!result.changed?.includes('auto_revert')) throw new Error('Панель не подтвердила изменение настройки.');
        toast('Автооткат по SLA ' + (enabled ? 'выключен' : 'включён'));
      } catch (e) { toast(e.message, true); }
      finally {
        S.savingPolicy = false;
        button.removeAttribute('aria-busy');
        button.disabled = false;
        button.textContent = verb;
      }
      if (parseHash().name === 'patches') {
        await refresh();
        $('#view .patch-policy button')?.focus({ preventScroll: true });
      }
    });
    return el('section', { class: 'patch-policy', 'aria-label': 'Автооткат по SLA' },
      el('div', {},
        el('strong', { role: 'status', class: enabled ? 'st-warn' : '',
          text: 'Автооткат по SLA ' + (enabled ? 'включён' : 'выключен') }),
        el('p', { class: 'muted', text: 'Настройка для всех сервисов команды. Учитываются два раунда ForcAD после применения патча.' })), button);
  }
  async function patches() {
    const report = await GET('/api/patches?with_policy=1');
    const rows = Array.isArray(report) ? report : report.patches;
    return el('div', { class: 'grid patch-list' },
      el('div', {}, el('h1', { text: 'Патчи' }),
        el('div', { class: 'muted', text: 'Откройте патч для проверки изменений или отката.' })),
      typeof report.auto_revert === 'boolean' ? patchPolicy(report.auto_revert) : null,
      rows.length ? table(['#', 'Сервис', 'Название', 'Автор', 'Статус', 'После патча', 'Обновлён'], rows.map((p) => [
        '#' + p.id, p.service, p.title, el('span', { 'aria-label': 'Автор ' + p.author, text: p.author }),
        el('span', { class: p.status === 'failed' || rollbackFailed(p) ? 'st-bad' : '', text: patchLabel(p) }),
        el('div', {}, p.watch ? watchSummary(p.watch) : null, p.suspect ? el('div', { class: 'st-warn', text: p.suspect }) : null),
        el('span', { class: 'muted', text: ago(p.updated) })]), (i) => { location.hash = '#/patch/' + rows[i].id; },
      (i) => 'patch-row-' + rows[i].id)
        : el('div', { class: 'empty', text: 'Патчей пока нет' }));
  }
  function pendingApproval(p, approval) {
    return el('section', { class: 'patch-policy', 'aria-label': 'Отложенное одобрение' },
      el('div', {}, el('strong', { class: 'st-warn', role: 'status', text: 'Патч #' + approval.patch_id + ' ждёт повтора до ' + clock(approval.expires) }),
        el('p', { class: 'muted' }, 'Автор решения · ' + approval.approved_by + ' · ',
          el('a', { href: '#/attack/' + approval.incident_id, 'data-focus-key': 'pending-incident', text: 'Событие #' + approval.incident_id }))),
      approval.patch_id === p.id ? el('button', { type: 'button', class: 'btn', text: 'Отменить ожидание', 'data-focus-key': 'cancel-approval',
        onclick: ev => patchAction(p.id, 'disarm', ev.currentTarget, { approval_id: approval.approval_id }) }) :
        el('a', { class: 'btn', href: '#/patch/' + approval.patch_id, 'data-focus-key': 'pending-patch', text: 'Открыть патч' }));
  }
  function reviewForm(p, requested) {
    const options = p.response?.options || [];
    const waiting = p.response?.approval;
    if (requested && !options.some(i => String(i.incident_id) === requested)) {
      return el('div', { class: 'patch-policy', role: 'alert' },
        el('div', {}, el('strong', { text: 'Применение по этому событию недоступно' }),
          el('p', { class: 'muted', text: p.response?.reason || 'Проверьте время события и состояние мониторинга.' })),
        el('a', { class: 'btn', href: '#/patch/' + p.id, text: 'Открыть без условия' }));
    }
    const canReview = p.service_path && p.review_id;
    const when = el('select', { 'data-focus-key': 'apply-when', disabled: !canReview },
      el('option', { value: '', text: 'Сразу после одобрения' }),
      options.map(i => el('option', { value: i.incident_id, selected: requested === String(i.incident_id),
        text: 'Повтор #' + i.incident_id + ' · ' + i.proto.toUpperCase() + ' · порт ' + i.port + ' · ' + clock(i.last_live) })));
    const note = el('div', { class: 'defer-note muted', role: 'status' });
    const accept = el('button', { type: 'submit', class: 'btn primary', disabled: true });
    const reviewed = el('input', { type: 'checkbox', required: true, disabled: !canReview,
      onchange: ev => { accept.disabled = !ev.target.checked; } });
    function updateChoice() {
      reviewed.checked = false;
      accept.disabled = true;
      accept.textContent = when.value ? 'Одобрить на 30 минут' : 'Одобрить и применить';
      note.replaceChildren();
      if (when.value) note.append('При следующем совпадении в течение 30 минут агент применит этот патч один раз. ',
        el('a', { href: '#/attack/' + when.value, text: 'Событие #' + when.value }));
      else if (waiting) note.append(el('span', { class: 'st-warn',
        text: 'Применение сейчас отменит ожидание патча #' + waiting.patch_id + '.' }));
    }
    when.addEventListener('change', updateChoice);
    updateChoice();
    return el('form', { class: 'patch-review', onsubmit: ev => {
      ev.preventDefault();
      if (!canReview || !reviewed.checked || accept.disabled) return;
      if (when.value) patchAction(p.id, 'arm', accept, { review_id: p.review_id, incident_id: Number(when.value) });
      else if (waiting) {
        if (confirm('Отменить ожидание патча #' + waiting.patch_id + ' и применить патч #' + p.id + ' сейчас?')) {
          patchAction(p.id, 'approve', accept, { review_id: p.review_id, replace_approval: waiting.approval_id });
        }
      } else patchAction(p.id, 'approve', accept, { review_id: p.review_id });
    } },
    el('div', { class: 'row spread' },
      el('span', { class: p.patch_checks === 'records' ? 'st-ok' : 'st-warn', text: CHECK_POLICY[p.patch_checks] || CHECK_POLICY.unknown }),
      el('a', { href: '#/ops', 'data-focus-key': 'patch-diagnostics', text: 'Диагностика' })),
    !p.service_path ? el('a', { class: 'st-warn', href: '#/service/' + p.service_id, text: 'Укажите каталог в настройках сервиса' }) : null,
    options.length ? el('label', { class: 'defer-select' }, 'Когда применить', when) : null,
    note,
    el('label', {}, reviewed, 'Я проверил изменения и каталог сервиса'),
    el('div', { class: 'row' }, accept,
      el('button', { type: 'button', class: 'btn ghost', onclick: ev => patchAction(p.id, 'discard', ev.currentTarget), text: 'Отбросить' })));
  }
  async function patch(r) {
    const p = await GET('/api/patches/' + r.id);
    const retry = rollbackFailed(p);
    const draft = !retry && ['draft', 'failed', 'reverted'].includes(p.status);
    const target = !draft && p.delivery_target;
    const destination = target ? [target.agent, target.path, target.container].filter(Boolean).join(' · ') :
      (p.service_path || 'Каталог не задан') + (p.container ? ' · ' + p.container : '');
    const approval = p.response?.approval;
    return el('div', { class: 'grid patch-view' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: p.title }),
        el('div', { class: 'muted' }, el('a', { href: '#/service/' + p.service_id,
          'data-focus-key': 'patch-service-' + p.service_id, text: p.service }),
          ' · ' + patchLabel(p) + ' · ' + p.author)),
        el('div', { class: 'row' }, p.status === 'applied' || retry ?
          el('button', { class: 'btn danger', type: 'button', 'data-focus-key': 'revert-' + p.id,
            onclick: ev => patchAction(p.id, 'revert', ev.currentTarget, { target_id: p.target_id }, destination),
            text: retry ? 'Повторить откат' : 'Откатить' }) : null,
        el('a', { class: 'btn small', href: '#/patches', 'data-focus-key': 'patch-back', text: 'К списку патчей' }))),
      draft && approval ? pendingApproval(p, approval) : null,
      p.response?.triggered_by ? el('a', { href: '#/attack/' + p.response.triggered_by, 'data-focus-key': 'triggered-by',
        text: 'Задание по повтору события #' + p.response.triggered_by }) : null,
      p.suspect ? el('div', { role: 'alert', class: 'st-warn', text: p.suspect }) : null,
      p.watch ? patchWatch(p) : null,
      p.result ? el('div', {}, el('h2', { text: p.status === 'revert_requested'
        ? 'Предыдущий результат на вулнбоксе' : 'Результат на вулнбоксе' }),
        el('pre', { class: p.status === 'failed' || retry ? 'st-bad' : '', text: p.result }),
        retry ? el('p', { class: 'muted', text: 'Устраните причину ошибки и повторите откат. Агент проверит файлы перед восстановлением.' }) : null) : null,
      el('section', { class: 'patch-changes' },
        el('div', { class: 'row spread' }, el('h2', { text: 'Изменения' }),
          el('code', { class: 'muted', text: destination })),
        renderDiff(p.diff), draft && approval?.patch_id !== p.id ? reviewForm(p, r.query.get('incident')) : null));
  }
  async function patchAction(id, action, button, payload = {}, destination) {
    if (button.disabled || S.pendingPatch === id) return;
    if (action === 'revert' && !confirm('Откатить патч #' + id + '?\n' + destination)) return;
    if (action === 'discard' && !confirm('Отбросить этот патч?')) return;
    if (action === 'arm' && !confirm('Одобрить патч #' + id + ' на один повтор события #' + payload.incident_id + ' в ближайшие 30 минут?')) return;
    const controls = (button.form || button.parentElement).querySelectorAll('button,input,select');
    S.pendingPatch = id;
    controls.forEach(control => { control.disabled = true; });
    button.setAttribute('aria-busy', 'true');
    button.textContent = 'Отправляем…';
    let error;
    try {
      await POST('/api/patches/' + id + '/' + action, payload);
    } catch (e) { error = e.message; }
    finally { S.pendingPatch = null; }
    const message = error || { approve: 'Патч отправлен агенту', revert: 'Откат запрошен', discard: 'Патч отброшен',
      arm: 'Патч ждёт повтора события', disarm: 'Ожидание отменено' }[action];
    const sameCard = () => parseHash().name === 'patch' && Number(parseHash().id) === id;
    if (!sameCard()) return toast(message, Boolean(error));
    await refresh();
    const card = $('#view .patch-view');
    if (!sameCard() || !card) return;
    // Keep the next action reachable on short screens. A successful arm
    // already shows the approver and the deadline in the card.
    if (action === 'arm' && !error) return;
    const feedback = el('div', { role: error ? 'alert' : 'status', class: error ? 'st-bad' : 'st-ok', text: message });
    card.firstElementChild.after(feedback);
    if (error) feedback.scrollIntoView({ block: 'center' });
  }

  // ------------------------------------------------------------ атаки на нас
  function reportLink(href, key, text, cls) {
    return el('a', { href, text, class: cls, 'data-focus-key': key });
  }
  function monitorSection(info) {
    if (!info) return null;
    const total = info.agents.length;
    const checkers = info.valid ? (info.checker_count ? 'Адресов чекеров — ' + info.checker_count : 'Адреса чекеров не заданы') :
      'Исправьте адреса чекеров';
    return el('section', { class: 'monitor-section', 'aria-labelledby': 'monitor-title' },
      el('div', { class: 'row spread' },
        el('h2', { id: 'monitor-title', text: 'Мониторинг ответов' }),
        total ? el('strong', { role: 'status', class: info.active === total ? 'st-ok' : 'st-warn',
          text: 'Активных агентов · ' + info.active + ' из ' + total }) : null),
      !total ? el('p', { class: 'muted' }, 'Нет агентов защиты. ', reportLink('#/team', 'add-agent', 'Открыть настройки команды')) :
        info.agents.map(a => el('div', { class: 'monitor-agent' },
          el('strong', { text: a.name }),
          el('span', { class: a.state === 'active' ? 'st-ok' : ['unknown', 'waiting', 'disabled', 'starting'].includes(a.state) ? 'st-warn' : 'st-bad', text: a.label }),
          el('span', { class: 'muted', text: 'Связь · ' + ago(a.seen) }),
          el('span', { class: 'muted', text: 'Обработка · ' + ago(a.processed) }),
          a.pending || a.dropped ? el('span', { class: 'queue-warning ' + (a.dropped ? 'st-bad' : 'st-warn'),
            text: 'В очереди ' + a.pending + ' · потеряно за время работы ' + a.dropped }) : null)),
      el('div', { class: 'monitor-checkers' },
        el('span', { class: info.checker_count ? 'muted' : 'st-warn', text: checkers }),
        el('span', { class: 'muted', text: 'Исключено проверок · ' + info.excluded }),
        reportLink('#/attacks?tab=checkers', 'checkers', 'Настроить чекеры')));
  }
  async function checkerSettings() {
    const saved = await GET('/api/monitor/checkers');
    const input = el('textarea', { id: 'checker-ips', spellcheck: 'false', maxlength: '2000', rows: 5, value: saved.checker_ips,
      'aria-describedby': 'checker-hint checker-warning checker-error', 'data-focus-key': 'checker-ips' });
    const error = el('div', { id: 'checker-error', role: 'alert', class: 'st-bad' });
    const submit = el('button', { class: 'btn primary', type: 'submit', text: 'Сохранить', disabled: true });
    const reload = el('button', { type: 'button', class: 'btn ghost', text: 'Загрузить заново', onclick: () => {
      if (!form.dataset.dirty || confirm('Сбросить несохранённые изменения?')) refresh();
    } });
    input.addEventListener('input', () => {
      submit.disabled = input.value === saved.checker_ips;
      input.removeAttribute('aria-invalid');
      error.replaceChildren();
    });
    const form = el('form', { class: 'checker-settings', onsubmit: async ev => {
      ev.preventDefault();
      if (submit.disabled) return;
      if (!confirm('Изменить список чекеров команды? Отложенные одобрения будут отменены.')) return;
      input.disabled = reload.disabled = submit.disabled = true;
      submit.setAttribute('aria-busy', 'true');
      submit.textContent = 'Сохраняем…';
      error.replaceChildren();
      try {
        await PATCHM('/api/monitor/checkers', { checker_ips: input.value, version: saved.version });
        toast('Настройки чекеров сохранены');
        if (form.isConnected) location.hash = '#/attacks';
      } catch (exc) {
        error.textContent = exc.message;
        input.disabled = reload.disabled = submit.disabled = false;
        submit.removeAttribute('aria-busy');
        submit.textContent = 'Сохранить';
        input.focus();
      }
    } },
    el('label', { for: 'checker-ips', text: 'IP-адреса чекеров' }),
    el('p', { id: 'checker-hint', class: 'muted', text: 'Укажите точные IPv4 или IPv6 через запятую или с новой строки. Подсети и имена хостов не принимаются.' }),
    input, error, el('p', { id: 'checker-warning', class: 'muted',
      text: 'Все события с этих адресов попадут только в счётчик проверок. Если оставить список пустым, исключения и запуск по событию отключатся.' }),
    el('div', { class: 'row' }, submit, reportLink('#/attacks', 'checker-cancel', 'Отмена', 'btn ghost'), reload));
    return el('div', { class: 'grid incident-view' }, el('h1', { text: 'Штатные проверки' }), form);
  }
  async function attacks(r) {
    if (r.query.get('tab') === 'checkers') return checkerSettings();
    const result = await GET('/api/attacks?with_monitor=1');
    const rows = Array.isArray(result) ? result : result.items;
    const active = result.monitor?.active;
    return el('div', { class: 'grid incident-view' },
      el('div', { class: 'row spread' }, el('h1', { text: 'Атаки на нас' }),
        reportLink('#/ops?tab=journal&kind=incident', 'incident-journal', 'Журнал сигналов')),
      monitorSection(result.monitor),
      el('section', { class: 'incident-list', 'aria-labelledby': 'incident-title' },
        el('h2', { id: 'incident-title', text: 'События по сервисам' }),
        rows.length ? table(['Сервис', 'Важность', 'Событие', 'Наблюдения', 'Совпадения', 'Статус', 'Последнее'],
          rows.map(a => [a.service, sev(a.severity), el('div', {}, el('strong', { text: a.summary }),
            el('div', { class: 'muted', text: '#' + a.id + ' · ' + (a.endpoint || '—') })),
            a.count, el('strong', { class: a.flags_out ? 'st-bad' : '', text: a.flags_out }), ATTACK[a.status] || a.status,
            el('span', { class: 'muted', text: ago(a.last_ts) })]),
          i => { location.hash = '#/attack/' + rows[i].id; }, i => 'incident-' + rows[i].id) :
          el('div', { class: 'empty', text: active ? 'Событий пока нет.' : 'Нет данных о событиях. Проверьте состояние мониторинга.' }),
        rows.length ? el('p', { class: 'muted', text: 'Совпадения по формату флага требуют проверки. Они могут повторяться и сами по себе не подтверждают кражу.' }) : null));
  }
  function incidentDetail(a) {
    const info = a.incident;
    const approval = info.approval;
    const last = info.last_job;
    const destination = info.service_id ? reportLink('#/service/' + info.service_id, 'incident-service', a.service) :
      el('span', { text: a.service });
    const feedback = el('div', { role: 'alert', class: 'st-bad' });
    const state = el('select', { 'data-focus-key': 'incident-status', onchange: async () => {
      if (approval && approval.incident_id === a.id && ['patched', 'ignored'].includes(state.value) &&
          !confirm('Смена статуса отменит отложенное одобрение для этого события. Продолжить?')) {
        state.value = a.status;
        return;
      }
      state.disabled = true;
      state.setAttribute('aria-busy', 'true');
      feedback.replaceChildren();
      try {
        await PATCHM('/api/attacks/' + a.id, { status: state.value });
        if (state.isConnected) await refresh();
      } catch (exc) {
        state.disabled = false;
        state.removeAttribute('aria-busy');
        state.value = a.status;
        feedback.textContent = exc.message;
      }
    } }, Object.entries(ATTACK).map(([k, v]) => el('option', { value: k, selected: k === a.status, text: v })));
    const pending = approval ? reportLink('#/patch/' + approval.patch_id, 'incident-pending',
      'Патч #' + approval.patch_id + ' ждёт повтора события #' + approval.incident_id + ' до ' + clock(approval.expires)) : null;
    return el('div', { class: 'grid incident-view' },
      el('div', { class: 'row spread' },
        el('div', {}, el('h1', { text: a.summary }), el('div', { class: 'muted' }, destination, ' · ', a.endpoint, ' · ', info.agent || 'Агент удалён')),
        reportLink('#/attacks', 'incident-back', 'Все события', 'btn ghost')),
      el('section', { class: 'incident-facts', 'aria-label': 'Сведения о событии' },
        [['Наблюдения', a.count], ['Совпадения', a.flags_out], ['Впервые', ago(a.first_ts)], ['Последнее', ago(a.last_ts)]]
          .map(([label, value], i) => el('div', {}, el('span', { class: 'muted', text: label }),
            el('strong', { class: i === 1 && a.flags_out ? 'st-bad' : '', text: value })))),
      el('div', {}, el('label', { class: 'incident-status' }, 'Статус', state), feedback),
      el('section', { class: 'incident-actions' }, el('h2', { text: 'Действия с патчами' }),
        last ? reportLink('#/patch/' + last.id, 'incident-last', 'Патч #' + last.id + ' · ' + last.title + ' · ' + patchLabel(last)) : null,
        pending || (info.reason ? el('p', { class: 'muted', text: info.reason }) :
          info.drafts?.length ? el('div', {}, el('p', { text: 'Выберите подготовленный патч для проверки. После одобрения он сможет примениться один раз при повторе в течение 30 минут.' }),
            info.drafts.map(p => reportLink('#/patch/' + p.id + '?incident=' + a.id, 'draft-' + p.id, 'Проверить #' + p.id + ' · ' + p.title))) :
            el('p', { class: 'muted', text: 'Нет подготовленных черновиков для этого сервиса.' })),
        reportLink('#/patches', 'incident-patches', 'Все патчи')),
      el('p', { class: 'muted', text: 'Панель хранит сводку события без тел запросов и ответов. Совпадение по формату флага требует проверки.' }));
  }
  async function attack(r) {
    const a = await GET('/api/attacks/' + r.id);
    if (a.incident) return incidentDetail(a);
    const s = a.sample || {};
    const reqs = (s.requests || []).map((q) => el('div', { class: 'card', style: { 'margin-bottom': '12px' } },
      el('div', { class: 'mono', text: (q.method || '') + ' ' + (q.path || '') }),
      el('pre', { style: { 'margin-top': '8px' }, text: (q.body || '').slice(0, 4000) || '(без тела)' })));
    const raw = s.proto === 'tcp' ? el('pre', { text: s.client_excerpt || '' }) : null;
    const sources = Object.entries(a.sources || {}).sort((x, y) => y[1] - x[1]).slice(0, 20);
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: a.summary || a.endpoint }),
        el('div', { class: 'muted', text: a.service + ' · ' + a.endpoint + ' · повторов ' + a.count })),
        el('a', { class: 'btn small', href: '#/attacks', text: '← к списку' })),
      el('div', { class: 'grid g2' },
        el('div', { class: 'card' }, el('h2', { text: 'Что произошло' }),
          el('dl', { class: 'kv' }, el('dt', { text: 'Классы' }), el('dd', { text: a.vclasses }),
            el('dt', { text: 'Правила' }), el('dd', { text: a.rules }),
            el('dt', { text: 'Первая' }), el('dd', { text: new Date(a.first_ts * 1000).toLocaleString('ru-RU') }),
            el('dt', { text: 'Последняя' }), el('dd', { text: new Date(a.last_ts * 1000).toLocaleString('ru-RU') }),
            el('dt', { text: 'Совпадения' }), el('dd', { class: a.flags_out ? 'st-bad' : '', text: String(a.flags_out) }))),
        el('div', { class: 'card' }, el('h2', { text: 'Адреса атакующих' }),
          sources.length ? el('div', { class: 'feed' }, sources.map(([ip, n]) => el('div', { class: 'feed-item' },
            el('div', { class: 'feed-time', text: String(n) }), el('div', { class: 'mono', text: ip })))) : el('div', { class: 'muted', text: '—' }))),
      el('div', { class: 'card' }, el('h2', { text: 'Образец запроса' }), reqs.length ? reqs : (raw || el('div', { class: 'muted', text: 'нет данных' }))),
      el('div', { class: 'card' }, el('h2', { text: 'Действия' }), el('div', { class: 'row' },
        el('select', { onchange: (ev) => setAttack(a.id, { status: ev.target.value }), style: { width: 'auto' } },
          Object.entries(ATTACK).map(([k, v]) => el('option', { value: k, selected: k === a.status, text: v }))),
        el('button', { class: 'btn primary small', onclick: () => attackExploit(a.id), text: 'Сделать эксплойт-повтор' }),
        a.exploit_id ? el('a', { class: 'btn small', href: '#/exploit/' + a.exploit_id, text: 'открыть эксплойт' }) : null)));
  }
  async function setAttack(id, body) {
    try { await PATCHM('/api/attacks/' + id, body); toast('Сохранено'); } catch (e) { toast(e.message, true); }
  }
  async function attackExploit(id) {
    try { const r = await POST('/api/attacks/' + id + '/exploit'); toast('Эксплойт создан (выключен)'); location.hash = '#/exploit/' + r.id; }
    catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ эксплойты
  async function exploits() {
    const rows = await GET('/api/exploits');
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: 'Эксплойты' }),
        el('div', { class: 'muted', text: 'Атакуют только команды из игровых подсетей. Включённые эксплойты запускает ферма каждый раунд.' })),
        el('button', { class: 'btn primary', onclick: () => location.hash = '#/exploit/new', text: '+ Эксплойт' })),
      rows.length ? table(['Имя', 'Сервис', 'Автор', 'Вкл', 'Флагов', 'Принято', 'Таймаут'], rows.map((e) => [
        el('b', { text: e.name }), e.service || '—', e.author,
        el('span', { class: e.enabled ? 'st-ok' : 'muted', text: e.enabled ? 'да' : 'нет' }),
        String(e.flags), el('span', { class: e.accepted ? 'st-ok' : '', text: String(e.accepted) }), e.timeout + ' с']),
        (i) => { location.hash = '#/exploit/' + rows[i].id; })
        : el('div', { class: 'empty', text: 'Эксплойтов нет. Напишите свой или сделайте повтор из атаки на нас.' }));
  }
  async function exploit(r) {
    const isNew = r.id === 'new';
    const e = isNew ? { id: 0, name: '', service: '', timeout: 30, enabled: 0, notes: '', code: SAMPLE, runs: [], flag_log: [] } : await GET('/api/exploits/' + r.id);
    const name = el('input', { value: e.name });
    const service = el('input', { value: e.service || '' });
    const timeout = el('input', { type: 'number', value: e.timeout, min: 3, max: 120 });
    const enabled = el('input', { type: 'checkbox' });
    enabled.checked = !!e.enabled;
    const notes = el('textarea', { style: { 'min-height': '50px' } });
    notes.value = e.notes || '';
    const code = el('textarea', { style: { 'min-height': '320px' } });
    code.value = e.code || '';
    const save = async (turnOn) => {
      try {
        const body = { id: e.id || undefined, name: name.value, service: service.value, timeout: timeout.value,
          enabled: turnOn === undefined ? enabled.checked : turnOn, notes: notes.value, code: code.value };
        const res = await POST('/api/exploits', body);
        toast('Сохранено'); location.hash = '#/exploit/' + res.id;
        if (r.id !== String(res.id)) refresh();
      } catch (err) { toast(err.message, true); }
    };
    const runs = (e.runs || []).length ? table(['Команда', 'Раунд', 'Флагов', 'Статус', 'Время'], e.runs.map((x) => [
      el('span', { class: 'mono', text: x.team_ip }), String(x.round), String(x.flags),
      el('span', { class: x.ok ? 'st-ok' : 'st-bad', text: x.ok ? 'ок' : (x.error || 'ошибка').slice(0, 60) }),
      (x.duration || 0).toFixed(1) + ' с'])) : el('div', { class: 'muted', text: 'запусков ещё не было' });
    const tests = isNew ? [] : await GET('/api/exploits/' + e.id + '/tests');
    const testIp = el('input', { placeholder: 'IP цели из игровой подсети', style: { width: '220px' } });
    const testBox = el('div', { class: 'card' }, el('h2', { text: 'Пробный прогон (одна цель)' }),
      el('div', { class: 'muted small', text: 'Ферма выполнит эксплойт один раз по этому IP и покажет, что он нашёл. Не включает его в раунд.' }),
      el('div', { class: 'row', style: { margin: '8px 0' } }, testIp,
        el('button', { class: 'btn small', onclick: async () => {
          try { await POST('/api/exploits/' + e.id + '/test', { target_ip: testIp.value.trim() }); toast('Поставлено в очередь фермы'); refresh(); }
          catch (err) { toast(err.message, true); }
        }, text: 'Прогнать' })),
      tests.length ? table(['Цель', 'Статус', 'Флагов', 'Результат'], tests.map((t) => [
        el('span', { class: 'mono', text: t.target_ip }),
        el('span', { class: t.status === 'done' ? 'st-ok' : t.status === 'failed' ? 'st-bad' : 'st-warn', text: t.status }),
        String(t.flags), el('span', { class: 'muted small', text: (t.result || '').slice(0, 80) })]))
        : el('div', { class: 'muted small', text: 'прогонов не было' }));
    const picker = el('select', { onchange: (ev) => { if (ev.target.value) { code.value = SKELETONS[ev.target.value]; ev.target.value = ''; } } },
      el('option', { value: '', text: 'вставить заготовку…' }),
      Object.keys(SKELETONS).map((k) => el('option', { value: k, text: k })));
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: isNew ? 'Новый эксплойт' : e.name }),
        el('div', { class: 'muted', text: 'Принимает IP цели первым аргументом, печатает флаги по строке. ATTACK_DATA — JSON из фермы.' })),
        el('div', { class: 'row' },
          !isNew ? el('button', { class: 'btn ' + (e.enabled ? 'danger' : 'primary') + ' small', onclick: () => toggleExploit(e.id), text: e.enabled ? 'Выключить' : 'Включить' }) : null,
          !isNew ? el('button', { class: 'btn danger small', onclick: () => delExploit(e.id), text: 'Удалить' }) : null,
          el('a', { class: 'btn small', href: '#/exploits', text: '← к списку' }))),
      el('div', { class: 'grid g2' },
        el('div', { class: 'card' }, el('label', {}, 'Имя', name), el('label', {}, 'Сервис', service),
          el('label', {}, 'Таймаут, с', timeout), el('label', { class: 'row' }, enabled, ' включён для фермы'),
          el('label', {}, 'Заметки', notes),
          el('div', { class: 'row' }, el('button', { class: 'btn primary small', onclick: () => save(), text: 'Сохранить' }))),
        el('div', { class: 'card' }, el('h2', { text: 'Запуски по раундам' }), runs)),
      isNew ? null : testBox,
      el('div', { class: 'card' },
        el('div', { class: 'row spread' }, el('h2', { text: 'Код эксплойта (python3, stdlib)' }), picker), code));
  }
  const SKELETONS = {
    'HTTP GET': '#!/usr/bin/env python3\nimport sys, re, urllib.request\nHOST = sys.argv[1]\nFLAG = re.compile(r"[A-Z0-9]{31}=")\ntry:\n    body = urllib.request.urlopen("http://%s:PORT/path" % HOST, timeout=8).read().decode("latin-1")\n    for f in sorted(set(FLAG.findall(body))):\n        print(f)\nexcept Exception as e:\n    print("err", e, file=sys.stderr)\n',
    'HTTP сессия + ATTACK_DATA': '#!/usr/bin/env python3\nimport sys, os, re, json, http.cookiejar, urllib.request\nHOST = sys.argv[1]\nFLAG = re.compile(r"[A-Z0-9]{31}=")\nhint = json.loads(os.environ.get("ATTACK_DATA", "{}"))  # flag id от фермы\njar = http.cookiejar.CookieJar()\nopener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))\ndef get(path, data=None):\n    return opener.open("http://%s:PORT%s" % (HOST, path), data=data, timeout=8).read().decode("latin-1")\ntry:\n    get("/login", b"user=admin&pass=admin")\n    body = get("/secret")\n    for f in sorted(set(FLAG.findall(body))):\n        print(f)\nexcept Exception as e:\n    print("err", e, file=sys.stderr)\n',
    'Raw TCP': '#!/usr/bin/env python3\nimport sys, re, socket\nHOST = sys.argv[1]\nFLAG = re.compile(rb"[A-Z0-9]{31}=")\ntry:\n    s = socket.create_connection((HOST, PORT), timeout=8)\n    s.sendall(b"PAYLOAD\\n")\n    data = b""\n    s.settimeout(8)\n    while True:\n        chunk = s.recv(4096)\n        if not chunk: break\n        data += chunk\n    for f in sorted(set(FLAG.findall(data))):\n        print(f.decode())\nexcept Exception as e:\n    print("err", e, file=sys.stderr)\n',
  };
  const SAMPLE = SKELETONS['HTTP GET'];
  async function toggleExploit(id) {
    try { await POST('/api/exploits/' + id + '/toggle'); toast('Готово'); refresh(); } catch (e) { toast(e.message, true); }
  }
  async function delExploit(id) {
    if (!confirm('Удалить эксплойт?')) return;
    try { await DEL('/api/exploits/' + id); location.hash = '#/exploits'; } catch (e) { toast(e.message, true); }
  }

  // ------------------------------------------------------------ флаги
  async function flags() {
    const data = await GET('/api/flags');
    const st = data.stats.by_status || {};
    const manual = el('textarea', { placeholder: 'Вставьте флаги (любой текст, флаги выберутся по формату)', style: { 'min-height': '70px' } });
    return el('div', { class: 'grid' },
      el('div', {}, el('h1', { text: 'Флаги' }), el('div', { class: 'muted', text: 'Очередь и статусы сдачи. Ферма сдаёт флаги на табло и обновляет статусы.' })),
      el('div', { class: 'row' }, Object.entries(FLAG).map(([k, v]) => el('span', { class: 'pill', text: v + ': ' + (st[k] || 0) }))),
      el('div', { class: 'card' }, el('h2', { text: 'Поставить флаги в очередь вручную' }), manual,
        el('button', { class: 'btn primary small', style: { 'margin-top': '8px' }, onclick: async () => {
          try { const r = await POST('/api/flags', { flags: manual.value }); toast('В очередь: ' + r.queued); refresh(); }
          catch (e) { toast(e.message, true); }
        }, text: 'В очередь' })),
      data.rows.length ? el('div', { class: 'table-wrap' }, el('table', {},
        el('thead', {}, el('tr', {}, ['Флаг', 'Команда', 'Сервис', 'Раунд', 'Статус', 'Ответ', 'Когда'].map((h) => el('th', { text: h })))),
        el('tbody', {}, data.rows.map((f) => el('tr', {},
          el('td', { class: 'mono', text: f.flag.slice(0, 40) }), el('td', { class: 'mono', text: f.team_ip || '—' }),
          el('td', { text: f.service || '—' }), el('td', { text: f.round || '—' }),
          el('td', {}, el('span', { class: 'pill ' + (f.status === 'accepted' ? 'sev-low' : f.status === 'invalid' ? 'sev-high' : ''), text: FLAG[f.status] || f.status })),
          el('td', { class: 'muted small', text: (f.msg || '').slice(0, 50) }), el('td', { class: 'muted', text: ago(f.created) }))))))
        : el('div', { class: 'empty', text: 'Флагов пока нет' }));
  }

  // ------------------------------------------------------------ табло (кого атаковать)
  async function board() {
    const game = await GET('/api/game');
    const teams = game.teams || [];
    const tasks = game.tasks || [];
    const our = game.our_team || {};
    if (!teams.length) {
      return el('div', { class: 'grid' }, el('div', {}, el('h1', { text: 'Табло' })),
        el('div', { class: 'empty', text: 'Данных нет. Запустите на вулнбоксе: adkit-agent game --forcad АДРЕС_ТАБЛО' }));
    }
    const head = ['Команда', 'IP'].concat(tasks);
    const rows = teams.map((t) => {
      const mine = (our.ip && t.ip === our.ip) || t.kind === 'npc';
      const cells = [el('span', {}, el('b', { text: t.name || '—' }), mine ? el('span', { class: 'muted small', text: t.kind === 'npc' ? ' NPC' : ' (мы)' }) : null),
        el('span', { class: 'mono', text: t.ip || '—' })];
      for (const task of tasks) {
        const st = (t.tasks || {})[task];
        const code = st && st.status;
        cells.push(el('span', { class: 'dot ' + (code === 101 ? 'up' : code === 104 ? 'down' : code === 102 ? 'corrupt' : code ? 'warn' : ''),
          title: st ? (STATUS[code] || code) + (st.message ? ' · ' + st.message : '') : 'нет данных' }));
      }
      return cells;
    });
    return el('div', { class: 'grid' },
      el('div', {}, el('h1', { text: 'Табло игры' }),
        el('div', { class: 'muted', text: 'Статус сервисов у всех команд. Красные/жёлтые у соперников — туда бить. Раунд ' + ((game.round || {}).round || '—') })),
      el('div', { class: 'row' }, el('span', {}, el('span', { class: 'dot up' }), 'UP'),
        el('span', {}, el('span', { class: 'dot down' }), 'DOWN'),
        el('span', {}, el('span', { class: 'dot corrupt' }), 'CORRUPT'),
        el('span', {}, el('span', { class: 'dot warn' }), 'MUMBLE')),
      table(head, rows),
      game.attack_data ? el('div', { class: 'card' }, el('h2', { text: 'Данные для атаки (flag id по командам)' }),
        el('pre', { text: JSON.stringify(game.attack_data, null, 1).slice(0, 4000) })) : null);
  }

  // ------------------------------------------------------------ чат команды
  const REF = { 'сервис': 'service', service: 'service', svc: 'service', 'находка': 'finding', finding: 'finding',
    'патч': 'patch', patch: 'patch', 'атака': 'attack', attack: 'attack', 'эксплойт': 'exploit', exploit: 'exploit' };
  function renderMessageText(text) {
    // Ссылки вида @сервис:3 / @exploit:5 и голые http-ссылки превращаем в кликабельные.
    const frag = document.createDocumentFragment();
    const re = /@([A-Za-zА-Яа-я]+):(\d+)|(https?:\/\/[^\s]+)/g;
    let last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) frag.append(text.slice(last, m.index));
      if (m[3]) {
        frag.append(el('a', { href: m[3], target: '_blank', rel: 'noopener noreferrer', text: m[3] }));
      } else {
        const kind = REF[m[1].toLowerCase()];
        if (kind) frag.append(el('a', { href: '#/' + kind + '/' + m[2], text: '@' + m[1] + ':' + m[2] }));
        else frag.append(m[0]);
      }
      last = re.lastIndex;
    }
    if (last < text.length) frag.append(text.slice(last));
    return frag;
  }
  function messageNode(msg) {
    return el('div', { class: 'msg', 'data-id': msg.id },
      el('span', { class: 'msg-who', style: { color: msg.color || 'var(--muted)' }, text: msg.user || '—' }),
      el('span', { class: 'msg-time', text: clock(msg.ts) }),
      el('span', { class: 'msg-text' }, renderMessageText(msg.text)));
  }
  async function chat() {
    const rows = await GET('/api/chat');
    const list = el('div', { class: 'chat-list', id: 'chatList' }, rows.map(messageNode));
    const input = el('textarea', { id: 'chatInput', class: 'chat-input', rows: 2,
      placeholder: 'Сообщение команде… ссылки: @сервис:1  @эксплойт:3  @находка:5  @патч:7  @атака:9' });
    const sendMsg = async () => {
      const text = input.value.trim();
      if (!text) return;
      input.value = '';
      try { await POST('/api/chat', { text }); } catch (e) { toast(e.message, true); input.value = text; }
    };
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); sendMsg(); }
    });
    const view = el('div', { class: 'chat' },
      el('div', { class: 'row spread' }, el('h1', { text: 'Чат команды' }),
        el('div', { class: 'muted small', text: 'Enter — отправить, Shift+Enter — перенос строки' })),
      list,
      el('div', { class: 'chat-bar' }, input, el('button', { class: 'btn primary', onclick: sendMsg, text: 'Отправить' })));
    setTimeout(() => { list.scrollTop = list.scrollHeight; }, 0);
    return view;
  }
  function appendChat() {
    // дописать новые сообщения без перерисовки, сохранив позицию ввода
    const list = $('#chatList');
    if (!list) { refresh(); return; }
    const last = list.lastElementChild ? Number(list.lastElementChild.getAttribute('data-id')) : 0;
    GET('/api/chat' + (last ? '?before=' : '')).then((rows) => {
      const fresh = rows.filter((m) => m.id > last);
      if (!fresh.length) return;
      const atBottom = list.scrollHeight - list.scrollTop - list.clientHeight < 60;
      fresh.forEach((m) => list.append(messageNode(m)));
      if (atBottom) list.scrollTop = list.scrollHeight;
    }).catch(() => {});
  }

  // ------------------------------------------------------------ SLA
  function queryLink(name, query, changes = {}) {
    const params = new URLSearchParams(query);
    for (const [key, value] of Object.entries(changes)) {
      if (value === '' || value === null || value === undefined) params.delete(key);
      else params.set(key, value);
    }
    return '#/' + name + (params.size ? '?' + params.toString() : '');
  }
  function applyFilters(name, query, changes) {
    const next = queryLink(name, query, changes);
    if (location.hash === next) refresh();
    else location.hash = next;
  }
  function labeledSelect(label, values, selected) {
    const input = el('select', {}, values.map(([value, text]) => el('option', { value, text, selected: String(value) === String(selected) })));
    return { input, label: el('label', {}, label, input) };
  }
  function freshnessNote(f) {
    const text = { ok: 'Снимок игры актуален', missing: 'Нет данных игры', stale: 'Данные ForcAD устарели',
      stalled: 'Номер раунда не меняется — проверьте, не приостановлена ли игра' };
    return el('div', { class: 'data-note' + (f.state === 'ok' ? '' : ' st-warn'), role: 'status' },
      el('span', { text: text[f.state] || 'Нет данных игры' }),
      f.seen ? el('span', { class: 'muted', text: 'Получено ' + ago(f.seen) }) : null,
      el('a', { href: '#/ops', text: 'Проверить подключение' }));
  }
  async function sla(r) {
    const q = new URLSearchParams();
    for (const key of ['window', 'end', 'service']) if (r.query.get(key)) q.set(key, r.query.get(key));
    const report = await GET('/api/sla/report?' + q);
    const service = labeledSelect('Сервис', [['', 'Все сервисы'], ...report.service_names.map(s => [s, s])], report.selected_service);
    const windowSize = labeledSelect('Окно', [...new Set([30, 60, 100, 300, report.window])].sort((a, b) => a - b).map(n => [n, n + ' раундов']), report.window);
    const end = el('input', { type: 'number', min: '1', max: report.latest || '1', value: r.query.get('end') || '', placeholder: 'Текущий раунд' });
    const form = el('form', { class: 'filter-bar', onsubmit: ev => {
      ev.preventDefault(); applyFilters('sla', r.query, { service: service.input.value, window: windowSize.input.value, end: end.value, inspect: null });
    } }, service.label, windowSize.label, el('label', {}, 'До раунда', end),
      el('button', { class: 'btn primary', type: 'submit', text: 'Показать' }),
      el('a', { class: 'btn ghost', href: '#/sla', text: 'Сбросить' }));
    const records = report.services;
    const incidents = records.flatMap(s => s.incidents.map(i => ({ ...i, service: s.service }))).sort((a, b) => b.last_round - a.last_round);
    const reasons = { recovered: 'UP в следующем раунде', gap: 'Пропуск наблюдений', unknown: 'Нет вердикта сервиса', window: 'До границы окна' };
    const summary = table(['Сервис', 'Последний', 'Доступность', 'Покрытие', 'Сбои', 'Нет вердикта'], records.map(s => [
      el('a', { href: queryLink('sla', r.query, { service: s.service, inspect: null }), text: s.service }), statusCell(s.current),
      s.availability === null ? '—' : s.availability + '%', s.coverage === null ? '—' : s.coverage + '%',
      String([102, 103, 104].reduce((n, code) => n + s.counts[code], 0)),
      el('span', { text: String(s.missing + s.unknown), title: 'Пропуски: ' + s.missing + '; неопределённые ответы: ' + s.unknown })]));
    const inspect = Number(r.query.get('inspect'));
    const selected = records.length === 1 && records[0].history.find(h => h.round === inspect);
    const strips = records.map(s => {
      const byRound = new Map(s.history.map(h => [h.round, h]));
      const first = Math.max(report.start, report.end - 29);
      const rounds = Array.from({ length: Math.max(0, report.end - first + 1) }, (_, i) => first + i);
      return el('div', { class: 'sla-strip' }, el('b', { text: s.service }),
        el('div', { class: 'sla-scroll', tabindex: '0', 'aria-label': 'Раунды сервиса ' + s.service },
          el('div', { class: 'sla-rounds' }, rounds.map(n => {
            const h = byRound.get(n), code = h && h.status;
            const name = STATUS[code] || 'нет вердикта';
            return el('button', { type: 'button', class: 'sla-round status-' + (code || 'missing'),
              title: 'Раунд ' + n + ': ' + name, 'aria-label': s.service + ', раунд ' + n + ': ' + name,
              'aria-pressed': s.service === report.selected_service && n === inspect ? 'true' : 'false',
              text: code === 101 ? '✓' : [102, 103, 104].includes(code) ? '!' : '—',
              onclick: () => applyFilters('sla', r.query, { service: s.service, inspect: n, end: report.end }) });
          }))), el('span', { class: 'small muted', text: first + '–' + report.end }));
    });
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, el('div', {}, el('h1', { text: 'SLA и сбои' }),
        el('p', { class: 'muted', text: 'Наблюдения нашей команды по раундам' })),
        el('a', { class: 'btn', href: '/api/sla/export.csv?' + q, download: 'adkit-sla.csv', text: 'Скачать CSV' })),
      freshnessNote(report.freshness), form,
      el('div', { class: 'row spread' }, el('span', { class: 'mono', text: report.expected ? 'Раунды ' + report.start + '–' + report.end : 'Нет раундов' }),
        r.query.get('end') ? el('a', { href: queryLink('sla', r.query, { end: null, inspect: null }), text: 'К текущему раунду' }) : el('span', { class: 'muted', text: 'Обновляется автоматически' })),
      records.length ? summary : el('div', { class: 'empty', text: 'Нет сервисов. Добавьте сервис и подключите защитный агент к ForcAD.' }),
      el('details', { class: 'metric-help' }, el('summary', { text: 'Как считаются показатели' }),
        el('p', { text: 'Доступность — доля UP среди вердиктов UP, DOWN, MUMBLE и CORRUPT. Покрытие — доля раундов окна с одним из этих вердиктов. Пропуски и CHECK_FAILED не считаются подтверждённым сбоем или успешной проверкой.' }),
        el('p', { text: 'Интервалы сбоев объединяют соседние раунды. Пропуск разрывает интервал и не означает восстановление. Раунды не измеряют точное время простоя.' })),
      report.expected && records.length ? el('section', { class: 'card' }, el('h2', { text: 'Последние 30 раундов окна' }),
        el('p', { class: 'small muted', text: 'Выберите раунд: ✓ UP · ! сбой · — нет вердикта' }), ...strips,
        inspect && records.length === 1 ? el('div', { class: 'round-detail', role: 'status' },
          el('b', { text: records[0].service + ' · раунд ' + inspect }),
          el('p', { text: selected ? (STATUS[selected.status] || 'Нет вердикта') + ': ' + (selected.message || 'Без сообщения') : 'Наблюдение отсутствует' })) : null) : null,
      el('section', { class: 'card' }, el('h2', { text: 'Интервалы сбоев' }),
        incidents.length ? table(['Сервис', 'Раунды', 'Вердикты', 'Граница интервала'], incidents.slice(0, 100).map(i => [
          i.service, i.first_round + '–' + i.last_round + (i.left_boundary ? ' · с границы окна' : ''),
          i.statuses.map(code => STATUS[code]).join(', '), reasons[i.end_reason] + (i.recovery_round ? ' #' + i.recovery_round : '')])) :
          el('div', { class: 'empty', text: 'В выбранном окне подтверждённых сбоев нет. Проверьте также покрытие наблюдениями.' }),
        incidents.length > 100 ? el('p', { class: 'muted', text: 'Показаны 100 из ' + incidents.length + ' интервалов. Уменьшите окно или выберите сервис.' }) : null));
  }

  // ------------------------------------------------------------ диагностика и журнал защиты
  function localSamples(row) {
    const recent = row.recent || [];
    const summary = 'Последние проверки. Сбоев ' + recent.filter(ok => !ok).length + ' из ' + recent.length;
    return el('div', { class: 'sample-strip' + (row.stale ? ' stale' : ''), role: 'img', 'aria-label': summary },
      recent.map(ok => el('span', { class: ok ? 'sample-ok' : 'sample-failed', 'aria-hidden': 'true' })));
  }
  function localHealthSection(report) {
    const rows = (report.local_health || []).slice();
    const rank = r => r.stale ? 1 : r.consecutive_failures ? 0 : 2;
    rows.sort((a, b) => rank(a) - rank(b));
    const number = value => value.toLocaleString('ru-RU', { maximumFractionDigits: 1 });
    const plural = new Intl.PluralRules('ru');
    const failure = { one: 'сбой', few: 'сбоя', many: 'сбоев' };
    const data = rows.map(r => {
      const fails = r.consecutive_failures;
      const status = r.stale ? 'Устарело' : fails > 1 ? fails + ' ' + failure[plural.select(fails)] + ' подряд' :
        fails ? 'Сбой' : 'В норме';
      return [
        el('a', { href: '#/service/' + r.service_id, 'data-focus-key': 'local-' + r.service_id, text: r.service }),
        el('strong', { class: r.stale ? 'st-warn' : fails ? 'st-bad' : 'st-ok', text: status }),
        localSamples(r),
        el('span', { class: 'sample-number', text: number(r.success_percent) + ' %' }),
        el('span', { class: 'sample-number', text: r.samples }),
        el('span', { class: 'sample-number', text: r.latency_p95_ms == null ? '—' : number(r.latency_p95_ms) + ' мс' }),
        el('time', { class: 'muted', datetime: new Date(r.latest * 1000).toISOString(), text: ago(r.latest) })
      ];
    });
    return el('section', { class: 'local-health', 'aria-labelledby': 'local-title' },
      el('div', { class: 'row spread' },
        el('h2', { id: 'local-title', text: 'Локальные проверки' }),
        el('a', { href: '#/sla', 'data-focus-key': 'local-sla', 'aria-label': 'SLA по раундам' },
          'SLA', el('span', { text: 'по раундам' }))),
      rows.length ? table(['Сервис', 'Сейчас', 'Последние пробы', 'Успешно', 'Проверок', 'Задержка p95', 'Обновлено'], data) :
        el('div', { class: 'empty' }, 'Агент ещё не передал результаты. ',
          el('a', { href: '#/services', 'data-focus-key': 'local-services', text: 'Проверить сервисы' })),
      rows.length ? el('p', { class: 'muted small', text: 'В расчёте до 60 проверок. На полосе до 20 последних, новые справа. Высокая отметка означает сбой.' }) : null);
  }
  const JOURNAL_KINDS = { sla: 'SLA', patch: 'Патчи', incident: 'Сигналы мониторинга', service: 'Сервисы', settings: 'Настройки', agent: 'Агенты',
    login: 'Входы', finding: 'Находки', note: 'Заметки', checklist: 'Чек-листы' };
  async function ops(r) {
    const journalTab = r.query.get('tab') === 'journal';
    const tabs = el('nav', { class: 'ops-tabs', 'aria-label': 'Разделы диагностики' },
      el('a', { href: '#/ops', 'data-focus-key': 'ops-connection', class: !journalTab ? 'selected' : '',
        'aria-current': !journalTab ? 'page' : null, text: 'Подключение' }),
      el('a', { href: '#/ops?tab=journal', 'data-focus-key': 'ops-journal', class: journalTab ? 'selected' : '',
        'aria-current': journalTab ? 'page' : null, text: 'Журнал защиты' }));
    const head = el('div', {}, el('h1', { text: 'Диагностика' }));
    if (journalTab) {
      const q = new URLSearchParams();
      for (const key of ['before', 'level', 'kind', 'q']) if (r.query.get(key)) q.set(key, r.query.get(key));
      const report = await GET('/api/journal?' + q);
      const kind = labeledSelect('События', [['', 'Все события'], ...report.kinds.map(k => [k, JOURNAL_KINDS[k] || k])], r.query.get('kind') || '');
      const level = labeledSelect('Важность', [['', 'Любая'], ['alert', 'Проблемы'], ['warn', 'Внимание'], ['ok', 'Восстановления'], ['info', 'Информация']], r.query.get('level') || '');
      const search = el('input', { value: r.query.get('q') || '', type: 'search', maxlength: '120', placeholder: 'Текст события' });
      const form = el('form', { class: 'filter-bar', onsubmit: ev => {
        ev.preventDefault(); applyFilters('ops', r.query, { kind: kind.input.value, level: level.input.value, q: search.value, before: null });
      } }, kind.label, level.label, el('label', {}, 'Поиск', search), el('button', { class: 'btn primary', type: 'submit', text: 'Найти' }),
        el('a', { class: 'btn ghost', href: '#/ops?tab=journal', text: 'Сбросить' }));
      return el('div', { class: 'grid' }, head, tabs, form,
        report.items.length ? table(['Когда', 'Событие', 'Автор'], report.items.map(item => [
          el('span', { class: 'mono', text: new Date(item.ts * 1000).toLocaleString('ru-RU') }),
          el('div', {}, el('span', { class: 'small ' + (item.level === 'alert' ? 'st-bad' : item.level === 'ok' ? 'st-ok' : 'muted'),
            text: JOURNAL_KINDS[item.kind] || item.kind }), el('div', { text: item.text })), item.user || 'система'])) :
          el('div', { class: 'empty', text: 'Событий по этим условиям нет.' }),
        el('div', { class: 'row spread' }, el('a', { class: 'btn ghost', href: queryLink('ops', r.query, { before: null }), text: 'К новым событиям' }),
          report.next_before ? el('a', { class: 'btn', href: queryLink('ops', r.query, { before: report.next_before }), text: 'Более ранние' }) : el('span', { class: 'muted', text: 'Конец журнала' })));
    }
    const report = await GET('/api/diagnostics');
    head.append(el('span', { class: report.warnings ? 'st-warn' : 'st-ok',
      text: report.warnings ? 'Замечаний — ' + report.warnings : 'Проверки пройдены' }));
    return el('div', { class: 'grid' },
      el('div', { class: 'row spread' }, head,
        el('a', { class: 'btn', href: '/api/diagnostics/export.json', download: 'adkit-diagnostics.json',
          'aria-label': 'Скачать JSON диагностики', 'data-focus-key': 'local-export', text: 'Скачать JSON' })), tabs,
      localHealthSection(report),
      el('section', { class: 'diagnostic-list', 'aria-label': 'Результаты диагностики' },
        el('h2', { text: 'Подключение и настройки · ' + clock(report.generated_at) }), report.checks.map(c =>
        el('div', { class: 'diagnostic-row' }, el('span', { class: c.state === 'ok' ? 'st-ok' : 'st-warn', text: c.state === 'ok' ? 'OK' : 'Внимание' }),
          el('div', {}, el('a', { href: c.href, 'data-focus-key': 'diagnostic-' + c.id, text: c.title }),
            el('p', { class: 'muted', text: c.detail }))))),
      el('p', { class: 'muted small', text: 'Выгрузка включает результаты проверок, время связи агентов и состояния заданий. Пароли, токены, исходники и содержимое заданий исключены.' }));
  }

  // ------------------------------------------------------------ помощь (README на сайте)
  function inlineMd(text, into) {
    // **жирный**, `код`, [текст](ссылка) — через DOM, без innerHTML.
    const re = /\*\*([^*]+)\*\*|`([^`]+)`|\[([^\]]+)\]\(([^)]+)\)/g;
    let last = 0, m;
    while ((m = re.exec(text)) !== null) {
      if (m.index > last) into.append(text.slice(last, m.index));
      if (m[1]) into.append(el('b', { text: m[1] }));
      else if (m[2]) into.append(el('code', { text: m[2] }));
      else if (m[3]) into.append(el('a', { href: m[4], target: m[4].startsWith('http') ? '_blank' : null,
        rel: 'noopener noreferrer', text: m[3] }));
      last = re.lastIndex;
    }
    if (last < text.length) into.append(text.slice(last));
  }
  function renderMarkdown(src) {
    const box = el('div', { class: 'md' });
    const lines = src.split('\n');
    let i = 0;
    while (i < lines.length) {
      const line = lines[i];
      if (line.startsWith('```')) {                       // блок кода
        const buf = [];
        i++;
        while (i < lines.length && !lines[i].startsWith('```')) { buf.push(lines[i]); i++; }
        i++;
        box.append(el('pre', { text: buf.join('\n') }));
        continue;
      }
      if (/^#{1,4}\s/.test(line)) {                        // заголовок
        const level = line.match(/^#+/)[0].length;
        box.append(el('h' + Math.min(level + 1, 4), {}, (() => { const s = el('span'); inlineMd(line.replace(/^#+\s/, ''), s); return s; })()));
        i++;
        continue;
      }
      if (line.startsWith('|') && i + 1 < lines.length && /^\|[\s:|-]+\|/.test(lines[i + 1])) {  // таблица
        const rows = [];
        while (i < lines.length && lines[i].startsWith('|')) { rows.push(lines[i]); i++; }
        const cells = (r) => r.split('|').slice(1, -1).map((c) => c.trim());
        const head = cells(rows[0]);
        const body = rows.slice(2).map(cells);
        box.append(el('div', { class: 'table-wrap' }, el('table', {},
          el('thead', {}, el('tr', {}, head.map((c) => el('th', { text: c })))),
          el('tbody', {}, body.map((r) => el('tr', {}, r.map((c) => { const td = el('td'); inlineMd(c, td); return td; })))))));
        continue;
      }
      if (/^\s*[-*]\s/.test(line)) {                       // список
        const items = [];
        while (i < lines.length && /^\s*[-*]\s/.test(lines[i])) { items.push(lines[i].replace(/^\s*[-*]\s/, '')); i++; }
        box.append(el('ul', {}, items.map((it) => { const li = el('li'); inlineMd(it, li); return li; })));
        continue;
      }
      if (/^---+$/.test(line.trim())) { box.append(el('hr')); i++; continue; }
      if (line.trim() === '') { i++; continue; }
      const p = el('p');                                   // абзац
      inlineMd(line, p);
      box.append(p);
      i++;
    }
    return box;
  }
  async function help() {
    let text = '';
    try {
      const res = await fetch('/help.md', { credentials: 'same-origin' });
      text = await res.text();
    } catch (_) { text = '# Помощь\nФайл справки недоступен.'; }
    return el('div', { class: 'grid' }, el('div', { class: 'card md-card' }, renderMarkdown(text)));
  }

  // ------------------------------------------------------------ команда
  async function team() {
    const [settings, agents, activity] = await Promise.all([GET('/api/settings'), GET('/api/agents'), GET('/api/activity')]);
    const fields = [['forcad_url', 'Адрес ForcAD', 'text'], ['our_name', 'Наша команда (имя)', 'text'],
      ['our_ip', 'Наш IP', 'text'], ['flag_regex', 'Формат флага', 'text'], ['allowed_cidrs', 'Игровые подсети', 'text'],
      ['team_token', 'Токен команды ForcAD (X-Team-Token)', 'password'], ['submit_mode', 'Способ сдачи флагов', 'select'],
      ['submit_url', 'URL сдачи (forcad/http): .../flags/', 'text'], ['submit_addr', 'Адрес сдачи (tcp): host:port', 'text'],
      ['farm_timeout', 'Таймаут эксплойта, с', 'text']];
    const inputs = {};
    const field = (key, label, type) => {
      if (type === 'select') {
        const sel = el('select', {}, [['forcad', 'ForcAD (PUT /flags/)'], ['http', 'HTTP (PUT со своим URL)'],
          ['tcp', 'TCP построчно'], ['command', 'внешняя команда']].map(([v, t]) =>
          el('option', { value: v, selected: (settings[key] || 'forcad') === v, text: t })));
        inputs[key] = sel;
        return el('label', {}, label, sel);
      }
      inputs[key] = el('input', { type: type === 'password' ? 'password' : 'text', value: type === 'password' ? '' : (settings[key] || ''),
        placeholder: type === 'password' && settings[key] ? '•••• (задан, не меняется)' : '' });
      return el('label', {}, label, inputs[key]);
    };
    const form = el('div', { class: 'card' }, el('h2', { text: 'Настройки игры' }),
      fields.map(([key, label, type]) => field(key, label, type)),
      el('button', { class: 'btn primary small', onclick: async () => {
        const body = {};
        for (const [key, , type] of fields) {
          const v = inputs[key].value;
          if (type === 'password' && !v) continue;   // пустой пароль не затирает заданный
          body[key] = v;
        }
        try { await PATCHM('/api/settings', body); toast('Настройки сохранены'); refresh(); } catch (e) { toast(e.message, true); }
      }, text: 'Сохранить' }));
    const agentRows = table(['Агент', 'Тип', 'Был на связи'], agents.filter((a) => !a.revoked).map((a) => [
      a.name, a.kind, ago(a.last_seen)]));
    const kindSel = el('select', { id: 'agentKind' }, el('option', { value: 'vulnbox', text: 'вулнбокс (патчи, скан, атаки)' }),
      el('option', { value: 'farm', text: 'ферма (автоатаки и сдача флагов)' }));
    const agentName = el('input', { id: 'agentName', placeholder: 'например, vulnbox-1' });
    const tokenText = el('textarea', { id: 'agentToken', readonly: true, rows: '3', 'aria-label': 'Выданный токен агента' });
    tokenText.value = S.issuedToken ? S.issuedToken.token : '';
    const tokenOut = el('div', { class: S.issuedToken ? 'token-result' : 'hidden' },
      el('p', { text: S.issuedToken ? 'Токен для ' + S.issuedToken.name + '. Сохраните его: после перезагрузки страницы он исчезнет.' : '' }), tokenText,
      el('button', { class: 'btn small', type: 'button', text: 'Скопировать токен', onclick: async () => {
        try { await navigator.clipboard.writeText(tokenText.value); toast('Токен скопирован'); }
        catch (_) { tokenText.focus(); tokenText.select(); toast('Нажмите Ctrl+C для копирования'); }
      } }),
      el('button', { class: 'btn ghost small', type: 'button', text: 'Скрыть', onclick: () => { S.issuedToken = null; refresh(); } }));
    const issue = el('div', { class: 'card' }, el('h2', { text: 'Выдать токен агента' }),
      el('div', { class: 'muted small', text: 'Токен показывается один раз. Положите его в ~/.adkit.json на машине агента.' }),
      el('label', {}, 'Имя агента', agentName), el('label', {}, 'Тип', kindSel),
      el('button', { class: 'btn primary small', onclick: async (ev) => {
        ev.currentTarget.disabled = true;
        try {
          const r = await POST('/api/agents', { name: agentName.value || 'agent', kind: kindSel.value });
          S.issuedToken = { token: r.token, name: agentName.value || 'agent' };
          await refresh();
        } catch (e) { toast(e.message, true); }
        finally { if (ev.target.isConnected) ev.target.disabled = false; }
      }, text: 'Выдать' }), tokenOut);
    const pass = el('div', { class: 'card' }, el('h2', { text: 'Смена пароля' }),
      el('label', {}, 'Старый пароль', el('input', { id: 'pwOld', type: 'password' })),
      el('label', {}, 'Новый пароль (от 10 символов)', el('input', { id: 'pwNew', type: 'password' })),
      el('button', { class: 'btn small', onclick: async () => {
        try { await POST('/api/password', { old: $('#pwOld').value, new: $('#pwNew').value }); toast('Пароль изменён'); }
        catch (e) { toast(e.message, true); }
      }, text: 'Сменить' }));
    return el('div', { class: 'grid' },
      el('div', {}, el('h1', { text: 'Команда' }), el('div', { class: 'muted', text: 'Настройки, агенты и журнал действий' })),
      el('div', { class: 'grid g2' }, form, pass),
      el('div', { class: 'grid g2' }, issue,
        el('div', { class: 'card' }, el('h2', { text: 'Агенты' }), agentRows)),
      el('div', { class: 'grid g2' },
        el('div', { class: 'card' }, el('h2', { text: 'Журнал' }), feed(activity))));
  }

  // ------------------------------------------------------------ события входа
  $('#loginForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const f = ev.target;
    $('#loginError').textContent = '';
    try {
      const r = await api('POST', '/api/login', { name: f.name.value, password: f.password.value });
      S.csrf = r.csrf;
      f.password.value = '';
      await start();
    } catch (e) {
      $('#loginError').textContent = e.message;
    }
  });
  $('#logout').addEventListener('click', async () => {
    try { await api('POST', '/api/logout', {}); } catch (_) { /* уже вышли */ }
    S.issuedToken = null;
    showLogin();
  });
  start();
})();
