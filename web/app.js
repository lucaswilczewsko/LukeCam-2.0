/* LukeCam 2.0 web portal.
 * Security notes: all dynamic content is inserted with textContent / DOM APIs (never innerHTML),
 * every state-changing request carries the per-session CSRF token, and the page is served with a
 * strict Content-Security-Policy (no inline script/style). */
'use strict';
(() => {
  const app = document.getElementById('app');
  const S = { me: null, csrf: '', status: null, cleanup: [], setup: null };

  /* ------------------------------------------------------------ DOM helpers */
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'style') Object.assign(el.style, v);
      else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
      else if (k in el && typeof v !== 'string') el[k] = v;
      else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v;
      else el.setAttribute(k, v === true ? '' : v);
    }
    add(el, kids);
    return el;
  }
  function add(el, kids) {
    for (const k of kids.flat(Infinity)) {
      if (k === null || k === undefined || k === false) continue;
      el.appendChild(k instanceof Node ? k : document.createTextNode(String(k)));
    }
    return el;
  }
  const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };
  const ICONS = {
    live: 'M15 10l4.55-2.28A1 1 0 0121 8.62v6.76a1 1 0 01-1.45.9L15 14M5 18h8a2 2 0 002-2V8a2 2 0 00-2-2H5a2 2 0 00-2 2v8a2 2 0 002 2z',
    events: 'M15 17h5l-1.4-1.4A2 2 0 0118 14.2V11a6 6 0 00-4-5.66V5a2 2 0 10-4 0v.34A6 6 0 006 11v3.2c0 .53-.21 1.04-.59 1.41L4 17h5m6 0v1a3 3 0 11-6 0v-1m6 0H9',
    play: 'M14.75 12l-6.5 4V8l6.5 4zM21 12a9 9 0 11-18 0 9 9 0 0118 0z',
    settings: 'M10.3 4.3c.4-1.7 2.9-1.7 3.4 0a1.7 1.7 0 002.6 1.1c1.5-.9 3.3.8 2.4 2.4a1.7 1.7 0 001 2.5c1.8.4 1.8 2.9 0 3.4a1.7 1.7 0 00-1 2.6c.9 1.5-.9 3.3-2.4 2.4a1.7 1.7 0 00-2.6 1c-.4 1.8-2.9 1.8-3.4 0a1.7 1.7 0 00-2.5-1c-1.6.9-3.3-.9-2.4-2.4a1.7 1.7 0 00-1.1-2.6c-1.7-.4-1.7-2.9 0-3.4a1.7 1.7 0 001.1-2.5c-.9-1.6.8-3.3 2.4-2.4 1 .6 2.3.1 2.5-1.1zM15 12a3 3 0 11-6 0 3 3 0 016 0z',
    user: 'M16 7a4 4 0 11-8 0 4 4 0 018 0zM12 14a7 7 0 00-7 7h14a7 7 0 00-7-7z',
    camera: 'M3 9a2 2 0 012-2h.93a2 2 0 001.66-.9l.82-1.2A2 2 0 0110.07 4h3.86a2 2 0 011.66.9l.82 1.2a2 2 0 001.66.9H19a2 2 0 012 2v9a2 2 0 01-2 2H5a2 2 0 01-2-2V9zM15 13a3 3 0 11-6 0 3 3 0 016 0z',
    rec: 'M12 21a9 9 0 100-18 9 9 0 000 18zM12 15a3 3 0 100-6 3 3 0 000 6z',
    eyeoff: 'M13.9 18.8A10 10 0 012.5 12a10 10 0 014.2-5.3M9.9 4.2A10 10 0 0121.5 12a10 10 0 01-2.4 3.7M3 3l18 18M9.9 9.9a3 3 0 004.2 4.2',
    full: 'M4 8V4h4M20 8V4h-4M4 16v4h4M20 16v4h-4',
    download: 'M4 16v2a2 2 0 002 2h12a2 2 0 002-2v-2M7 10l5 5 5-5M12 15V3',
    save: 'M5 3h11l3 3v13a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2zM8 3v5h8M8 21v-7h8v7',
    trash: 'M19 7l-.87 12.14A2 2 0 0116.14 21H7.86a2 2 0 01-2-1.86L5 7m5 4v6m4-6v6M15 7V4a1 1 0 00-1-1h-4a1 1 0 00-1 1v3M4 7h16',
    logout: 'M17 16l4-4-4-4M21 12H9M13 16v1a3 3 0 01-3 3H6a3 3 0 01-3-3V7a3 3 0 013-3h4a3 3 0 013 3v1',
    shield: 'M9 12l2 2 4-4M12 3l7 3v6c0 4.5-3 8.3-7 9-4-.7-7-4.5-7-9V6l7-3z',
    wifi: 'M5 12.55a11 11 0 0114 0M8.53 16.11a6 6 0 016.95 0M12 20h.01M2 8.82a15 15 0 0120 0',
    stop: 'M6 6h12v12H6z',
  };
  function icon(name) {
    const ns = 'http://www.w3.org/2000/svg';
    const s = document.createElementNS(ns, 'svg');
    s.setAttribute('viewBox', '0 0 24 24'); s.setAttribute('fill', 'none'); s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '1.8'); s.setAttribute('stroke-linecap', 'round'); s.setAttribute('stroke-linejoin', 'round');
    const p = document.createElementNS(ns, 'path'); p.setAttribute('d', ICONS[name] || ''); s.appendChild(p);
    return s;
  }
  function toast(msg, bad) {
    const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
    document.getElementById('toasts').appendChild(t);
    setTimeout(() => t.remove(), bad ? 6000 : 3500);
  }
  function modal(content, wide) {
    const bg = h('div', { class: 'modal-bg' });
    const box = h('div', { class: 'modal' + (wide ? ' wide' : '') }, content);
    bg.appendChild(box);
    const close = () => { bg.remove(); document.removeEventListener('keydown', esc); };
    const esc = (e) => { if (e.key === 'Escape') close(); };
    bg.addEventListener('click', (e) => { if (e.target === bg) close(); });
    document.addEventListener('keydown', esc);
    document.body.appendChild(bg);
    return close;
  }
  function askPassword(title, text, danger) {
    return new Promise((res) => {
      const pw = h('input', { type: 'password', autocomplete: 'current-password', placeholder: 'Your current password' });
      let done = false;
      const finish = (v) => { if (!done) { done = true; close(); res(v); } };
      const close = modal([
        h('h2', null, title), h('p', { class: 'mute' }, text),
        h('label', { class: 'f' }, h('span', null, 'Confirm with your password'), pw),
        h('div', { class: 'row', style: { justifyContent: 'flex-end' } },
          h('button', { class: 'btn ghost', onclick: () => finish(null) }, 'Cancel'),
          h('button', { class: 'btn ' + (danger ? 'danger' : 'pri'), onclick: () => finish(pw.value) }, 'Confirm')),
      ]);
      pw.addEventListener('keydown', (e) => { if (e.key === 'Enter') finish(pw.value); });
      setTimeout(() => pw.focus(), 50);
    });
  }

  /* -------------------------------------------------------------- API */
  async function api(method, url, body, opt = {}) {
    const o = { method, credentials: 'same-origin', headers: {}, cache: 'no-store' };
    if (method !== 'GET') o.headers['X-CSRF-Token'] = S.csrf;
    if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
    const r = await fetch(url, o);
    let j = null;
    try { j = await r.json(); } catch (_) { /* empty */ }
    if (r.status === 401 && !opt.noRedirect) {
      S.me = null; S.csrf = '';
      if (!location.hash.startsWith('#/login')) location.hash = '#/login';
      throw new Error('Session expired, please sign in again');
    }
    if (!r.ok) throw new Error((j && j.error) || ('Request failed (' + r.status + ')'));
    return j;
  }
  const GET = (u, o) => api('GET', u, undefined, o);
  const POST = (u, b, o) => api('POST', u, b === undefined ? {} : b, o);
  const isAdmin = () => S.me && S.me.role === 'admin';

  /* -------------------------------------------------------------- format */
  const pad = (n) => String(n).padStart(2, '0');
  const dayLabel = (d) => d === '19700101' ? 'Unknown date (clock not set)' :
    new Date(+d.slice(0, 4), +d.slice(4, 6) - 1, +d.slice(6, 8)).toLocaleDateString(undefined, { weekday: 'short', year: 'numeric', month: 'short', day: 'numeric' });
  const fmtTs = (ts) => ts < 1704067200 ? '—' : new Date(ts * 1000).toLocaleString();
  const fmtTime = (ts) => ts < 1704067200 ? '—' : new Date(ts * 1000).toLocaleTimeString();
  const fmtDur = (s) => { s = Math.round(s || 0); return s >= 3600 ? Math.floor(s / 3600) + 'h ' + pad(Math.floor(s % 3600 / 60)) + 'm' : s >= 60 ? Math.floor(s / 60) + 'm ' + pad(s % 60) + 's' : s + 's'; };
  const fmtBytes = (b) => b > 1 << 30 ? (b / (1 << 30)).toFixed(1) + ' GB' : b > 1 << 20 ? (b / (1 << 20)).toFixed(1) + ' MB' : Math.round(b / 1024) + ' KB';
  const fmtMB = (mb) => mb >= 1024 ? (mb / 1024).toFixed(1) + ' GB' : mb + ' MB';
  const uptime = (s) => { const d = Math.floor(s / 86400), hh = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60); return (d ? d + 'd ' : '') + hh + 'h ' + m + 'm'; };
  const qs = (o) => Object.entries(o).map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
  const todayStr = () => { const d = new Date(); return d.getFullYear() + pad(d.getMonth() + 1) + pad(d.getDate()); };

  const FRAMES = [[6, 'QVGA 320×240'], [8, 'CIF 400×296'], [10, 'VGA 640×480'], [11, 'SVGA 800×600'], [12, 'XGA 1024×768'], [13, 'HD 1280×720'], [14, 'SXGA 1280×1024'], [15, 'UXGA 1600×1200']];
  const TZ = [
    ['Europe/London', 'London, Dublin', 'GMT0BST,M3.5.0/1,M10.5.0'], ['Europe/Lisbon', 'Lisbon', 'WET0WEST,M3.5.0/1,M10.5.0'],
    ['Europe/Warsaw', 'Warsaw, Berlin, Paris, Rome, Madrid', 'CET-1CEST,M3.5.0,M10.5.0/3'],
    ['Europe/Helsinki', 'Helsinki, Kyiv, Athens, Bucharest', 'EET-2EEST,M3.5.0/3,M10.5.0/4'], ['Europe/Istanbul', 'Istanbul', '<+03>-3'],
    ['Europe/Moscow', 'Moscow', 'MSK-3'], ['Asia/Dubai', 'Dubai', '<+04>-4'], ['Asia/Kolkata', 'India', 'IST-5:30'],
    ['Asia/Singapore', 'Singapore', '<+08>-8'], ['Asia/Shanghai', 'China', 'CST-8'], ['Asia/Tokyo', 'Tokyo', 'JST-9'], ['Asia/Seoul', 'Seoul', 'KST-9'],
    ['Australia/Perth', 'Perth', 'AWST-8'], ['Australia/Brisbane', 'Brisbane', 'AEST-10'], ['Australia/Sydney', 'Sydney, Melbourne', 'AEST-10AEDT,M10.1.0,M4.1.0/3'],
    ['Pacific/Auckland', 'Auckland', 'NZST-12NZDT,M9.5.0,M4.1.0/3'], ['America/Sao_Paulo', 'São Paulo', '<-03>3'],
    ['America/New_York', 'New York, Toronto (Eastern)', 'EST5EDT,M3.2.0,M11.1.0'], ['America/Chicago', 'Chicago (Central)', 'CST6CDT,M3.2.0,M11.1.0'],
    ['America/Denver', 'Denver (Mountain)', 'MST7MDT,M3.2.0,M11.1.0'], ['America/Phoenix', 'Phoenix', 'MST7'],
    ['America/Los_Angeles', 'Los Angeles (Pacific)', 'PST8PDT,M3.2.0,M11.1.0'], ['America/Anchorage', 'Anchorage', 'AKST9AKDT,M3.2.0,M11.1.0'],
    ['Pacific/Honolulu', 'Honolulu', 'HST10'], ['UTC', 'UTC', 'UTC0'],
  ];
  const browserTz = () => {
    try { const n = Intl.DateTimeFormat().resolvedOptions().timeZone; const m = TZ.find((t) => t[0] === n); if (m) return m[2]; } catch (_) { /* */ }
    return 'CET-1CEST,M3.5.0,M10.5.0/3';
  };

  /* ----------------------------------------------------------- password */
  function pwScore(p) {
    let s = 0;
    if (p.length >= 10) s++; if (p.length >= 14) s++;
    if (/[a-z]/.test(p) && /[A-Z]/.test(p)) s++; if (/\d/.test(p)) s++; if (/[^A-Za-z0-9]/.test(p)) s++;
    return Math.min(s, 5);
  }
  function pwField(label, autocomplete) {
    const inp = h('input', { type: 'password', autocomplete: autocomplete || 'new-password' });
    const bar = h('i', { style: { width: '0%' } });
    const hint = h('small', { class: 'mute' }, 'At least 10 characters, mixing 3 of: lowercase, uppercase, digits, symbols.');
    inp.addEventListener('input', () => {
      const sc = pwScore(inp.value);
      bar.style.width = (sc * 20) + '%';
      bar.style.background = sc < 3 ? 'var(--red)' : sc < 4 ? 'var(--amber)' : 'var(--green)';
    });
    return { input: inp, el: h('label', { class: 'f' }, h('span', null, label), inp, h('div', { class: 'meter' }, bar), hint) };
  }

  /* ------------------------------------------------------------- router */
  function runCleanup() { while (S.cleanup.length) { try { S.cleanup.pop()(); } catch (_) { /* */ } } }
  function every(ms, fn) { fn(); const t = setInterval(fn, ms); S.cleanup.push(() => clearInterval(t)); }

  async function route() {
    runCleanup();
    const hash = location.hash || '#/live';
    const [, page, sub] = hash.split('/');
    if (S.setup === null) {
      try { const st = await GET('/api/setup/state', { noRedirect: true }); S.setup = st.setup_required; S.name = st.name; }
      catch (e) { return renderFatal(e.message); }
    }
    if (S.setup) return renderSetup();
    if (!S.me) {
      try { const me = await GET('/api/auth/me', { noRedirect: true }); S.me = me; S.csrf = me.csrf; }
      catch (_) { S.me = null; }
    }
    if (!S.me) return renderLogin();
    if (S.me.must_change) return renderForcedPassword();
    if (page === 'login' || page === 'setup') { location.hash = '#/live'; return; }
    const pages = { live: pgLive, events: pgEvents, playback: pgPlayback, settings: pgSettings, account: pgAccount };
    const fn = pages[page] || pgLive;
    if (page === 'settings' && !isAdmin()) { location.hash = '#/account'; return; }
    renderShell(page || 'live', fn, sub);
  }
  window.addEventListener('hashchange', route);

  function renderFatal(msg) {
    clear(app).className = '';
    add(app, [h('div', { class: 'auth' }, h('div', { class: 'card' }, h('h2', null, 'Camera unreachable'), h('p', { class: 'mute' }, msg),
      h('button', { class: 'btn pri', onclick: () => location.reload() }, 'Retry')))]);
  }

  function brand() {
    return h('div', { class: 'brand' }, h('div', { class: 'logo-mark' }), h('div', null, 'LukeCam', h('small', null, S.name || 'Security camera')));
  }

  function renderShell(page, fn, sub) {
    clear(app).className = '';
    const nav = [['live', 'Live', 'live'], ['events', 'Events', 'events'], ['playback', 'Playback', 'play']];
    if (isAdmin()) nav.push(['settings', 'Settings', 'settings']);
    nav.push(['account', 'Account', 'user']);
    const main = h('main', { class: 'main' });
    add(app, [h('div', { class: 'shell' },
      h('aside', { class: 'side' }, brand(),
        h('nav', { class: 'nav' }, nav.map(([id, label, ic]) => h('a', { href: '#/' + id, class: page === id ? 'on' : '' }, icon(ic), label))),
        h('div', { class: 'grow' }),
        h('div', { class: 'userbox' }, 'Signed in as ', h('b', null, S.me.user), ' (' + S.me.role + ')')),
      main)]);
    Promise.resolve(fn(main, sub)).catch((e) => toast(e.message, true));
  }

  /* -------------------------------------------------------------- setup */
  function renderSetup() {
    clear(app).className = '';
    const card = h('div', { class: 'card' });
    add(app, [h('div', { class: 'auth' }, card)]);
    let step = 1;
    const data = { name: S.name || 'LukeCam', user: 'admin', tz: browserTz() };
    const steps = () => h('div', { class: 'steps' }, [1, 2, 3, 4].map((i) => h('i', { class: i <= step ? 'on' : '' })));
    const draw = () => {
      clear(card);
      add(card, [brand(), steps()]);
      if (step === 1) {
        add(card, [h('h1', null, 'Welcome'),
          h('p', { class: 'mute' }, 'Let’s secure your new camera. You’ll create an administrator account and connect the camera to your Wi-Fi.'),
          h('div', { class: 'notice info' }, 'Your browser shows a certificate warning because the camera generated its own encryption certificate. ' +
            'The connection is still encrypted. To verify it, compare the certificate fingerprint in your browser with the one printed on the camera’s serial console.'),
          h('button', { class: 'btn pri', onclick: () => { step = 2; draw(); } }, 'Get started')]);
      } else if (step === 2) {
        const name = h('input', { type: 'text', value: data.name, maxlength: 32 });
        const user = h('input', { type: 'text', value: data.user, autocomplete: 'username', maxlength: 23 });
        const p1 = pwField('Password'); const p2 = h('input', { type: 'password', autocomplete: 'new-password' });
        const tz = h('select', null, TZ.map((t) => h('option', { value: t[2], selected: t[2] === data.tz }, t[1])));
        const err = h('div', { class: 'err' });
        const btn = h('button', { class: 'btn pri' }, 'Create administrator');
        btn.onclick = async () => {
          err.textContent = '';
          if (p1.input.value !== p2.value) { err.textContent = 'Passwords do not match'; return; }
          btn.disabled = true;
          try {
            await POST('/api/setup', { user: user.value.trim(), pass: p1.input.value, name: name.value.trim(), tz: tz.value, epoch: Math.floor(Date.now() / 1000) }, { noRedirect: true });
            const me = await POST('/api/auth/login', { user: user.value.trim(), pass: p1.input.value }, { noRedirect: true });
            S.me = me; S.csrf = me.csrf; S.name = name.value.trim();
            step = 3; draw();
          } catch (e) { err.textContent = e.message; btn.disabled = false; }
        };
        add(card, [h('h1', null, 'Administrator account'),
          h('label', { class: 'f' }, h('span', null, 'Camera name'), name),
          h('label', { class: 'f' }, h('span', null, 'Username'), user), p1.el,
          h('label', { class: 'f' }, h('span', null, 'Repeat password'), p2),
          h('label', { class: 'f' }, h('span', null, 'Time zone'), tz), err, btn]);
      } else if (step === 3) {
        const list = h('div', { class: 'netlist' }, h('div', { class: 'net mute' }, 'Scanning…'));
        const ssid = h('input', { type: 'text', maxlength: 32, placeholder: 'Network name (SSID)' });
        const pass = h('input', { type: 'password', maxlength: 64, autocomplete: 'off', placeholder: 'Wi-Fi password' });
        const err = h('div', { class: 'err' });
        const scan = async () => {
          clear(list).appendChild(h('div', { class: 'net mute' }, 'Scanning…'));
          try {
            const nets = await GET('/api/wifi/scan');
            clear(list);
            if (!nets.length) list.appendChild(h('div', { class: 'net mute' }, 'No networks found'));
            nets.sort((a, b) => b.rssi - a.rssi).forEach((n) => list.appendChild(h('div', {
              class: 'net', onclick: (e) => { ssid.value = n.ssid; list.querySelectorAll('.net').forEach((x) => x.classList.remove('on')); e.currentTarget.classList.add('on'); pass.focus(); },
            }, h('span', null, n.ssid), h('span', { class: 'mute small' }, n.auth + ' · ' + n.rssi + ' dBm'))));
          } catch (e) { clear(list).appendChild(h('div', { class: 'net mute' }, e.message)); }
        };
        const btn = h('button', { class: 'btn pri' }, 'Connect');
        btn.onclick = async () => {
          err.textContent = ''; btn.disabled = true;
          try { await POST('/api/wifi/connect', { ssid: ssid.value, pass: pass.value }); data.wifi = ssid.value; step = 4; draw(); }
          catch (e) { err.textContent = e.message; btn.disabled = false; }
        };
        add(card, [h('h1', null, 'Connect to Wi-Fi'), h('p', { class: 'mute' }, 'Choose the network the camera should join (2.4 GHz).'),
          list, h('div', { class: 'row' }, h('button', { class: 'btn sm ghost', onclick: scan }, 'Rescan')),
          h('label', { class: 'f' }, h('span', null, 'Network'), ssid), h('label', { class: 'f' }, h('span', null, 'Password'), pass), err,
          h('div', { class: 'row between' }, h('button', { class: 'btn ghost', onclick: () => { step = 4; draw(); } }, 'Skip for now'), btn)]);
        scan();
      } else {
        add(card, [h('h1', null, 'All set'),
          data.wifi ? h('p', null, 'The camera is joining ', h('b', null, data.wifi), '. Reconnect this device to that network and open:') :
            h('p', null, 'The camera stays in setup-hotspot mode until you configure Wi-Fi in Settings → Network.'),
          data.wifi ? h('p', { class: 'mono' }, 'https://lukecam-xxxx.local  (see Settings → Network for the exact address)') : null,
          h('div', { class: 'notice info' }, 'The setup hotspot switches off automatically once the camera is connected to your network.'),
          h('button', { class: 'btn pri', onclick: () => { S.setup = false; location.hash = '#/live'; route(); } }, 'Open live view')]);
      }
    };
    draw();
  }

  /* -------------------------------------------------------------- login */
  function renderLogin() {
    clear(app).className = '';
    const user = h('input', { type: 'text', autocomplete: 'username', maxlength: 23 });
    const pass = h('input', { type: 'password', autocomplete: 'current-password', maxlength: 64 });
    const err = h('div', { class: 'err' });
    const btn = h('button', { class: 'btn pri', type: 'submit' }, 'Sign in');
    const form = h('form', {
      onsubmit: async (e) => {
        e.preventDefault(); err.textContent = ''; btn.disabled = true;
        try {
          const me = await POST('/api/auth/login', { user: user.value.trim(), pass: pass.value }, { noRedirect: true });
          S.me = me; S.csrf = me.csrf; pass.value = '';
          if (location.hash.startsWith('#/login')) location.hash = '#/live'; else route();
        } catch (ex) { err.textContent = ex.message; btn.disabled = false; pass.select(); }
      },
    }, h('label', { class: 'f' }, h('span', null, 'Username'), user), h('label', { class: 'f' }, h('span', null, 'Password'), pass), err, btn);
    add(app, [h('div', { class: 'auth' }, h('div', { class: 'card' }, brand(), h('h1', null, 'Sign in'), form,
      h('p', { class: 'mute small' }, 'Forgot the password? Hold the camera’s BOOT button for 10 seconds to factory-reset it.')))]);
    setTimeout(() => user.focus(), 50);
  }

  function renderForcedPassword() {
    clear(app).className = '';
    const card = h('div', { class: 'card' });
    add(app, [h('div', { class: 'auth' }, card)]);
    add(card, [brand(), h('h1', null, 'Choose a new password'), h('p', { class: 'mute' }, 'An administrator created this account with a temporary password. Please set your own.'),
      passwordForm(async () => { S.me.must_change = false; location.hash = '#/live'; route(); })]);
  }

  function passwordForm(onDone) {
    const old = h('input', { type: 'password', autocomplete: 'current-password' });
    const p1 = pwField('New password'); const p2 = h('input', { type: 'password', autocomplete: 'new-password' });
    const err = h('div', { class: 'err' });
    const btn = h('button', { class: 'btn pri' }, 'Change password');
    btn.onclick = async () => {
      err.textContent = '';
      if (p1.input.value !== p2.value) { err.textContent = 'Passwords do not match'; return; }
      btn.disabled = true;
      try { await POST('/api/auth/password', { old: old.value, new: p1.input.value }); toast('Password changed. Other sessions were signed out.'); old.value = p1.input.value = p2.value = ''; onDone && onDone(); }
      catch (e) { err.textContent = e.message; }
      btn.disabled = false;
    };
    return h('div', null, h('label', { class: 'f' }, h('span', null, 'Current password'), old), p1.el,
      h('label', { class: 'f' }, h('span', null, 'Repeat new password'), p2), err, btn);
  }

  /* ---------------------------------------------------------- live view */
  async function pgLive(main) {
    const img = h('img', { alt: 'Live video' });
    const msg = h('div', { class: 'msg hidden' });
    const ov = h('div', { class: 'ov' });
    const clock = h('div', { class: 'clock' }, '');
    const video = h('div', { class: 'video' }, img, msg, ov, clock);
    let streaming = false, retry = null, devOffset = 0;
    const showMsg = (ic, text) => { clear(msg).classList.remove('hidden'); add(msg, [h('div', null, icon(ic), h('p', null, text))]); img.classList.add('hidden'); };
    const start = () => {
      if (S.status && S.status.privacy) { showMsg('eyeoff', 'Privacy mode is on. The camera is not capturing video.'); return; }
      msg.classList.add('hidden'); img.classList.remove('hidden');
      streaming = true; img.src = '/api/stream?t=' + Date.now();
    };
    const stop = () => { streaming = false; img.removeAttribute('src'); img.src = ''; clearTimeout(retry); };
    img.onerror = () => { if (!streaming) return; streaming = false; showMsg('live', 'Video stream interrupted — reconnecting…'); retry = setTimeout(start, 3000); };
    S.cleanup.push(stop);
    const vis = () => { if (document.hidden) stop(); else start(); };
    document.addEventListener('visibilitychange', vis);
    S.cleanup.push(() => document.removeEventListener('visibilitychange', vis));

    const btnRec = h('button', { class: 'btn' }, icon('rec'), 'Record');
    const btnPriv = h('button', { class: 'btn' }, icon('eyeoff'), 'Privacy');
    const resSel = h('select', { style: { width: 'auto' } }, FRAMES.map(([v, l]) => h('option', { value: v }, l)));
    const controls = h('div', { class: 'controls' },
      h('a', { class: 'btn', href: '/api/snapshot?dl=1', download: '' }, icon('camera'), 'Snapshot'),
      h('button', { class: 'btn', onclick: async () => { try { await POST('/api/snapshot/save'); toast('Snapshot saved to memory card'); } catch (e) { toast(e.message, true); } } }, icon('save'), 'Save to card'),
      btnRec, isAdmin() ? btnPriv : null,
      h('button', { class: 'btn', onclick: () => (video.requestFullscreen ? video.requestFullscreen() : null) }, icon('full'), 'Fullscreen'),
      isAdmin() ? resSel : null);
    btnRec.onclick = async () => {
      const on = !(S.status && S.status.rec.manual);
      try { await POST('/api/rec/manual', { on }); toast(on ? 'Manual recording started' : 'Manual recording stopped'); refresh(); } catch (e) { toast(e.message, true); }
    };
    btnPriv.onclick = async () => {
      const on = !(S.status && S.status.privacy);
      try { await POST('/api/privacy', { on }); S.status.privacy = on; toast(on ? 'Privacy mode on' : 'Privacy mode off'); stop(); setTimeout(start, on ? 0 : 800); refresh(); } catch (e) { toast(e.message, true); }
    };
    resSel.onchange = async () => {
      try { await POST('/api/config', { framesize: +resSel.value }); toast('Resolution changed'); } catch (e) { toast(e.message, true); }
    };

    const info = h('dl', { class: 'kv' });
    const evl = h('div', { class: 'evlist' });
    add(main, [h('div', { class: 'topbar' }, h('h1', null, S.name || 'Live view'), h('div', { class: 'row', id: 'livepills' })),
      h('div', { class: 'live' },
        h('div', null, video, controls),
        h('div', null, h('div', { class: 'card' }, h('h3', null, 'Status'), info),
          h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h3', null, 'Recent events'), h('a', { href: '#/events', class: 'small' }, 'All events')), evl)))]);

    let firstCfg = true;
    async function refresh() {
      let st;
      try { st = await GET('/api/status'); } catch (e) { return; }
      const wasPriv = S.status && S.status.privacy;
      S.status = st; S.name = st.name;
      devOffset = st.time_valid ? st.time * 1000 - Date.now() : null;
      if (wasPriv && !st.privacy && !streaming) start();
      if (!wasPriv && st.privacy && streaming) { stop(); showMsg('eyeoff', 'Privacy mode is on. The camera is not capturing video.'); }
      clear(ov);
      add(ov, [st.privacy ? h('span', { class: 'pill amber' }, icon('eyeoff'), 'PRIVACY') : h('span', { class: 'pill green' }, h('i', { class: 'dot' }), 'LIVE'),
        st.rec.recording ? h('span', { class: 'pill red' }, h('i', { class: 'dot' }), 'REC') : null,
        st.motion.active ? h('span', { class: 'pill amber' }, 'MOTION') : null]);
      btnRec.classList.toggle('pri', !!st.rec.manual);
      btnRec.lastChild.textContent = st.rec.manual ? 'Stop recording' : 'Record';
      btnPriv.classList.toggle('pri', !!st.privacy);
      if (firstCfg && isAdmin()) { firstCfg = false; try { const c = await GET('/api/config'); resSel.value = c.framesize; } catch (_) { /* */ } }
      const recMode = ['Off', 'Continuous', 'Motion'][st.rec_mode] || '?';
      clear(info);
      const kv = (k, v) => [h('dt', null, k), h('dd', null, v)];
      add(info, [
        kv('Camera', st.camera.ready ? (st.camera.sensor + ' · ' + (st.camera.width || '?') + '×' + (st.camera.height || '?') + ' · ' + st.camera.fps + ' fps') : 'not detected'),
        kv('Recording', recMode + (st.rec.recording ? ' · recording now' : '') + (st.rec.storage_full ? ' · CARD FULL' : '')),
        kv('Detection', st.motion_en ? ('on · activity ' + st.motion.level + '%') : 'off'),
        kv('Memory card', st.storage.ready ? (fmtMB(st.storage.free_mb) + ' free of ' + fmtMB(st.storage.total_mb)) : 'not inserted'),
        kv('Uptime', uptime(st.uptime)), kv('Firmware', st.fw)]);
      if (!st.time_valid && isAdmin()) {
        try { await POST('/api/time', { epoch: Math.floor(Date.now() / 1000) }); toast('Camera clock set from your browser'); } catch (_) { /* */ }
      }
    }
    async function loadEvents() {
      try {
        const evs = await GET('/api/events?limit=15');
        clear(evl);
        if (!evs.length) evl.appendChild(h('p', { class: 'mute small' }, 'No events since the camera started.'));
        evs.forEach((e) => evl.appendChild(evRow(e)));
      } catch (_) { /* */ }
    }
    every(2000, refresh);
    every(15000, loadEvents);
    every(1000, () => { clock.textContent = devOffset === null ? 'clock not set' : new Date(Date.now() + devOffset).toLocaleString(); });
    setTimeout(start, 200);
  }

  function snapUrl(e) { return '/api/events/snap?' + qs({ day: e.day, f: e.snap }); }
  function evRow(e) {
    return h('div', { class: 'ev', onclick: () => showEvent(e) },
      e.snap ? h('img', { src: snapUrl(e), loading: 'lazy', alt: '' }) : h('div', { class: 'ph' }),
      h('div', { class: 't' }, h('b', null, e.type === 'motion' ? 'Motion detected' : e.type === 'snapshot' ? 'Snapshot' : (e.text || e.type)),
        h('span', { class: 'mute small' }, fmtTs(e.ts) + (e.dur ? ' · ' + fmtDur(e.dur) : ''))));
  }
  function showEvent(e) {
    const close = modal([h('div', { class: 'row between' }, h('h2', null, e.type === 'motion' ? 'Motion detected' : 'Snapshot'),
      h('button', { class: 'btn ghost sm', onclick: () => close() }, 'Close')),
    e.snap ? h('img', { src: snapUrl(e), alt: 'Event image' }) : h('p', { class: 'mute' }, 'No image stored for this event.'),
    h('p', { class: 'mute' }, fmtTs(e.ts) + (e.dur ? ' · lasted ' + fmtDur(e.dur) : '') + (e.level ? ' · activity ' + e.level + '%' : '') + (e.text ? ' · ' + e.text : '')),
    h('div', { class: 'row' },
      e.snap ? h('a', { class: 'btn', href: snapUrl(e), download: 'lukecam_' + e.day + '_' + e.snap }, icon('download'), 'Download image') : null,
      h('a', { class: 'btn pri', href: '#/playback/' + e.day + '-' + e.ts, onclick: () => close() }, icon('play'), 'Open recording'))], true);
  }

  /* ------------------------------------------------------------- events */
  async function pgEvents(main) {
    const sel = h('select', { style: { width: 'auto' } });
    const filt = h('select', { style: { width: 'auto' } }, h('option', { value: '' }, 'All types'), h('option', { value: 'motion' }, 'Motion'), h('option', { value: 'snapshot' }, 'Snapshots'));
    const grid = h('div', { class: 'thumbs' });
    add(main, [h('div', { class: 'topbar' }, h('h1', null, 'Events'), h('div', { class: 'row' }, sel, filt)), grid]);
    let days = [];
    try { days = await GET('/api/events/days'); } catch (e) { toast(e.message, true); }
    add(sel, [h('option', { value: '' }, 'Since last restart'), days.map((d) => h('option', { value: d }, dayLabel(d)))]);
    if (days.includes(todayStr())) sel.value = todayStr();
    const load = async () => {
      clear(grid).appendChild(h('p', { class: 'mute' }, 'Loading…'));
      try {
        let evs = await GET('/api/events?' + (sel.value ? qs({ day: sel.value, limit: 500 }) : 'limit=50'));
        if (filt.value) evs = evs.filter((e) => e.type === filt.value);
        clear(grid);
        if (!evs.length) grid.appendChild(h('p', { class: 'mute' }, 'No events.'));
        evs.forEach((e) => grid.appendChild(h('div', { class: 'thumb', onclick: () => showEvent(e) },
          e.snap ? h('img', { src: snapUrl(e), loading: 'lazy', alt: '' }) : h('div', { class: 'ph' }),
          h('div', null, h('b', null, e.type === 'motion' ? 'Motion' : 'Snapshot'), h('span', { class: 'mute' }, fmtTime(e.ts) + (e.dur ? ' · ' + fmtDur(e.dur) : ''))))));
      } catch (e) { clear(grid).appendChild(h('p', { class: 'err' }, e.message)); }
    };
    sel.onchange = load; filt.onchange = load;
    load();
  }

  /* ----------------------------------------------------------- playback */
  async function pgPlayback(main, sub) {
    const sel = h('select', { style: { width: 'auto' } });
    const tl = h('div', { class: 'timeline' });
    const tbody = h('tbody');
    const player = h('img', { alt: 'Playback' });
    const pmsg = h('div', { class: 'msg' }, h('div', null, icon('play'), h('p', null, 'Select a recording to play')));
    const pvideo = h('div', { class: 'video' }, player, pmsg);
    const ptitle = h('h3', null, 'Player');
    let speed = 1, cur = null;
    const speedSeg = h('div', { class: 'seg' }, [1, 2, 4, 8].map((s) => h('button', { class: s === 1 ? 'on' : '', onclick: (e) => { speed = s; speedSeg.querySelectorAll('button').forEach((b) => b.classList.remove('on')); e.currentTarget.classList.add('on'); if (cur) play(cur.clip, cur.t); } }, s + '×')));
    const stopBtn = h('button', { class: 'btn', onclick: () => stopPlay() }, icon('stop'), 'Stop');
    const dlBtn = h('a', { class: 'btn hidden', download: '' }, icon('download'), 'Download');
    const stopPlay = () => { player.removeAttribute('src'); player.src = ''; pmsg.classList.remove('hidden'); cur = null; };
    S.cleanup.push(stopPlay);
    function play(clip, t) {
      cur = { clip, t: t || 0 };
      pmsg.classList.add('hidden');
      player.src = '/api/rec/play?' + qs({ day: sel.value, f: clip.file, t: Math.floor(t || 0), speed });
      ptitle.textContent = clip.time + ' · ' + fmtDur(clip.dur) + ' · ' + typeName(clip.type);
      dlBtn.href = '/api/rec/download?' + qs({ day: sel.value, f: clip.file });
      dlBtn.classList.remove('hidden');
      tbody.querySelectorAll('tr').forEach((r) => r.classList.toggle('sel', r.dataset.f === clip.file));
    }
    const typeName = (t) => ({ M: 'Motion', C: 'Continuous', R: 'Manual' }[t] || t);
    add(main, [h('div', { class: 'topbar' }, h('h1', null, 'Playback'), sel),
      h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h3', null, 'Timeline'),
        h('div', { class: 'row small mute' }, h('span', { class: 'pill' }, 'Motion'), h('span', { class: 'pill' }, 'Continuous'), h('span', { class: 'pill' }, 'Manual'))), tl),
      h('div', { class: 'grid g2', style: { marginTop: '16px' } },
        h('div', null, h('div', { class: 'card' }, ptitle, pvideo, h('div', { class: 'controls' }, speedSeg, stopBtn, dlBtn))),
        h('div', { class: 'card' }, h('h3', null, 'Recordings'), h('div', { class: 'tblwrap' },
          h('table', null, h('thead', null, h('tr', null, h('th', null, 'Start'), h('th', null, 'Length'), h('th', null, 'Type'), h('th', null, 'Size'), h('th', null, ''))), tbody))))]);

    let days = [];
    try { days = await GET('/api/rec/days'); } catch (e) { toast(e.message, true); }
    if (!days.length) { sel.appendChild(h('option', { value: '' }, 'No recordings')); return; }
    days.forEach((d) => sel.appendChild(h('option', { value: d }, dayLabel(d))));
    let jumpTs = null;
    if (sub && /^\d{8}-\d+$/.test(sub)) { const [d, ts] = sub.split('-'); if (days.includes(d)) { sel.value = d; jumpTs = +ts; } }
    let clips = [];
    const secOf = (c) => +c.file.slice(0, 2) * 3600 + +c.file.slice(2, 4) * 60 + +c.file.slice(4, 6);
    const load = async () => {
      stopPlay(); clear(tbody); clear(tl);
      try { clips = await GET('/api/rec/list?' + qs({ day: sel.value })); } catch (e) { toast(e.message, true); return; }
      clips.sort((a, b) => a.file.localeCompare(b.file));
      clips.forEach((c) => {
        const s = secOf(c);
        tl.appendChild(h('div', { class: 'clip ' + c.type, title: c.time + ' ' + typeName(c.type), style: { left: (s / 864) + '%', width: Math.max(c.dur, 60) / 864 + '%' } }));
        tbody.appendChild(h('tr', { 'data-f': c.file },
          h('td', null, c.time), h('td', null, fmtDur(c.dur)), h('td', null, typeName(c.type)), h('td', null, fmtBytes(c.size)),
          h('td', { class: 'row', style: { justifyContent: 'flex-end' } },
            h('button', { class: 'btn sm', onclick: () => play(c, 0) }, 'Play'),
            h('a', { class: 'btn sm ghost', href: '/api/rec/download?' + qs({ day: sel.value, f: c.file }), download: '' }, icon('download')),
            isAdmin() ? h('button', { class: 'btn sm danger', onclick: () => del(c) }, icon('trash')) : null)));
      });
      add(tl, [h('div', { class: 'hrs' }, ['00', '03', '06', '09', '12', '15', '18', '21', '24'].map((x) => h('span', null, x)))]);
      if (sel.value === todayStr()) { const n = new Date(); tl.appendChild(h('div', { class: 'now', style: { left: ((n.getHours() * 3600 + n.getMinutes() * 60) / 864) + '%' } })); }
      if (!clips.length) tbody.appendChild(h('tr', null, h('td', { colspan: 5, class: 'mute' }, 'No recordings on this day')));
      if (jumpTs) { const d = new Date(jumpTs * 1000); seek(d.getHours() * 3600 + d.getMinutes() * 60 + d.getSeconds() - 3); jumpTs = null; }
    };
    const seek = (sec) => {
      let best = null;
      for (const c of clips) { const s = secOf(c); if (sec >= s && sec <= s + c.dur + 2) best = { c, t: sec - s }; }
      if (!best) { const after = clips.find((c) => secOf(c) >= sec); if (after) best = { c: after, t: 0 }; }
      if (best) play(best.c, Math.max(0, best.t)); else toast('No recording at that time');
    };
    tl.addEventListener('click', (e) => { const r = tl.getBoundingClientRect(); seek(Math.floor((e.clientX - r.left) / r.width * 86400)); });
    const del = async (c) => {
      if (!confirm('Delete recording ' + c.time + '? This cannot be undone.')) return;
      try { await POST('/api/rec/delete', { day: sel.value, file: c.file }); toast('Recording deleted'); load(); } catch (e) { toast(e.message, true); }
    };
    sel.onchange = load;
    load();
  }

  /* ----------------------------------------------------------- settings */
  const TABS = [['video', 'Video'], ['detection', 'Detection'], ['recording', 'Recording'], ['storage', 'Memory card'], ['network', 'Network'],
    ['notify', 'Notifications'], ['users', 'Users'], ['system', 'System'], ['security', 'Security log']];

  async function pgSettings(main, sub) {
    const tab = TABS.find((t) => t[0] === sub) ? sub : 'video';
    add(main, [h('div', { class: 'topbar' }, h('h1', null, 'Settings')),
      h('div', { class: 'tabs' }, TABS.map(([id, l]) => h('a', { href: '#/settings/' + id, class: id === tab ? 'on' : '' }, l)))]);
    const body = h('div');
    main.appendChild(body);
    const cfg = await GET('/api/config');
    const T = { video: tVideo, detection: tDetection, recording: tRecording, storage: tStorage, network: tNetwork, notify: tNotify, users: tUsers, system: tSystem, security: tSecurity };
    await T[tab](body, cfg);
  }

  /* form helpers bound to a draft object */
  function form(cfg) {
    const d = {};
    const F = {
      d,
      toggle: (k, label, hint) => {
        const c = h('input', { type: 'checkbox', class: 'tgl', checked: !!cfg[k], onchange: () => { d[k] = c.checked; } });
        return h('label', { class: 'switch' }, h('span', { class: 'lbl' }, label, hint ? h('small', null, hint) : null), c);
      },
      select: (k, label, opts, num = true) => {
        const s = h('select', { onchange: () => { d[k] = num ? +s.value : s.value; } }, opts.map(([v, l]) => h('option', { value: v, selected: String(v) === String(cfg[k]) }, l)));
        return h('label', { class: 'f' }, h('span', null, label), s);
      },
      range: (k, label, min, max, fmt) => {
        const out = h('b', null, fmt ? fmt(cfg[k]) : cfg[k]);
        const r = h('input', { type: 'range', min, max, step: 1, value: cfg[k], oninput: () => { d[k] = +r.value; out.textContent = fmt ? fmt(+r.value) : r.value; } });
        return h('label', { class: 'f' }, h('span', { class: 'row between' }, label, out), r);
      },
      text: (k, label, attrs = {}) => {
        const i = h('input', Object.assign({ type: 'text', value: cfg[k] || '', oninput: () => { d[k] = i.value.trim(); } }, attrs));
        return h('label', { class: 'f' }, h('span', null, label), i);
      },
      save: (extra) => h('div', { class: 'row', style: { marginTop: '8px' } }, h('button', {
        class: 'btn pri', onclick: async (e) => {
          const b = e.currentTarget; b.disabled = true;
          try {
            const body = Object.assign({}, d, extra ? extra() : {});
            if (!Object.keys(body).length) { toast('Nothing changed'); b.disabled = false; return; }
            const n = await POST('/api/config', body); Object.assign(cfg, n); for (const k of Object.keys(d)) delete d[k];
            toast('Settings saved');
            if (body.name) S.name = body.name;
          } catch (ex) { toast(ex.message, true); }
          b.disabled = false;
        },
      }, 'Save changes')),
    };
    return F;
  }

  function tVideo(el, cfg) {
    const IMG = ['framesize', 'quality', 'brightness', 'contrast', 'saturation', 'wb_mode', 'hmirror', 'vflip', 'ae_level', 'gainceiling', 'special_effect', 'night_mode'];
    const DEFAULTS = { brightness: 0, contrast: 0, saturation: 0, wb_mode: 0, ae_level: 0, gainceiling: 2, special_effect: 0, night_mode: false, quality: 12 };
    const saved = {}; IMG.forEach((k) => { saved[k] = cfg[k]; });
    const cur = Object.assign({}, saved);
    const dirty = () => IMG.some((k) => cur[k] !== saved[k]);
    const badge = h('span', { class: 'pill amber hidden' }, 'Unsaved changes — preview only');
    const lvl = (v) => (v > 0 ? '+' : '') + v;

    // live preview stream
    const img = h('img', { alt: 'Live preview' });
    const msg = h('div', { class: 'msg hidden' }, h('div', null, icon('eyeoff'), h('p', null, 'Privacy mode is on — no preview')));
    const startStream = () => { img.src = '/api/stream?t=' + Date.now(); };
    img.onerror = () => { if (S.status && S.status.privacy) msg.classList.remove('hidden'); else setTimeout(() => { if (img.isConnected) startStream(); }, 2000); };
    startStream();

    // push changes to the camera (not saved) after the slider settles
    let timer = null, pending = {};
    const push = () => {
      const body = Object.assign({ _preview: true }, pending); pending = {};
      POST('/api/config', body).catch((e) => toast(e.message, true));
    };
    const change = (k, v) => {
      cur[k] = v; pending[k] = v;
      badge.classList.toggle('hidden', !dirty());
      clearTimeout(timer); timer = setTimeout(push, 250);
    };
    // leaving the page without saving restores the saved look
    S.cleanup.push(() => {
      clearTimeout(timer);
      img.removeAttribute('src'); img.src = '';
      if (dirty()) { const back = { _preview: true }; IMG.forEach((k) => { if (cur[k] !== saved[k]) back[k] = saved[k]; }); POST('/api/config', back).catch(() => {}); }
    });

    const controls = {};
    const range = (k, label, min, max, fmt) => {
      const out = h('b', null, fmt ? fmt(cur[k]) : cur[k]);
      const r = h('input', { type: 'range', min, max, step: 1, value: cur[k], oninput: () => { out.textContent = fmt ? fmt(+r.value) : r.value; change(k, +r.value); } });
      controls[k] = (v) => { r.value = v; out.textContent = fmt ? fmt(v) : v; };
      return h('label', { class: 'f' }, h('span', { class: 'row between' }, label, out), r);
    };
    const select = (k, label, opts) => {
      const sl = h('select', { onchange: () => change(k, +sl.value) }, opts.map(([v, l]) => h('option', { value: v, selected: v === cur[k] }, l)));
      controls[k] = (v) => { sl.value = v; };
      return h('label', { class: 'f' }, h('span', null, label), sl);
    };
    const toggle = (k, label, hint) => {
      const cb = h('input', { type: 'checkbox', class: 'tgl', checked: !!cur[k], onchange: () => change(k, cb.checked) });
      controls[k] = (v) => { cb.checked = !!v; };
      return h('label', { class: 'switch' }, h('span', { class: 'lbl' }, label, hint ? h('small', null, hint) : null), cb);
    };
    const setAll = (vals) => { for (const [k, v] of Object.entries(vals)) { if (cur[k] !== v) { controls[k] && controls[k](v); change(k, v); } } };

    const saveBtn = h('button', { class: 'btn pri' }, 'Save');
    saveBtn.onclick = async () => {
      const body = {}; IMG.forEach((k) => { if (cur[k] !== saved[k]) body[k] = cur[k]; });
      const fps = +fpsR.value; if (fps !== cfg.stream_fps) body.stream_fps = fps;
      if (!Object.keys(body).length) { toast('Nothing changed'); return; }
      saveBtn.disabled = true;
      try { const n = await POST('/api/config', body); Object.assign(cfg, n); IMG.forEach((k) => { saved[k] = cur[k]; }); badge.classList.add('hidden'); toast('Image settings saved'); }
      catch (e) { toast(e.message, true); }
      saveBtn.disabled = false;
    };
    const fpsOut = h('b', null, cfg.stream_fps + ' fps');
    const fpsR = h('input', { type: 'range', min: 1, max: 30, step: 1, value: cfg.stream_fps, oninput: () => { fpsOut.textContent = fpsR.value + ' fps'; } });

    add(el, [h('div', { class: 'live' },
      h('div', null,
        h('div', { class: 'video' }, img, msg),
        h('div', { class: 'row between', style: { marginTop: '12px' } }, badge,
          h('div', { class: 'row' },
            h('button', { class: 'btn ghost', onclick: () => setAll(DEFAULTS) }, 'Reset to defaults'),
            h('button', { class: 'btn', onclick: () => setAll(saved) }, 'Revert'), saveBtn)),
        h('p', { class: 'mute small' }, 'Changes are shown live. They apply to live view, recordings and snapshots once you press Save; leaving this page without saving restores the previous look.')),
      h('div', null,
        h('div', { class: 'card' }, h('h3', null, 'Picture'),
          range('brightness', 'Brightness', -2, 2, lvl), range('contrast', 'Contrast', -2, 2, lvl), range('saturation', 'Saturation', -2, 2, lvl),
          range('ae_level', 'Exposure compensation', -2, 2, lvl),
          select('wb_mode', 'White balance', [[0, 'Auto'], [1, 'Sunny'], [2, 'Cloudy'], [3, 'Office'], [4, 'Home']]),
          select('special_effect', 'Colour mode', [[0, 'Normal colour'], [2, 'Black & white'], [6, 'Sepia'], [1, 'Negative'], [3, 'Red tint'], [4, 'Green tint'], [5, 'Blue tint']])),
        h('div', { class: 'card' }, h('h3', null, 'Low light'),
          toggle('night_mode', 'Night mode', 'Smarter auto-exposure for dark scenes'),
          range('gainceiling', 'Maximum gain', 0, 6, (v) => ['2×', '4×', '8×', '16×', '32×', '64×', '128×'][v] + (v >= 4 ? ' (brighter, grainier)' : ''))),
        h('div', { class: 'card' }, h('h3', null, 'Orientation & quality'),
          toggle('hmirror', 'Mirror image'), toggle('vflip', 'Flip vertically', 'Use when the camera is mounted upside down'),
          select('framesize', 'Resolution', FRAMES),
          range('quality', 'JPEG compression (lower = sharper, larger files)', 6, 40),
          h('label', { class: 'f' }, h('span', { class: 'row between' }, 'Live view frame-rate limit', fpsOut), fpsR))))]);
  }

  function tDetection(el, cfg) {
    const F = form(cfg);
    let zones = BigInt('0x' + (cfg.motion_zones || '0'));
    const img = h('img', { src: '/api/snapshot?t=' + Date.now(), alt: '' });
    const gridEl = h('div', { class: 'grid8' });
    const cells = [];
    let painting = null;
    for (let i = 0; i < 48; i++) {
      const heat = h('i');
      const c = h('div', { class: 'cell' + ((zones >> BigInt(i)) & 1n ? ' on' : '') }, heat);
      c.dataset.i = i;
      cells.push({ c, heat });
      gridEl.appendChild(c);
    }
    const setCell = (i, on) => { if (on) zones |= (1n << BigInt(i)); else zones &= ~(1n << BigInt(i)); cells[i].c.classList.toggle('on', on); F.d.motion_zones = zones.toString(16); };
    gridEl.addEventListener('pointerdown', (e) => { const t = e.target.closest('.cell'); if (!t) return; const i = +t.dataset.i; painting = !((zones >> BigInt(i)) & 1n); setCell(i, painting); gridEl.setPointerCapture(e.pointerId); });
    gridEl.addEventListener('pointermove', (e) => { if (painting === null) return; const t = document.elementFromPoint(e.clientX, e.clientY); const c = t && t.closest('.cell'); if (c) setCell(+c.dataset.i, painting); });
    gridEl.addEventListener('pointerup', () => { painting = null; });
    const zoneEl = h('div', { class: 'zones' }, img, gridEl);
    const lvl = h('b', null, '–');
    every(1000, async () => {
      try {
        const st = await GET('/api/status');
        st.motion.zones.forEach((v, i) => { cells[i].heat.style.opacity = Math.min(v / 20, 0.9); });
        lvl.textContent = st.motion.active ? 'MOTION · ' + st.motion.level + '%' : st.motion.level + '%';
      } catch (_) { /* */ }
    });
    add(el, [h('div', { class: 'grid g2' },
      h('div', { class: 'card' }, h('h2', null, 'Detection zones'), h('p', { class: 'mute small' }, 'Click or drag to choose the areas that can trigger motion events. Red shows live activity.'),
        zoneEl,
        h('div', { class: 'row', style: { marginTop: '10px' } },
          h('button', { class: 'btn sm', onclick: () => { for (let i = 0; i < 48; i++) setCell(i, true); } }, 'Select all'),
          h('button', { class: 'btn sm', onclick: () => { for (let i = 0; i < 48; i++) setCell(i, false); } }, 'Clear'),
          h('button', { class: 'btn sm ghost', onclick: () => { img.src = '/api/snapshot?t=' + Date.now(); } }, 'Refresh image'),
          h('span', { class: 'mute small' }, 'Activity: ', lvl))),
      h('div', { class: 'card' }, h('h2', null, 'Motion detection'),
        F.toggle('motion_en', 'Motion detection', 'Analyses the picture ~5 times per second'),
        F.range('motion_sens', 'Sensitivity', 1, 100, (v) => v + (v > 75 ? ' (high)' : v < 30 ? ' (low)' : '')),
        F.range('motion_cooldown_s', 'Event ends after no motion for', 5, 300, (v) => v + ' s'),
        F.toggle('motion_snapshot', 'Save snapshot with each event'),
        h('p', { class: 'mute small' }, 'Tip: exclude trees, roads and screens from the zones to reduce false alarms.'),
        F.save()))]);
  }

  function tRecording(el, cfg) {
    const F = form(cfg);
    const sched = cfg.sched.slice();
    const days = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];
    const grid = h('div', { class: 'sched' }, h('div'), Array.from({ length: 24 }, (_, i) => h('div', { class: 'h' }, i % 3 ? '' : pad(i))));
    let painting = null;
    const cellsArr = [];
    days.forEach((dn, d) => {
      grid.appendChild(h('div', { class: 'd' }, dn));
      for (let hr = 0; hr < 24; hr++) {
        const c = h('div', { class: 'c' + ((sched[d] >> hr) & 1 ? ' on' : '') });
        c.dataset.d = d; c.dataset.h = hr; cellsArr.push(c); grid.appendChild(c);
      }
    });
    const setC = (c, on) => { const d = +c.dataset.d, hr = +c.dataset.h; sched[d] = on ? (sched[d] | (1 << hr)) : (sched[d] & ~(1 << hr)); sched[d] >>>= 0; c.classList.toggle('on', on); F.d.sched = sched.slice(); };
    grid.addEventListener('pointerdown', (e) => { const c = e.target.closest('.c'); if (!c) return; painting = !c.classList.contains('on'); setC(c, painting); grid.setPointerCapture(e.pointerId); });
    grid.addEventListener('pointermove', (e) => { if (painting === null) return; const t = document.elementFromPoint(e.clientX, e.clientY); const c = t && t.closest('.c'); if (c) setC(c, painting); });
    grid.addEventListener('pointerup', () => { painting = null; });
    add(el, [h('div', { class: 'grid g2' },
      h('div', { class: 'card' }, h('h2', null, 'Recording'),
        F.select('rec_mode', 'Recording mode', [[2, 'Motion-triggered (recommended)'], [1, 'Continuous (24/7)'], [0, 'Off']]),
        F.range('rec_fps', 'Recording frame rate', 1, 20, (v) => v + ' fps'),
        F.range('prerec_s', 'Pre-record (motion mode)', 0, 10, (v) => v + ' s'),
        F.range('postrec_s', 'Keep recording after motion', 5, 120, (v) => v + ' s'),
        F.range('segment_min', 'File length', 1, 30, (v) => v + ' min'),
        F.toggle('loop_overwrite', 'Loop recording', 'Delete the oldest recordings when the card is nearly full'),
        F.range('min_free_mb', 'Keep free on card', 100, 8192, (v) => fmtMB(v)),
        F.save()),
      h('div', { class: 'card' }, h('h2', null, 'Schedule'),
        F.toggle('sched_en', 'Use recording schedule', 'Outside the highlighted hours nothing is recorded'),
        h('p', { class: 'mute small' }, 'Click or drag to toggle hours.'), grid,
        h('div', { class: 'row', style: { marginTop: '10px' } },
          h('button', { class: 'btn sm', onclick: () => cellsArr.forEach((c) => setC(c, true)) }, 'All'),
          h('button', { class: 'btn sm', onclick: () => cellsArr.forEach((c) => setC(c, +c.dataset.h >= 22 || +c.dataset.h < 7)) }, 'Nights 22–07'),
          h('button', { class: 'btn sm', onclick: () => cellsArr.forEach((c) => setC(c, +c.dataset.d >= 1 && +c.dataset.d <= 5 && +c.dataset.h >= 8 && +c.dataset.h < 18)) }, 'Work hours')),
        F.save()))]);
  }

  async function tStorage(el) {
    const st = await GET('/api/storage');
    const stat = (await GET('/api/status')).rec;
    const card = h('div', { class: 'card' }, h('h2', null, 'Memory card'));
    if (!st.ready) add(card, [h('div', { class: 'notice' }, 'No microSD card detected. Insert a FAT32-formatted card (up to 32 GB recommended, class 10 / U1 or better).')]);
    else {
      add(card, [h('div', { class: 'bar' }, h('i', { style: { width: st.used_pct + '%' } })),
        h('p', null, fmtMB(st.total_mb - st.free_mb) + ' used of ' + fmtMB(st.total_mb) + ' (' + st.used_pct + '%)'),
        h('dl', { class: 'kv' }, h('dt', null, 'Card'), h('dd', null, st.card + ' · ' + st.type), h('dt', null, 'Bus speed'), h('dd', null, (st.speed_khz / 1000) + ' MHz'),
          h('dt', null, 'Written since boot'), h('dd', null, stat.files + ' files · ' + fmtMB(stat.mb_written)),
          h('dt', null, 'Status'), h('dd', null, stat.storage_full ? 'FULL — enable loop recording or free space' : stat.recording ? 'Recording' : 'Idle'))]);
    }
    const fmtBtn = h('button', { class: 'btn danger', disabled: !st.ready }, 'Format memory card');
    fmtBtn.onclick = async () => {
      const pw = await askPassword('Format memory card', 'All recordings, events and logs on the card will be permanently erased.', true);
      if (pw === null) return;
      fmtBtn.disabled = true; toast('Formatting… this can take a minute');
      try { await POST('/api/storage/format', { confirm: pw }); toast('Memory card formatted'); } catch (e) { toast(e.message, true); }
      fmtBtn.disabled = false;
    };
    add(el, [card, h('div', { class: 'card' }, h('h2', null, 'Maintenance'), h('p', { class: 'mute' }, 'Formatting erases everything on the card and creates a fresh FAT32 file system.'), fmtBtn)]);
  }

  async function tNetwork(el, cfg) {
    const info = await GET('/api/system/info');
    const w = info.wifi;
    const F = form(cfg);
    const list = h('div', { class: 'netlist' });
    const ssid = h('input', { type: 'text', maxlength: 32, placeholder: 'Network name' });
    const pass = h('input', { type: 'password', maxlength: 64, autocomplete: 'off', placeholder: 'Password' });
    const scan = async () => {
      clear(list).appendChild(h('div', { class: 'net mute' }, 'Scanning…'));
      try {
        const nets = await GET('/api/wifi/scan'); clear(list);
        nets.sort((a, b) => b.rssi - a.rssi).forEach((n) => list.appendChild(h('div', { class: 'net', onclick: () => { ssid.value = n.ssid; pass.focus(); } },
          h('span', null, n.ssid), h('span', { class: 'mute small' }, n.auth + ' · ch ' + n.ch + ' · ' + n.rssi + ' dBm'))));
        if (!nets.length) list.appendChild(h('div', { class: 'net mute' }, 'No networks found'));
      } catch (e) { clear(list).appendChild(h('div', { class: 'net mute' }, e.message)); }
    };
    const kv = (k, v) => [h('dt', null, k), h('dd', null, v)];
    add(el, [h('div', { class: 'grid g2' },
      h('div', { class: 'card' }, h('h2', null, 'Connection'),
        h('dl', { class: 'kv' }, kv('Status', w.connected ? 'Connected' : 'Not connected'), kv('Network', w.ssid || '—'), kv('IP address', w.ip || '—'),
          kv('Gateway', w.gateway || '—'), kv('Signal', w.rssi ? w.rssi + ' dBm' : '—'), kv('Address', 'https://' + cfg.hostname + '.local'),
          kv('MAC', w.mac), kv('Setup hotspot', w.ap_on ? 'ON (' + w.ap_ssid + ')' : 'off')),
        h('h3', { style: { marginTop: '18px' } }, 'Device name on the network'),
        F.text('hostname', 'Hostname (letters, digits, -)', { maxlength: 32 }), F.save()),
      h('div', { class: 'card' }, h('h2', null, 'Change Wi-Fi network'), list,
        h('div', { class: 'row' }, h('button', { class: 'btn sm', onclick: scan }, icon('wifi'), 'Scan')),
        h('label', { class: 'f', style: { marginTop: '12px' } }, h('span', null, 'Network'), ssid), h('label', { class: 'f' }, h('span', null, 'Password'), pass),
        h('button', { class: 'btn pri', onclick: async () => {
          try { await POST('/api/wifi/connect', { ssid: ssid.value, pass: pass.value }); toast('Connecting to ' + ssid.value + '… the camera may get a new address.'); } catch (e) { toast(e.message, true); }
        } }, 'Connect'),
        h('p', { class: 'mute small' }, 'If the connection fails, the camera re-opens its setup hotspot after 2 minutes so you can fix it.'))),
    h('div', { class: 'card' }, h('h2', null, 'Remote access'),
      h('p', null, 'For access from outside your home, do not forward ports to the camera. Use a private VPN such as WireGuard or Tailscale on your router or a small always-on computer — the camera then stays invisible to the internet while you can reach it securely from anywhere.'))]);
  }

  function tNotify(el, cfg) {
    const F = form(cfg);
    const secret = h('input', { type: 'password', autocomplete: 'off', placeholder: cfg.webhook_secret_set ? '•••••• (unchanged)' : 'optional', oninput: () => { F.d.webhook_secret = secret.value; } });
    add(el, [h('div', { class: 'card' }, h('h2', null, 'Webhook notifications'),
      h('p', { class: 'mute' }, 'Send an HTTPS POST to your server, Home Assistant or automation service for every motion event and snapshot.'),
      F.toggle('webhook_en', 'Send webhooks'),
      F.text('webhook_url', 'URL', { type: 'url', placeholder: 'https://example.com/hook', maxlength: 160 }),
      h('label', { class: 'f' }, h('span', null, 'Signing secret (HMAC-SHA256)'), secret),
      h('p', { class: 'mute small' }, 'Each request carries the header X-LukeCam-Signature: sha256=<hex HMAC of the body> so your receiver can verify it came from this camera.'),
      h('div', { class: 'row' }, F.save(), h('button', { class: 'btn', style: { marginTop: '8px' }, onclick: async () => {
        try { const r = await POST('/api/notify/test'); toast(r.ok ? 'Test delivered (HTTP ' + r.status + ')' : 'Delivery failed (' + r.status + ')', !r.ok); } catch (e) { toast(e.message, true); }
      } }, 'Send test')))]);
  }

  async function tUsers(el) {
    const tbody = h('tbody');
    const load = async (users) => {
      users = users || await GET('/api/users');
      clear(tbody);
      users.forEach((u) => tbody.appendChild(h('tr', null, h('td', null, h('b', null, u.user), u.user === S.me.user ? h('span', { class: 'mute' }, ' (you)') : null),
        h('td', null, u.role), h('td', null, u.locked ? h('span', { class: 'pill red' }, 'locked') : u.must_change ? h('span', { class: 'pill amber' }, 'temp password') : h('span', { class: 'pill green' }, 'active')),
        h('td', { class: 'row', style: { justifyContent: 'flex-end' } },
          h('button', { class: 'btn sm', onclick: () => resetPw(u.user) }, 'Reset password'),
          u.user !== S.me.user ? h('button', { class: 'btn sm danger', onclick: () => delUser(u.user) }, icon('trash')) : null))));
    };
    const act = async (body) => { const pw = await askPassword('Confirm', 'Changes to user accounts require your password.'); if (pw === null) return; body.confirm = pw; const users = await POST('/api/users', body); load(users); };
    const resetPw = (user) => {
      const p = pwField('Temporary password');
      const close = modal([h('h2', null, 'Reset password for ' + user), h('p', { class: 'mute' }, 'The user must choose a new password at next sign-in. All their sessions are ended.'), p.el,
        h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, h('button', { class: 'btn ghost', onclick: () => close() }, 'Cancel'),
          h('button', { class: 'btn pri', onclick: async () => { try { await act({ action: 'reset', user, pass: p.input.value }); close(); toast('Password reset'); } catch (e) { toast(e.message, true); } } }, 'Reset'))]);
    };
    const delUser = async (user) => { if (!confirm('Delete user ' + user + '?')) return; try { await act({ action: 'delete', user }); toast('User deleted'); } catch (e) { toast(e.message, true); } };
    const addUser = () => {
      const u = h('input', { type: 'text', maxlength: 23, autocomplete: 'off' });
      const role = h('select', null, h('option', { value: 'viewer' }, 'Viewer — live view and playback only'), h('option', { value: 'admin' }, 'Administrator — full control'));
      const p = pwField('Temporary password');
      const close = modal([h('h2', null, 'Add user'), h('label', { class: 'f' }, h('span', null, 'Username'), u), h('label', { class: 'f' }, h('span', null, 'Role'), role), p.el,
        h('div', { class: 'row', style: { justifyContent: 'flex-end' } }, h('button', { class: 'btn ghost', onclick: () => close() }, 'Cancel'),
          h('button', { class: 'btn pri', onclick: async () => { try { await act({ action: 'add', user: u.value.trim(), role: role.value, pass: p.input.value }); close(); toast('User added'); } catch (e) { toast(e.message, true); } } }, 'Add user'))]);
    };
    add(el, [h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', null, 'Users'), h('button', { class: 'btn pri', onclick: addUser }, '+ Add user')),
      h('div', { class: 'tblwrap' }, h('table', null, h('thead', null, h('tr', null, h('th', null, 'User'), h('th', null, 'Role'), h('th', null, 'Status'), h('th', null, ''))), tbody)),
      h('p', { class: 'mute small' }, 'Up to 6 accounts. Viewers cannot change settings, delete recordings or manage users.'))]);
    await load();
  }

  async function tSystem(el, cfg) {
    const info = await GET('/api/system/info');
    const F = form(cfg);
    const tzKnown = TZ.some((t) => t[2] === cfg.tz);
    const kv = (k, v) => [h('dt', null, k), h('dd', null, v)];
    // firmware upload
    const file = h('input', { type: 'file', accept: '.bin' });
    const prog = h('i', { style: { width: '0%' } });
    const progWrap = h('div', { class: 'bar hidden' }, prog);
    const fwMsg = h('p', { class: 'mute small' });
    const upBtn = h('button', { class: 'btn pri' }, 'Upload & install');
    upBtn.onclick = async () => {
      const f = file.files[0];
      if (!f) { toast('Choose a signed firmware file first', true); return; }
      const pw = await askPassword('Install firmware', 'The camera verifies the firmware signature before installing and restarts afterwards. If the new firmware fails its self-test it automatically rolls back.');
      if (pw === null) return;
      upBtn.disabled = true; progWrap.classList.remove('hidden'); fwMsg.textContent = 'Uploading…';
      const xhr = new XMLHttpRequest();
      xhr.open('POST', '/api/system/ota');
      xhr.setRequestHeader('X-CSRF-Token', S.csrf);
      xhr.setRequestHeader('X-Confirm', encodeURIComponent(pw));
      xhr.setRequestHeader('Content-Type', 'application/octet-stream');
      xhr.upload.onprogress = (e) => { if (e.lengthComputable) { prog.style.width = (e.loaded / e.total * 100) + '%'; fwMsg.textContent = 'Uploading… ' + Math.round(e.loaded / e.total * 100) + '%'; } };
      xhr.onload = () => {
        let j = {}; try { j = JSON.parse(xhr.responseText); } catch (_) { /* */ }
        if (xhr.status === 200) { fwMsg.textContent = (j.message || 'Installed') + '. Restarting — this page reloads in 25 s.'; setTimeout(() => location.reload(), 25000); }
        else { fwMsg.textContent = 'Update failed: ' + (j.error || xhr.status); upBtn.disabled = false; toast('Firmware rejected: ' + (j.error || xhr.status), true); }
      };
      xhr.onerror = () => { fwMsg.textContent = 'Upload failed (connection lost)'; upBtn.disabled = false; };
      xhr.send(f);
    };
    const tzSel = h('select', { onchange: () => { if (tzSel.value !== '__custom') { F.d.tz = tzSel.value; tzCustom.classList.add('hidden'); } else tzCustom.classList.remove('hidden'); } },
      TZ.map((t) => h('option', { value: t[2], selected: t[2] === cfg.tz }, t[1])), h('option', { value: '__custom', selected: !tzKnown }, 'Custom (POSIX TZ string)…'));
    const tzCustomIn = h('input', { type: 'text', value: cfg.tz, oninput: () => { F.d.tz = tzCustomIn.value.trim(); } });
    const tzCustom = h('label', { class: 'f' + (tzKnown ? ' hidden' : '') }, h('span', null, 'POSIX TZ'), tzCustomIn);
    const devTime = h('dd', null, '…');
    every(1000, () => { devTime.textContent = new Date().toLocaleString(); });
    const danger = (label, text, fn) => h('button', { class: 'btn danger', onclick: async () => {
      const pw = await askPassword(label, text, true); if (pw === null) return;
      try { await fn(pw); } catch (e) { toast(e.message, true); }
    } }, label);
    const importIn = h('input', { type: 'file', accept: '.json', class: 'hidden', onchange: async () => {
      try {
        const j = JSON.parse(await importIn.files[0].text());
        delete j.hostname; delete j.webhook_secret_set; delete j.sta_ssid;
        await POST('/api/config', j); toast('Settings imported'); route();
      } catch (e) { toast('Import failed: ' + e.message, true); }
    } });
    add(el, [h('div', { class: 'grid g2' },
      h('div', { class: 'card' }, h('h2', null, 'General'),
        F.text('name', 'Camera name', { maxlength: 32 }),
        h('label', { class: 'f' }, h('span', null, 'Time zone'), tzSel), tzCustom,
        F.text('ntp', 'NTP server', { maxlength: 64 }),
        F.range('session_idle_min', 'Sign out after inactivity', 5, 240, (v) => v + ' min'),
        F.toggle('status_led', 'Status LED', 'Dim green light on the board (the red power light is hard-wired and always on)'),
        F.save(),
        h('h3', { style: { marginTop: '18px' } }, 'Clock'),
        h('dl', { class: 'kv' }, h('dt', null, 'This browser'), devTime),
        h('button', { class: 'btn sm', style: { marginTop: '8px' }, onclick: async () => {
          try { await POST('/api/time', { epoch: Math.floor(Date.now() / 1000), force: true }); toast('Camera clock updated'); } catch (e) { toast(e.message, true); }
        } }, 'Set camera clock from this browser')),
      h('div', { class: 'card' }, h('h2', null, 'Firmware'),
        h('dl', { class: 'kv' }, kv('Version', info.fw), kv('Built', info.build), kv('Slot', info.partition + (info.ota_pending_verify ? ' (verifying)' : '')), kv('ESP-IDF', info.idf)),
        h('p', { class: 'mute small', style: { marginTop: '12px' } }, 'Only firmware signed with your LukeCam signing key is accepted. Older versions are refused (anti-downgrade).'),
        file, progWrap, fwMsg, upBtn)),
    h('div', { class: 'grid g2', style: { marginTop: '16px' } },
      h('div', { class: 'card' }, h('h2', null, 'Device'),
        h('dl', { class: 'kv' }, kv('Chip', info.chip), kv('Uptime', uptime(info.uptime)), kv('Temperature', info.temp_c !== undefined ? info.temp_c + ' °C' : '—'),
          kv('Free RAM', fmtBytes(info.heap_internal) + ' (min ' + fmtBytes(info.heap_internal_min) + ')'), kv('Free PSRAM', fmtBytes(info.heap_psram)),
          kv('Active sessions', String(info.sessions)), kv('Last reset reason', String(info.reset_reason)))),
      h('div', { class: 'card' }, h('h2', null, 'Maintenance'),
        h('div', { class: 'row' },
          h('button', { class: 'btn', onclick: async () => { if (!confirm('Restart the camera?')) return; try { await POST('/api/system/reboot'); toast('Restarting…'); setTimeout(() => location.reload(), 15000); } catch (e) { toast(e.message, true); } } }, 'Restart'),
          h('button', { class: 'btn', onclick: async () => {
            const c = await GET('/api/config');
            const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(c, null, 2)], { type: 'application/json' })), download: 'lukecam-settings.json' });
            document.body.appendChild(a); a.click(); a.remove();
          } }, icon('download'), 'Export settings'),
          h('button', { class: 'btn', onclick: () => importIn.click() }, 'Import settings'), importIn),
        h('p', { class: 'mute small' }, 'Exports contain no passwords or secrets.'),
        h('div', { class: 'row', style: { marginTop: '14px' } },
          danger('Regenerate certificate', 'A new HTTPS certificate is created and the camera restarts. Your browser will show a new certificate warning.', async (pw) => { await POST('/api/system/regen_cert', { confirm: pw }); toast('Restarting with a new certificate…'); }),
          danger('Factory reset', 'All settings, users and the Wi-Fi configuration are erased. Recordings on the memory card are kept.', async (pw) => { await POST('/api/system/factory_reset', { confirm: pw }); toast('Factory reset — the camera restarts in setup mode'); }))))]);
  }

  async function tSecurity(el) {
    const [log, info] = await Promise.all([GET('/api/audit'), GET('/api/system/info')]);
    const filt = h('select', { style: { width: 'auto' } }, h('option', { value: '' }, 'All entries'), h('option', { value: 'security' }, 'Security only'), h('option', { value: 'warning' }, 'Warnings'));
    const tbody = h('tbody');
    const draw = () => {
      clear(tbody);
      log.filter((e) => !filt.value || e.level === filt.value).forEach((e) => tbody.appendChild(h('tr', null,
        h('td', { class: 'small' }, e.ts ? fmtTs(e.ts) : 'uptime ' + uptime(e.up)),
        h('td', null, h('span', { class: 'pill ' + (e.level === 'security' ? 'red' : e.level === 'warning' ? 'amber' : '') }, e.level)),
        h('td', null, e.user || '—'), h('td', { class: 'mono' }, e.ip || '—'), h('td', null, e.msg))));
    };
    filt.onchange = draw;
    add(el, [h('div', { class: 'card' }, h('h2', null, 'Security overview'),
      h('dl', { class: 'kv' }, h('dt', null, 'HTTPS certificate (SHA-256)'), h('dd', { class: 'mono' }, info.tls_fingerprint),
        h('dt', null, 'Active sessions'), h('dd', null, String(info.sessions))),
      h('ul', { class: 'mute small' },
        h('li', null, 'All traffic is encrypted (TLS 1.2, ECDHE + AES-GCM). Plain HTTP only redirects to HTTPS.'),
        h('li', null, 'Passwords are stored as salted PBKDF2-SHA256 hashes. Repeated failed sign-ins lock the source address and account.'),
        h('li', null, 'Firmware updates must carry a valid ECDSA signature and may not be older than the installed version.'),
        h('li', null, 'Do not expose the camera directly to the internet — use a VPN for remote access.'))),
    h('div', { class: 'card' }, h('div', { class: 'row between' }, h('h2', null, 'Audit log'), filt),
      h('div', { class: 'tblwrap' }, h('table', null, h('thead', null, h('tr', null, h('th', null, 'Time'), h('th', null, 'Level'), h('th', null, 'User'), h('th', null, 'Address'), h('th', null, 'Event'))), tbody)),
      h('p', { class: 'mute small' }, 'The latest 200 entries are shown. The full log is kept on the memory card in /system/audit.log.'))]);
    draw();
  }

  /* ------------------------------------------------------------ account */
  function pgAccount(main) {
    add(main, [h('div', { class: 'topbar' }, h('h1', null, 'Account')),
      h('div', { class: 'grid g2' },
        h('div', { class: 'card' }, h('h2', null, 'Change password'), passwordForm()),
        h('div', { class: 'card' }, h('h2', null, 'Session'),
          h('dl', { class: 'kv' }, h('dt', null, 'User'), h('dd', null, S.me.user), h('dt', null, 'Role'), h('dd', null, S.me.role)),
          h('button', { class: 'btn', style: { marginTop: '14px' }, onclick: async () => {
            try { await POST('/api/auth/logout'); } catch (_) { /* */ }
            S.me = null; S.csrf = ''; location.hash = '#/login'; route();
          } }, icon('logout'), 'Sign out')))]);
  }

  route();
})();
