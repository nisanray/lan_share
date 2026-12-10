// Browser client served by each device over HTTPS. No external requests, no inline scripts.

const webIndex = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>LAN Share</title>
<link rel="stylesheet" href="/app.css">
</head><body>
<main id="join" class="center" hidden>
  <svg class="mark" width="84" height="24" viewBox="0 0 42 12" aria-hidden="true"><circle class="c-blue" cx="6" cy="6" r="6"/><rect class="c-red" x="15" width="12" height="12"/><path class="c-yellow" d="M36 0L42 12H30z"/></svg>
  <h1>LAN Share</h1>
  <p class="lead">Ask to join <b id="hostName"></b>. The device owner approves you on their screen.</p>
  <input id="label" maxlength="30" placeholder="Your name (optional)" autocomplete="off">
  <button id="ask" class="btn">Request access</button>
  <div id="wait" hidden>
    <div id="code" class="code"></div>
    <p class="lead">Check that this code matches the one on the other screen. Waiting for approval…</p>
  </div>
  <p id="joinErr" class="err" role="alert"></p>
</main>

<div id="app" hidden>
  <header>
    <svg class="mark" width="42" height="12" viewBox="0 0 42 12" aria-hidden="true"><circle class="c-blue" cx="6" cy="6" r="6"/><rect class="c-red" x="15" width="12" height="12"/><path class="c-yellow" d="M36 0L42 12H30z"/></svg>
    <b class="word">LAN Share</b>
    <span class="spacer"></span>
    <span id="dot" class="dot"></span><span id="status" class="mute">Connecting…</span>
    <button id="out" class="link">Leave</button>
  </header>
  <section id="feed" aria-live="polite"></section>
  <footer>
    <label class="round" for="pick" title="Send files">+</label>
    <input id="pick" type="file" multiple hidden>
    <textarea id="txt" rows="1" placeholder="Share text" maxlength="20000"></textarea>
    <button id="send" class="round send" title="Send">&#8593;</button>
  </footer>
</div>
<script src="/app.js"></script>
</body></html>
''';

const webCss = r'''
:root{--ground:#EDF0F6;--panel:#fff;--line:#D5DAE6;--ink:#10172A;--mute:#5B6480;--blue:#2347D9;--onblue:#fff;--red:#E5483A;--yellow:#F2B93B;color-scheme:light dark}
@media (prefers-color-scheme:dark){:root{--ground:#0D1120;--panel:#151A2D;--line:#2A3150;--ink:#E9EDFA;--mute:#8D96B5;--blue:#6584FF;--onblue:#0D1120}}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:var(--ground);color:var(--ink);font:15px/1.4 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
[hidden]{display:none!important}
.c-blue{fill:var(--blue)}.c-red{fill:var(--red)}.c-yellow{fill:var(--yellow)}
.mute{color:var(--mute);font-size:13px;font-weight:600}
.center{min-height:100%;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:16px;padding:24px;text-align:center}
.center h1{margin:0;font-size:28px;font-weight:800;letter-spacing:-.4px}
.lead{margin:0;color:var(--mute);max-width:340px}
.err{margin:0;color:var(--red);min-height:1.4em}
#label{width:min(320px,100%);padding:12px 18px;border:1.5px solid var(--line);border-radius:24px;background:var(--panel);color:var(--ink);font:inherit;text-align:center}
.btn{padding:12px 28px;border-radius:24px;border:1.5px solid var(--blue);background:var(--blue);color:var(--onblue);font:inherit;font-weight:700;cursor:pointer}
.btn:disabled{opacity:.5}
.code{font-size:44px;font-weight:800;letter-spacing:8px}
.link{background:none;border:0;color:var(--blue);font:inherit;font-weight:700;cursor:pointer;margin-left:12px}
#app{height:100%;height:100dvh;display:flex;flex-direction:column;max-width:780px;margin:0 auto;border-inline:1px solid var(--line)}
header{display:flex;align-items:center;gap:12px;padding:16px 20px;background:var(--panel);border-bottom:1px solid var(--line)}
.word{font-size:18px;font-weight:800;letter-spacing:-.3px}
.spacer{flex:1}
.dot{width:10px;height:10px;border-radius:50%;background:var(--mute)}
.dot.on{background:var(--blue)}
#feed{flex:1;overflow-y:auto;padding:12px 16px;background:var(--ground)}
.bubble{max-width:min(560px,88%);width:fit-content;padding:10px 14px;margin:6px 0;border-radius:18px;border:1px solid var(--line);background:var(--panel)}
.bubble.them{border-bottom-left-radius:4px}
.bubble.me{margin-left:auto;background:var(--blue);color:var(--onblue);border-color:transparent;border-bottom-right-radius:4px}
.meta{display:flex;align-items:center;gap:8px;font-size:12px;font-weight:700;opacity:.75;margin-bottom:6px}
.glyph{border-radius:22%;flex:none}
.body{white-space:pre-wrap;overflow-wrap:anywhere}
.file{display:flex;gap:12px;align-items:center}
.ext{width:44px;height:44px;flex:none;border-radius:6px;display:grid;place-items:center;font-size:11px;font-weight:800;background:rgba(127,127,127,.2)}
.fname{font-weight:700;overflow-wrap:anywhere}
.sub{font-size:12px;opacity:.75}
a.dl{color:inherit;font-weight:700;font-size:13px}
.bar{height:4px;margin-top:8px;background:rgba(127,127,127,.25)}.bar i{display:block;height:100%;width:0;background:currentColor}
footer{display:flex;gap:8px;align-items:flex-end;padding:10px 12px calc(10px + env(safe-area-inset-bottom));background:var(--panel);border-top:1px solid var(--line)}
.round{width:44px;height:44px;flex:none;border-radius:50%;border:1.5px solid var(--line);background:transparent;color:var(--blue);font-size:22px;cursor:pointer;display:grid;place-items:center}
.round.send{background:var(--blue);border-color:var(--blue);color:var(--onblue)}
textarea{flex:1;resize:none;border:0;border-radius:22px;background:var(--ground);color:var(--ink);padding:12px 18px;font:inherit;max-height:140px}
textarea:focus,button:focus-visible,input:focus-visible,label:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
.drop #feed{outline:3px dashed var(--blue);outline-offset:-8px}
''';

const webJs = r'''
(() => {
'use strict';
const $ = id => document.getElementById(id);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const api = (p, o = {}) => fetch(p, {credentials: 'same-origin', cache: 'no-store', ...o, headers: {'X-LS': '1', ...(o.headers || {})}});
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const fmt = b => b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : b < 1073741824 ? (b / 1048576).toFixed(1) + ' MB' : (b / 1073741824).toFixed(2) + ' GB';
const hhmm = ts => new Date(ts).toTimeString().slice(0, 5);
const msgs = new Map();
let me = null, ws = null, retry = 0;

// Same device glyph as the app: a mirrored 3x3 of circles, squares, quarter-discs, triangles.
function glyph(id, size) {
  const c = document.createElement('canvas'), d = window.devicePixelRatio || 1;
  c.width = c.height = size * d; c.style.width = c.style.height = size + 'px'; c.className = 'glyph';
  const x = c.getContext('2d'); x.scale(d, d);
  const hexid = ((id || '') + '0000000000000000').slice(0, 16), b = [];
  for (let i = 0; i < 8; i++) b.push(parseInt(hexid.substr(i * 2, 2), 16) || 0);
  const r = size * .22;
  x.fillStyle = '#10172A'; x.beginPath();
  x.moveTo(r, 0); x.arcTo(size, 0, size, size, r); x.arcTo(size, size, 0, size, r); x.arcTo(0, size, 0, 0, r); x.arcTo(0, 0, size, 0, r);
  x.closePath(); x.fill(); x.clip();
  const cell = size / 3, pal = ['#6584FF', '#E5483A', '#F2B93B'], h = cell / 2 * .86;
  for (let row = 0; row < 3; row++) for (let col = 0; col < 3; col++) {
    const v = b[row * 2 + (col === 2 ? 0 : col)], shape = v & 3, color = ((v >> 2) & 3) % 3, rot = (v >> 4) & 3;
    x.save(); x.translate(col * cell + cell / 2, row * cell + cell / 2);
    if (col === 2) x.scale(-1, 1);
    x.rotate(rot * Math.PI / 2); x.fillStyle = pal[color]; x.beginPath();
    if (shape === 0) x.arc(0, 0, h, 0, 7);
    else if (shape === 1) x.rect(-h, -h, 2 * h, 2 * h);
    else if (shape === 2) { x.moveTo(-h, -h); x.arc(-h, -h, 2 * h, 0, Math.PI / 2); }
    else { x.moveTo(-h, -h); x.lineTo(h, h); x.lineTo(-h, h); }
    x.closePath(); x.fill(); x.restore();
  }
  return c;
}

function show(which) { $('join').hidden = which !== 'join'; $('app').hidden = which !== 'app'; }

async function boot() {
  const r = await api('/api/me');
  if (r.ok) { me = await r.json(); show('app'); connect(); } else { showJoin(); }
}

async function showJoin() {
  show('join');
  try { $('hostName').textContent = (await (await api('/api/hello')).json()).name; } catch (_) {}
  $('ask').onclick = async () => {
    $('ask').disabled = true; $('joinErr').textContent = '';
    const r = await api('/api/join', {method: 'POST', body: JSON.stringify({label: $('label').value})});
    if (!r.ok) {
      $('joinErr').textContent = r.status === 429 ? 'Too many requests. Try again in a few minutes.' : r.status === 403 ? 'Browser access is turned off on that device.' : 'Could not request access.';
      $('ask').disabled = false; return;
    }
    const j = await r.json();
    $('code').textContent = j.code.slice(0, 3) + ' ' + j.code.slice(3);
    $('wait').hidden = false; $('ask').hidden = true; $('label').hidden = true;
    poll(j.rid);
  };
}

function fail(msg) {
  $('wait').hidden = true; $('ask').hidden = false; $('label').hidden = false; $('ask').disabled = false; $('joinErr').textContent = msg;
}

async function poll(rid) {
  for (;;) {
    await sleep(1000);
    let r; try { r = await api('/api/join?rid=' + encodeURIComponent(rid)); } catch (_) { continue; }
    if (!r.ok) return fail('Request expired.');
    const j = await r.json();
    if (j.state === 'approved') return boot();
    if (j.state === 'denied') return fail('Access was denied.');
    if (j.state === 'expired') return fail('Request expired.');
  }
}

function setStatus(on) { $('dot').className = 'dot' + (on ? ' on' : ''); $('status').textContent = on ? 'Connected' : 'Reconnecting…'; }

function connect() {
  ws = new WebSocket('wss://' + location.host + '/api/ws');
  ws.onopen = () => { retry = 0; setStatus(true); };
  ws.onmessage = e => {
    const d = JSON.parse(e.data);
    if (d.t === 'hist') d.items.forEach(add); else if (d.t === 'msg') add(d.m);
  };
  ws.onclose = async () => {
    setStatus(false);
    try { const r = await api('/api/me'); if (r.status === 401) return location.reload(); } catch (_) {}
    setTimeout(connect, Math.min(10000, 1000 * ++retry));
  };
}

function bubble(m) {
  const b = el('div', 'bubble ' + (m.you ? 'me' : 'them'));
  const meta = el('div', 'meta');
  meta.append(glyph(m.from, 18), el('span', 'who', m.you ? 'You' : m.name), el('span', 'time', hhmm(m.ts)));
  b.append(meta, el('div', 'body'));
  fill(b, m); return b;
}

function fill(b, m) {
  const body = b.querySelector('.body'); body.textContent = '';
  if (m.kind !== 'file') { body.textContent = m.text; return; }
  const name = m.fileName || 'file', row = el('div', 'file'), info = el('div', 'info');
  row.append(el('div', 'ext', name.includes('.') ? name.split('.').pop().toUpperCase().slice(0, 4) : 'FILE'), info);
  info.append(el('div', 'fname', name), el('div', 'sub', fmt(m.size) + (m.status === 'failed' ? ' · failed' : '')));
  if (m.status === 'done') {
    const a = el('a', 'dl', 'Download');
    a.href = '/api/file/' + encodeURIComponent(m.id); a.setAttribute('download', name); info.append(a);
  }
  body.append(row);
}

function add(m) {
  const feed = $('feed'), near = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 120;
  if (msgs.has(m.id)) { fill(msgs.get(m.id), m); return; }
  const b = bubble(m); msgs.set(m.id, b); feed.append(b);
  if (near || m.you) feed.scrollTop = feed.scrollHeight;
}

function sendText() {
  const t = $('txt').value.trim();
  if (!t || !ws || ws.readyState !== 1) return;
  ws.send(JSON.stringify({t: 'text', text: t}));
  $('txt').value = ''; grow();
}

function grow() { const t = $('txt'); t.style.height = 'auto'; t.style.height = Math.min(t.scrollHeight, 140) + 'px'; }

function upload(file) {
  const b = el('div', 'bubble me'), meta = el('div', 'meta');
  meta.append(glyph(me.gid, 18), el('span', 'who', 'You'));
  const row = el('div', 'file'), info = el('div', 'info'), sub = el('div', 'sub', 'Uploading 0%'), bar = el('div', 'bar'), fill = el('i');
  bar.append(fill);
  row.append(el('div', 'ext', file.name.includes('.') ? file.name.split('.').pop().toUpperCase().slice(0, 4) : 'FILE'), info);
  info.append(el('div', 'fname', file.name), sub, bar);
  b.append(meta, row); $('feed').append(b); $('feed').scrollTop = $('feed').scrollHeight;
  const x = new XMLHttpRequest();
  x.open('POST', '/api/upload');
  x.setRequestHeader('X-LS', '1');
  x.setRequestHeader('X-File-Name', encodeURIComponent(file.name));
  x.upload.onprogress = e => { if (e.lengthComputable) { const p = e.loaded / e.total; fill.style.width = p * 100 + '%'; sub.textContent = 'Uploading ' + Math.round(p * 100) + '% · ' + fmt(file.size); } };
  x.onload = () => { if (x.status === 200) b.remove(); else { sub.textContent = x.status === 401 ? 'Session ended' : 'Upload failed'; bar.remove(); } };
  x.onerror = () => { sub.textContent = 'Upload failed'; bar.remove(); };
  x.send(file);
}

$('send').onclick = sendText;
$('txt').oninput = grow;
$('txt').onkeydown = e => {
  if (e.key === 'Enter' && !e.shiftKey && (matchMedia('(pointer:fine)').matches || e.ctrlKey || e.metaKey)) { e.preventDefault(); sendText(); }
};
$('pick').onchange = e => { [...e.target.files].forEach(upload); e.target.value = ''; };
$('out').onclick = async () => { await api('/api/logout', {method: 'POST'}); location.reload(); };
for (const ev of ['dragenter', 'dragover']) document.addEventListener(ev, e => { e.preventDefault(); document.body.classList.add('drop'); });
for (const ev of ['dragleave', 'drop']) document.addEventListener(ev, e => { e.preventDefault(); document.body.classList.remove('drop'); });
document.addEventListener('drop', e => { if (me) [...e.dataTransfer.files].forEach(upload); });
boot();
})();
''';
