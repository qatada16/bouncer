'use strict';
/* Bouncer UI. Talks to the C# side over WebView2 messages; mock.js stands in when opened in a normal browser. */

// ---------- helpers ----------
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const icon = n => `<svg class="ic" aria-hidden="true"><use href="#i-${n}"/></svg>`;
const num = n => Number(n || 0).toLocaleString();
const plural = (n, one, many = one + 's') => `${num(n)} ${n === 1 ? one : many}`;
const fileName = p => String(p || '').split('\\').pop();
const calm = matchMedia('(prefers-reduced-motion: reduce)').matches;
function dur(s) {
  s = Math.max(0, Math.round(s));
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min ${s % 60 ? (s % 60) + ' s' : ''}`.trim();
  return `${Math.floor(s / 3600)} h ${Math.round((s % 3600) / 60)} min`;
}
function ago(t) {
  const s = (Date.now() - new Date(t)) / 1000;
  if (s < 45) return 'just now';
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(t).toLocaleDateString();
}
const say = msg => { const el = $('#say'); el.textContent = ''; setTimeout(() => (el.textContent = msg), 60); };

// ---------- bridge ----------
const wv = window.chrome.webview;
const pending = new Map(), handlers = {};
let seq = 0;
wv.addEventListener('message', e => {
  const m = e.data;
  if (m.id) {
    const p = pending.get(m.id);
    if (!p) return;
    pending.delete(m.id);
    m.ok ? p.res(m.data) : p.rej(m.error);
  } else if (m.event) (handlers[m.event] || []).forEach(f => f(m.data));
});
const api = (cmd, args = {}) => new Promise((res, rej) => { const id = ++seq; pending.set(id, { res, rej }); wv.postMessage({ id, cmd, args }); });
const on = (ev, f) => (handlers[ev] ||= []).push(f);

// ---------- state ----------
const S = { state: null, findings: [], page: 'home', scan: null, result: null, stats: null, activity: [], audit: null, announced: 0 };
const settings = () => S.state?.settings || {};
const needsLook = () => S.findings.filter(f => f.status === 'open' || f.status === 'stopped');

const SEV = { danger: 'Danger', warning: 'Warning', info: 'Heads-up' };
const ACTION = { stop: ['Stop it', 'stop'], quarantine: ['Quarantine file', 'box'], open: ['Show in folder', 'open'], trust: ['I trust it', 'check'], dismiss: ['Dismiss', 'x'] };
const STATUS = { stopped: 'Stopped', quarantined: 'Quarantined', trusted: 'Trusted by you', dismissed: 'Dismissed', 'removed-by-av': 'Blocked by Defender' };
const SOURCE = { live: 'Running program', watch: 'Arrived in a game folder', scan: 'Found by a check' };
const SCOPE = { quick: 'your PC', folder: 'a folder', drive: 'a drive', full: 'every drive' };

// ---------- toasts & dialogs ----------
function toast(msg, { kind = 'ok', undo } = {}) {
  const t = document.createElement('div');
  t.className = `toast ${kind}`;
  t.innerHTML = `${icon(kind === 'error' ? 'warning' : 'check')}<span>${esc(msg)}</span>${undo ? `<button type="button" data-undo>${icon('undo')}Undo</button>` : ''}<button type="button" class="close" aria-label="Close message">${icon('x')}</button>`;
  $('#toasts').append(t);
  let timer;
  const close = () => t.remove();
  const arm = () => { clearTimeout(timer); timer = setTimeout(close, undo ? 9000 : kind === 'error' ? 9000 : 5000); };
  t.addEventListener('mouseenter', () => clearTimeout(timer));
  t.addEventListener('focusin', () => clearTimeout(timer));
  t.addEventListener('mouseleave', arm);
  $('.close', t).onclick = close;
  if (undo) $('[data-undo]', t).onclick = () => { close(); undo(); };
  arm();
}
const fail = e => toast(String(e), { kind: 'error' });

function confirmBox({ title, body, ok = 'OK', danger = false }) {
  const d = $('#confirm');
  d.innerHTML = `<form method="dialog"><h2 id="cTitle">${esc(title)}</h2><p>${esc(body)}</p>
    <div class="dlg-actions"><button class="btn ghost" value="no">Cancel</button><button class="btn ${danger ? 'danger' : 'primary'}" value="yes">${esc(ok)}</button></div></form>`;
  d.returnValue = '';
  d.showModal();
  $('button[value=yes]', d).focus();
  return new Promise(res => (d.onclose = () => res(d.returnValue === 'yes')));
}

async function pickDrive() {
  const drives = await api('drives');
  const d = $('#picker');
  d.innerHTML = `<form method="dialog"><h2 id="pTitle">Which drive?</h2><div class="drive-list">${drives.map(x => `
    <button class="drive" value="${esc(x.name)}">${icon('drive')}<strong>${esc(x.name.replace('\\', ''))}</strong><span>${esc(x.label || 'Local disk')}</span>
      <span class="meta">${num(x.freeGb)} GB free of ${num(x.totalGb)} GB</span>
      <span class="bar" aria-hidden="true"><i style="width:${x.totalGb ? Math.round((1 - x.freeGb / x.totalGb) * 100) : 0}%"></i></span></button>`).join('')}</div>
    <div class="dlg-actions"><button class="btn ghost" value="">Cancel</button></div></form>`;
  d.returnValue = '';
  d.showModal();
  return new Promise(res => (d.onclose = () => res(d.returnValue || null)));
}

// ---------- routing ----------
const PAGES = ['home', 'live', 'folders', 'spots', 'quarantine', 'settings'];
const TITLES = { home: 'Home', live: 'Live watch', folders: 'Game folders', spots: 'Startup & hiding spots', quarantine: 'Quarantine', settings: 'Settings' };
function go(page, focus = true) {
  if (!PAGES.includes(page)) page = 'home';
  S.page = page;
  $$('[data-view]').forEach(v => (v.hidden = v.dataset.view !== page));
  $$('.rail a').forEach(a => (a.dataset.page === page ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')));
  document.title = `${TITLES[page]} · Bouncer`;
  ({ home: renderHome, live: renderProcs, folders: renderFolders, spots: loadAudit, quarantine: renderQuarantine, settings: renderSettings })[page]();
  if (focus) $('#main').focus({ preventScroll: true });
  window.scrollTo(0, 0);
}
window.addEventListener('hashchange', () => go(location.hash.slice(1)));

// ---------- finding tickets ----------
function ticket(f) {
  const stopped = f.status === 'stopped';
  const acts = (f.actions || []).filter(a => !(stopped && a === 'stop'));
  const main = acts.find(a => a === 'stop' || a === 'quarantine') || acts[0];
  const btns = acts.map(a => {
    const [label, ic] = ACTION[a] || [a, 'info'];
    const cls = a === main ? (f.severity === 'danger' ? 'danger' : 'primary') : (a === 'open' || a === 'trust' || a === 'dismiss') ? 'ghost' : '';
    return `<button type="button" class="btn ${cls}" data-fa="${esc(a)}" data-id="${esc(f.id)}">${icon(ic)}${label}</button>`;
  }).join('');
  const sev = SEV[f.severity] ? f.severity : 'info';
  return `<article class="ticket sev-${sev}" aria-labelledby="t-${esc(f.id)}">
    <p class="sev">${icon(sev)}<span>${SEV[sev]}</span><span aria-hidden="true">·</span><span>${SOURCE[f.source] || ''}</span><time datetime="${esc(f.time)}">${ago(f.time)}</time></p>
    <h3 id="t-${esc(f.id)}">${esc(f.title)}</h3>
    ${stopped ? `<p class="state">${icon('check')}Stopped. The file is still on your PC.</p>` : ''}
    <p class="why">${esc(f.why)}</p>
    ${f.path ? `<p class="where"><span>File</span><code>${esc(f.path)}</code></p>` : ''}
    ${f.advice ? `<p class="advice"><strong>What to do:</strong> ${esc(f.advice)}</p>` : ''}
    <div class="actions">${btns}</div>
  </article>`;
}

async function findingAct(id, action, btn) {
  const f = S.findings.find(x => x.id === id);
  if (!f) return;
  if (action === 'trust' && !await confirmBox({
    title: `Trust ${fileName(f.path) || f.process}?`,
    body: 'Bouncer will stop warning you about this file. Only do this if you know where it came from.',
    ok: 'Trust it'
  })) return;
  btn.disabled = true;
  try {
    const r = await api('findingAction', { id, action });
    Object.assign(f, r.finding);
    if (r.message) toast(r.message, r.undo ? { undo: () => api('quarantineRestore', { id: r.undo }).then(x => { f.status = 'trusted'; renderFindings(); toast(`Put back at ${x.path}. Bouncer will trust it from now on.`); }, fail) } : {});
    renderFindings();
    // keep keyboard users in the list instead of dropping focus to <body>
    if (!document.body.contains(btn)) ($('#openSlot .ticket .btn') || $('#doorSlot .btn'))?.focus();
  } catch (e) { fail(e); btn.disabled = false; }
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-fa]');
  if (b) findingAct(b.dataset.id, b.dataset.fa, b);
});

// ---------- home ----------
function renderHome() { renderHero(); renderDoor(); renderNudge(); renderFindings(); renderGauges(); }

function renderHero() {
  const n = needsLook().length;
  const badge = $('#homeBadge');
  badge.hidden = !(n || S.scan);
  badge.className = S.scan ? 'badge scanning' : 'badge';
  badge.textContent = S.scan ? '' : n;
  badge.setAttribute('aria-label', S.scan ? 'check running' : `${n} need a look`);
  const last = S.result || S.state?.lastScan;
  const title = n ? `${plural(n, 'thing')} need${n === 1 ? 's' : ''} a look` : S.scan ? 'Checking…' : 'All clear';
  const lede = n
    ? 'Bouncer stopped these at the door. Each one says what it is and what to do about it.'
    : S.scan ? 'Bouncer is going through your files. You can keep using your PC.'
    : last && !last.cancelled ? `Last check found nothing suspicious in ${plural(last.checked, 'file')}. Bouncer keeps watching running programs${settings().watchedFolders?.length ? ' and your game folders' : ''}.`
    : 'Bouncer is watching running programs. Run a check to look through your files too.';
  const slot = $('#heroSlot');
  const old = $('.neon', slot)?.textContent;
  slot.innerHTML = `<header class="hero ${n ? 'alert' : ''}">
    <p class="eyebrow">Door status</p>
    <h1 class="neon" id="heroTitle">${esc(title)}</h1>
    <p class="lede">${esc(lede)}</p></header>`;
  if (old && old !== title && !calm) $('.neon', slot).classList.add('flick');
}

function renderDoor() {
  const slot = $('#doorSlot');
  if (S.scan) {
    if (!$('#rope', slot)) slot.innerHTML = scanPanel();
    updateScan(S.scan);
  } else if (S.result) slot.innerHTML = resultPanel(S.result);
  else slot.innerHTML = `<section class="door" aria-labelledby="h-door">
      <h2 id="h-door" class="sr-only">Check for threats</h2>
      <button type="button" class="btn primary xl" data-scan="quick">${icon('scan')}Check my PC</button>
      <p class="hint">Looks through your game folders, Downloads, Temp, startup items and every running program. Usually 1 to 5 minutes.</p>
      <div class="alt"><span>Or check</span>
        <button type="button" class="btn" data-scan="folder">${icon('folder')}A folder…</button>
        <button type="button" class="btn" data-scan="drive">${icon('drive')}A drive…</button>
        <button type="button" class="btn" data-scan="full">${icon('pc')}Everything</button>
      </div></section>`;
}

function scanPanel() {
  const s = S.scan;
  const what = s.path ? fileName(s.path.replace(/\\$/, '')) || s.path : SCOPE[s.scope];
  return `<section class="scan" aria-labelledby="h-scan">
    <div class="scan-head"><h2 id="h-scan">Checking ${esc(what)}</h2><button type="button" class="btn" id="scanCancel">${icon('x')}Stop checking</button></div>
    <div class="belt" aria-hidden="true"><div class="chips" id="chips"></div><div class="beam"></div></div>
    <div class="rope-row">
      <span class="post" aria-hidden="true"></span>
      <div class="rope counting" id="rope" role="progressbar" aria-labelledby="h-scan" aria-valuemin="0" aria-valuemax="100">
        <svg viewBox="0 0 600 64" preserveAspectRatio="none" aria-hidden="true">
          <path class="slack" d="M2 8 Q300 70 598 8"/>
          <path class="fill" id="ropeFill" pathLength="100" d="M2 8 Q300 70 598 8" style="stroke-dasharray:0 100"/>
          <path class="twist" pathLength="100" d="M2 8 Q300 70 598 8"/>
        </svg>
      </div>
      <span class="post" aria-hidden="true"></span>
    </div>
    <dl class="tally">
      <div class="pct-wrap"><dt>Done</dt><dd class="pct" id="tPct">0%</dd></div>
      <div><dt>Checked</dt><dd id="tChecked">0</dd></div>
      <div><dt>To check</dt><dd id="tTotal">…</dd></div>
      <div><dt>Problems</dt><dd id="tThreats">0</dd></div>
      <div><dt>Time left</dt><dd id="tEta">…</dd></div>
    </dl>
    <p class="current"><span id="tPhase">Finding files</span><code id="tCurrent"></code></p>
  </section>`;
}

let lastChip = 0, lastThreats = 0;
function updateScan(p) {
  if (!$('#rope')) return;
  const counting = p.phase === 'finding';
  const pct = p.total ? Math.min(100, (p.checked / p.total) * 100) : 0;
  const rope = $('#rope');
  rope.classList.toggle('counting', counting);
  $('#ropeFill').style.strokeDasharray = counting ? '14 100' : `${pct} 100`;
  if (counting) { rope.removeAttribute('aria-valuenow'); rope.setAttribute('aria-valuetext', `Finding files, ${num(p.found)} so far`); }
  else { rope.setAttribute('aria-valuenow', Math.floor(pct)); rope.setAttribute('aria-valuetext', `${Math.floor(pct)} percent, ${num(p.checked)} of ${num(p.total)} files`); }
  $('#tPct').textContent = counting ? '…' : `${Math.floor(pct)}%`;
  $('#tChecked').textContent = num(p.checked);
  $('#tTotal').textContent = counting ? num(p.found) : num(p.total);
  $('#tThreats').textContent = num(p.threats);
  $('#tThreats').classList.toggle('bad', p.threats > 0);
  $('#tEta').textContent = counting ? 'Counting' : p.eta == null ? 'Working it out' : p.eta < 5 ? 'Almost done' : dur(p.eta);
  $('#tPhase').textContent = counting ? 'Finding files in' : 'Checking';
  $('#tCurrent').textContent = p.current || '';
  if (!counting && Math.floor(pct / 25) > S.announced) { S.announced = Math.floor(pct / 25); say(`${S.announced * 25} percent checked`); }
  // file chips riding under the beam; a chip turns red when a problem was just found
  const now = performance.now();
  if (!calm && p.current && now - lastChip > 520) {
    lastChip = now;
    const c = document.createElement('span');
    c.className = 'chip' + (p.threats > lastThreats ? ' bounced' : '');
    c.textContent = fileName(p.current);
    c.addEventListener('animationend', () => c.remove());
    $('#chips').append(c);
  }
  lastThreats = p.threats;
}

function resultPanel(r) {
  const bad = r.threats > 0;
  const head = r.cancelled ? 'You stopped the check' : bad ? `Found ${plural(r.threats, 'problem')}` : 'Nothing suspicious found';
  return `<section class="result ${bad ? 'bad' : 'good'}" aria-labelledby="h-result" tabindex="-1" id="resultBox">
    <div class="stamp" aria-hidden="true">${bad ? 'Bounced' : r.cancelled ? 'Paused' : 'Cleared'}</div>
    <h2 id="h-result">${esc(head)}</h2>
    <p>Checked ${plural(r.checked, 'file')} in ${dur(r.seconds)}.${bad ? ' They are listed below with what to do.' : ''}
      ${r.skipped ? ` ${plural(r.skipped, 'file')} couldn't be opened (usually in use or protected by Windows) and ${r.skipped === 1 ? 'was' : 'were'} skipped.` : ''}</p>
    <p class="fine">Every program file was checked by Microsoft Defender's engine and by Bouncer's own rules for miners, fake Windows files and disguised programs.</p>
    <div class="actions"><button type="button" class="btn primary" id="resultOk">${bad ? 'See what to do' : 'Done'}</button></div>
  </section>`;
}

function renderNudge() {
  $('#nudgeSlot').innerHTML = settings().watchedFolders?.length ? '' : `<aside class="nudge" aria-labelledby="h-nudge">${icon('folder')}
    <div><strong id="h-nudge">Tell Bouncer where your games go</strong><p>Add the folder you install or unzip games into. Every new program that lands there gets checked straight away.</p></div>
    <button type="button" class="btn" data-add-folder>${icon('plus')}Add a game folder</button></aside>`;
}

function renderFindings() {
  const open = needsLook().sort((a, b) => (a.severity === 'danger' ? -1 : 0) - (b.severity === 'danger' ? -1 : 0));
  $('#openSlot').innerHTML = open.length ? `<section aria-labelledby="h-open"><h2 id="h-open">Needs a look</h2><div class="cards">${open.map(ticket).join('')}</div></section>` : '';
  const done = S.findings.filter(f => !(f.status === 'open' || f.status === 'stopped')).slice(0, 6);
  $('#recentSlot').innerHTML = done.length ? `<section class="recent" aria-labelledby="h-recent">
    <div class="section-head"><h2 id="h-recent">Handled</h2><button type="button" class="btn ghost small" id="clearHandled">Clear this list</button></div>
    <ul>${done.map(f => `<li>${icon(f.status === 'quarantined' ? 'box' : f.status === 'trusted' ? 'check' : f.status === 'removed-by-av' ? 'shield' : 'x')}
      <span>${esc(f.title)}<br><span class="muted" style="font-size:14px">${ago(f.time)}</span></span><span class="tag">${esc(STATUS[f.status] || f.status)}</span></li>`).join('')}</ul></section>` : '';
  renderHero(); // also keeps the rail badge right when another page is open
}

// ---------- gauges (home + live) ----------
function renderGauges() {
  $$('[data-gauges]').forEach(g => {
    if (g.childElementCount) return;
    g.innerHTML = `
      <div class="gauge"><span class="g-label">Processor</span><span class="g-val" data-g="cpu">–</span><span class="bar" aria-hidden="true"><i data-gb="cpu"></i></span></div>
      <div class="gauge"><span class="g-label">Graphics card</span><span class="g-val" data-g="gpu">–</span><span class="bar" aria-hidden="true"><i data-gb="gpu"></i></span></div>
      <div class="gauge"><span class="g-label">You</span><span class="g-val" data-g="idle">–</span><span class="g-sub">Hidden miners wait until you step away</span></div>
      <div class="gauge"><span class="g-label">Watching</span><span class="g-val" data-g="watching">–</span><span class="g-sub" data-g="folders"></span></div>`;
  });
  if (S.stats) updateGauges(S.stats);
}
function updateGauges(st) {
  const away = st.idle >= (settings().idleMinutes || 2) * 60;
  const set = (k, v) => $$(`[data-g=${k}]`).forEach(e => (e.textContent = v));
  set('cpu', `${Math.round(st.cpu)}%`);
  set('gpu', `${Math.round(st.gpu)}%`);
  set('idle', away ? `Away ${dur(st.idle)}` : 'Active');
  set('watching', num(st.watching));
  set('folders', `programs${st.folders ? ` and ${plural(st.folders, 'game folder')}` : ', no game folders yet'}`);
  $$('[data-gb]').forEach(b => { const v = st[b.dataset.gb]; b.style.width = `${Math.min(100, v)}%`; b.classList.toggle('hot', v >= 80); });
}

// ---------- live ----------
async function renderProcs() {
  renderGauges();
  const body = $('#procRows');
  const table = body.closest('.table-wrap');
  const busy = table.contains(document.activeElement) || table.matches(':hover');
  $('#procPaused').hidden = !busy;
  if (busy) return; // re-drawing rows under the pointer or keyboard focus would move things while you aim
  const list = await api('processes');
  const flagged = new Set(needsLook().map(f => f.pid).filter(Boolean));
  body.innerHTML = list.map(p => {
    const pub = p.signed ? `<span class="pub ok">${icon('check')}Signed</span>`
      : p.risky ? `<span class="pub risky">${icon('warning')}<span>No signature<small>runs from a user folder</small></span></span>`
      : `<span class="pub no">${icon('info')}No signature</span>`;
    const load = (v, label) => `<span class="load"><span>${v.toFixed(v < 10 ? 1 : 0)}%</span><span class="bar" role="img" aria-label="${label} ${Math.round(v)} percent"><i style="width:${Math.min(100, v)}%" class="${v >= 80 ? 'hot' : ''}"></i></span></span>`;
    return `<tr class="${flagged.has(p.pid) ? 'flag' : ''}">
      <td class="name"><strong>${esc(p.name)}</strong><code title="${esc(p.path || '')}">${esc(p.path || 'Location hidden by Windows')}</code></td>
      <td>${load(p.cpu, 'Processor')}</td><td>${load(p.gpu, 'Graphics')}</td><td>${pub}</td>
      <td><span class="acts">${p.path ? `<button type="button" class="btn ghost small" data-open="${esc(p.path)}" aria-label="Show ${esc(p.name)} in folder">${icon('open')}</button>` : ''}
        <button type="button" class="btn small" data-stop="${p.pid}" data-name="${esc(p.name)}">${icon('stop')}Stop</button></span></td></tr>`;
  }).join('') || `<tr><td colspan="5" class="muted">No programs to show.</td></tr>`;
}
document.addEventListener('click', async e => {
  const stop = e.target.closest('[data-stop]');
  if (stop) {
    const name = stop.dataset.name;
    if (!await confirmBox({ title: `Stop ${name}?`, body: 'Unsaved work in it will be lost. If it starts again by itself, check Startup & hiding spots.', ok: 'Stop it', danger: true })) return;
    try { await api('stopProcess', { pid: +stop.dataset.stop }); toast(`Stopped ${name}.`); renderProcs(); } catch (err) { fail(err); }
  }
  const open = e.target.closest('[data-open]');
  if (open) api('openLocation', { path: open.dataset.open }).catch(fail);
});

// ---------- folders ----------
function renderFolders() {
  const list = settings().watchedFolders || [];
  $('#folderSlot').innerHTML = list.length ? `
    <div class="folder-tools"><button type="button" class="btn primary" data-add-folder>${icon('plus')}Add a game folder</button></div>
    <ul class="folders">${list.map(p => `<li>${icon('folder')}
      <span class="f-name"><strong>${esc(fileName(p) || p)}</strong><code>${esc(p)}</code></span>
      <span class="live-dot">Watching</span>
      <span class="actions" style="margin:0">
        <button type="button" class="btn small" data-folder-scan="${esc(p)}">${icon('scan')}Check now</button>
        <button type="button" class="btn small" data-sandbox="${esc(p)}">${icon('sandbox')}Try in Sandbox</button>
        <button type="button" class="btn ghost small" data-unwatch="${esc(p)}">Stop watching</button>
      </span></li>`).join('')}</ul>`
    : `<div class="empty"><strong>No game folders yet</strong><span>Pick the folder where your game installers and repacks unpack to, for example <code>D:\\Games</code>.</span>
       <button type="button" class="btn primary" data-add-folder>${icon('plus')}Add a game folder</button></div>`;
  renderFeed();
}
function renderFeed() {
  const feed = $('#feed');
  if (!feed) return;
  feed.innerHTML = S.activity.length ? S.activity.map(a => `<li class="${a.state === 'clean' ? 'ok' : a.state === 'flagged' ? 'bad' : 'wait'}">
      ${icon(a.state === 'clean' ? 'check' : a.state === 'flagged' ? 'danger' : 'scan')}
      <span><code title="${esc(a.path)}">${esc(a.name)}</code> <span class="muted">${a.state === 'clean' ? 'looks fine' : a.state === 'flagged' ? 'flagged, see Home' : 'checking…'}</span></span>
      <time>${new Date(a.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</time></li>`).join('')
    : `<li class="muted" style="display:block">Nothing new yet. Start an install or unzip into a game folder and you'll see each file here as it's checked.</li>`;
}
async function addFolder() {
  const path = await api('pickFolder');
  if (!path) return;
  try {
    S.state.settings.watchedFolders = await api('watchAdd', { path });
    toast(`Watching ${fileName(path) || path}. New programs there get checked as they land.`);
    renderNudge(); if (S.page === 'folders') renderFolders();
  } catch (e) { fail(e); }
}
async function sandboxFor(path) {
  try {
    const { available } = await api('sandbox');
    if (available) {
      await api('sandboxOpen', { path });
      toast('Opening Windows Sandbox. The folder is on its desktop as "To check": read-only, internet off.');
      return;
    }
    if (await confirmBox({
      title: 'Windows Sandbox is off',
      body: 'Windows Sandbox is a throwaway copy of Windows that comes with Windows 11 Pro. Whatever you run inside it vanishes when you close it, so a bad installer can\'t touch your real PC.\n\nTurning it on needs administrator permission and a restart.',
      ok: 'Turn it on'
    })) { const r = await api('sandboxEnable'); toast(r.message, { kind: r.ok ? 'ok' : 'error' }); }
  } catch (e) { fail(e); }
}
document.addEventListener('click', async e => {
  const t = e.target;
  if (t.closest('[data-add-folder]')) return addFolder();
  const scanBtn = t.closest('[data-folder-scan]');
  if (scanBtn) return startScan('folder', scanBtn.dataset.folderScan);
  const sb = t.closest('[data-sandbox]');
  if (sb) return sandboxFor(sb.dataset.sandbox);
  const un = t.closest('[data-unwatch]');
  if (un) {
    const p = un.dataset.unwatch;
    try { S.state.settings.watchedFolders = await api('watchRemove', { path: p }); renderFolders(); toast(`Stopped watching ${fileName(p)}.`); } catch (err) { fail(err); }
  }
});

// ---------- scans ----------
async function startScan(scope, path = null) {
  if (S.scan) return toast('A check is already running.', { kind: 'error' });
  try {
    if (scope === 'folder' && !path) { path = await api('pickFolder'); if (!path) return; }
    if (scope === 'drive') { path = await pickDrive(); if (!path) return; }
    if (scope === 'full' && !await confirmBox({ title: 'Check every drive?', body: 'This looks at every program file on every drive. It can take an hour or more on big drives. You can keep using your PC and stop it any time.', ok: 'Start full check' })) return;
    await api('scanStart', { scope, path });
    S.scan = { scope, path, phase: 'finding', found: 0, checked: 0, total: 0, threats: 0, current: '' };
    S.result = null; S.announced = 0; lastThreats = 0;
    if (S.page !== 'home') location.hash = 'home';
    else { renderDoor(); renderHero(); }
    say(`Check started on ${scope === 'folder' || scope === 'drive' ? path : SCOPE[scope]}`);
    $('#scanCancel')?.focus();
  } catch (e) { fail(e); }
}
document.addEventListener('click', e => {
  const b = e.target.closest('[data-scan]');
  if (b) startScan(b.dataset.scan);
  if (e.target.closest('#scanCancel')) { api('scanCancel'); $('#scanCancel').disabled = true; $('#tPhase').textContent = 'Stopping…'; }
  if (e.target.closest('#resultOk')) {
    const bad = S.result?.threats > 0;
    S.result = null; renderDoor();
    (bad ? $('#openSlot .ticket .btn') : $('[data-scan=quick]'))?.focus();
  }
  if (e.target.closest('#clearHandled')) api('clearHandled').then(() => { S.findings = needsLook(); renderFindings(); }, fail);
});

// ---------- startup & hiding spots ----------
async function loadAudit() {
  const slot = $('#spotsSlot');
  slot.setAttribute('aria-busy', 'true');
  slot.innerHTML = `<div class="loading"><span class="spinner" aria-hidden="true"></span>Looking through startup entries, scheduled tasks, services and Defender settings…</div>`;
  try { S.audit = await api('audit'); renderAudit(); } catch (e) { slot.innerHTML = `<p class="muted">${esc(e)}</p>`; }
  slot.setAttribute('aria-busy', 'false');
}
function renderAudit() {
  const { startup, defender: d, disabled } = S.audit;
  const odd = startup.filter(x => x.risk !== 'ok');
  const fine = startup.filter(x => x.risk === 'ok');
  const row = x => `<li class="risk-${esc(x.risk)}">${icon(x.risk === 'danger' ? 'danger' : x.risk === 'look' ? 'warning' : x.risk === 'missing' ? 'x' : 'check')}
    <span class="r-main"><span class="where-tag">${esc(x.where)}</span><strong>${esc(x.name)}</strong><code title="${esc(x.command)}">${esc(x.command)}</code><span class="reason">${esc(x.reason)}</span></span>
    <span class="r-acts">${x.path && x.risk !== 'missing' ? `<button type="button" class="btn ghost small" data-open="${esc(x.path)}">${icon('open')}<span class="sr-only">Show ${esc(x.name)} in folder</span></button>` : ''}
      ${x.canDisable ? `<button type="button" class="btn small ${x.risk === 'danger' ? 'danger' : ''}" data-disable="${esc(x.id)}" data-name="${esc(x.name)}">Don't start this</button>` : ''}</span></li>`;
  const excl = d.exclusions;
  $('#spotsSlot').innerHTML = `
    <section class="card" aria-labelledby="h-def">
      <h2 id="h-def">Microsoft Defender</h2>
      ${!d.available ? `<p class="status-line bad">${icon('warning')}${esc(d.exclusionsNote)}</p>`
        : d.realTime ? `<p class="status-line good">${icon('shield')}Real-time protection is on.${d.signatureAge != null ? ` Virus definitions are ${d.signatureAge === '0' ? 'from today' : d.signatureAge + ' day(s) old'}.` : ''}</p>`
        : `<p class="status-line bad">${icon('warning')}Real-time protection is off. If you turned it off to unpack a game, turn it back on now.</p><div><button type="button" class="btn primary" data-winsec>${icon('open')}Open Windows Security</button></div>`}
      ${d.available ? `<h3>Exclusions: places Defender skips</h3>
        ${excl == null ? `<p class="muted">${esc(d.exclusionsNote)}</p><div><button type="button" class="btn small" data-admin>Restart as admin to see them</button></div>`
          : excl.length ? `<p class="muted">Miners add these so the antivirus never looks at them. Remove any you didn't add yourself.</p><ul class="rows">${excl.map(e => { const [kind, value] = e.split('|'); return `<li class="risk-look">${icon('warning')}
              <span class="r-main"><span class="where-tag">${esc(kind)}</span><code>${esc(value)}</code></span>
              <span class="r-acts"><button type="button" class="btn small" data-unexclude="${esc(value)}" data-kind="${esc(kind)}">Remove</button></span></li>`; }).join('')}</ul>`
          : `<p class="status-line good">${icon('check')}No exclusions. Defender checks everywhere.</p>`}` : ''}
    </section>
    <section class="card" aria-labelledby="h-start">
      <h2 id="h-start">Starts with Windows</h2>
      ${odd.length ? `<ul class="rows">${odd.map(row).join('')}</ul>` : `<p class="status-line good">${icon('check')}Nothing unusual starts with Windows.</p>`}
      ${fine.length ? `<details class="more"><summary>Show ${plural(fine.length, 'normal entry', 'normal entries')}</summary><ul class="rows">${fine.map(row).join('')}</ul></details>` : ''}
    </section>
    ${disabled.length ? `<section class="card" aria-labelledby="h-dis"><h2 id="h-dis">Turned off by Bouncer</h2><ul class="rows">${disabled.map((x, i) => `<li class="risk-ok">${icon('x')}
      <span class="r-main"><strong>${esc(x.name)}</strong><code>${esc(x.value)}</code></span>
      <span class="r-acts"><button type="button" class="btn small" data-restore-startup="${i}">Turn back on</button></span></li>`).join('')}</ul></section>` : ''}`;
}
$('#auditRefresh').addEventListener('click', loadAudit);
document.addEventListener('click', async e => {
  const t = e.target;
  const dis = t.closest('[data-disable]');
  if (dis) {
    if (!await confirmBox({ title: `Stop "${dis.dataset.name}" starting with Windows?`, body: 'It stays installed; it just won\'t start by itself. Registry entries can be turned back on from this page.', ok: 'Don\'t start it' })) return;
    try { await api('startupDisable', { id: dis.dataset.disable }); toast(`${dis.dataset.name} won't start with Windows any more.`); loadAudit(); } catch (err) { fail(err); }
  }
  const rs = t.closest('[data-restore-startup]');
  if (rs) { try { await api('startupRestore', { index: +rs.dataset.restoreStartup }); toast('Turned back on.'); loadAudit(); } catch (err) { fail(err); } }
  const ux = t.closest('[data-unexclude]');
  if (ux) {
    if (!await confirmBox({ title: 'Remove this exclusion?', body: `Defender will start checking ${ux.dataset.unexclude} again. Windows will ask for administrator permission.`, ok: 'Remove it' })) return;
    try { const r = await api('removeExclusion', { kind: ux.dataset.kind, value: ux.dataset.unexclude }); toast(r.message, { kind: r.ok ? 'ok' : 'error' }); if (r.ok) loadAudit(); } catch (err) { fail(err); }
  }
  if (t.closest('[data-winsec]')) api('openWindowsSecurity').catch(fail);
  if (t.closest('[data-admin]')) api('restartAsAdmin').catch(fail);
});

// ---------- quarantine ----------
async function renderQuarantine() {
  const slot = $('#qSlot');
  try {
    const items = await api('quarantine');
    slot.innerHTML = items.length ? `<ul class="rows card">${items.map(q => `<li class="risk-danger">${icon('box')}
        <span class="r-main"><strong>${esc(fileName(q.originalPath))}</strong><code title="${esc(q.originalPath)}">${esc(q.originalPath)}</code>
          <span class="reason">${esc(q.reason)} · ${new Date(q.when).toLocaleString()} · ${num(Math.ceil(q.size / 1024))} KB</span></span>
        <span class="r-acts"><button type="button" class="btn small" data-q-restore="${esc(q.id)}" data-name="${esc(fileName(q.originalPath))}">${icon('undo')}Put back</button>
          <button type="button" class="btn small ghost" data-q-delete="${esc(q.id)}" data-name="${esc(fileName(q.originalPath))}">Delete for good</button></span></li>`).join('')}</ul>`
      : `<div class="empty"><strong>Quarantine is empty</strong><span>When you quarantine a file it's locked away here, unable to run, until you put it back or delete it.</span></div>`;
  } catch (e) { slot.innerHTML = `<p class="muted">${esc(e)}</p>`; }
}
document.addEventListener('click', async e => {
  const r = e.target.closest('[data-q-restore]');
  if (r) {
    if (!await confirmBox({ title: `Put ${r.dataset.name} back?`, body: 'It goes back where it was and Bouncer will trust it from then on. Only do this if you\'re sure it\'s safe.', ok: 'Put it back' })) return;
    try { const x = await api('quarantineRestore', { id: r.dataset.qRestore }); toast(`Put back at ${x.path}.`); renderQuarantine(); } catch (err) { fail(err); }
  }
  const d = e.target.closest('[data-q-delete]');
  if (d) {
    if (!await confirmBox({ title: `Delete ${d.dataset.name} for good?`, body: 'This can\'t be undone.', ok: 'Delete it', danger: true })) return;
    try { await api('quarantineDelete', { id: d.dataset.qDelete }); toast(`Deleted ${d.dataset.name}.`); renderQuarantine(); } catch (err) { fail(err); }
  }
});

// ---------- settings ----------
function renderSettings() {
  const s = settings();
  const sw = (key, title, desc) => `<li><div><span class="s-title" id="l-${key}">${title}</span><p id="d-${key}">${desc}</p></div>
    <button type="button" class="switch" role="switch" aria-checked="${!!s[key]}" aria-labelledby="l-${key}" aria-describedby="d-${key}" data-setting="${key}"></button></li>`;
  const admin = S.state?.admin;
  $('#setSlot').innerHTML = `
    <ul class="set-list">
      ${sw('startWithWindows', 'Start with Windows', 'Bouncer opens quietly in the tray when you sign in, so it\'s watching before you start an install.')}
      ${sw('closeToTray', 'Keep watching when I close the window', 'Closing the window leaves Bouncer in the tray. Right-click the tray icon to quit.')}
      ${sw('notifications', 'Show notifications', 'A Windows notification pops up when something needs a look.')}
      ${sw('autoStop', 'Stop obvious threats automatically', 'Off by default. When on, Bouncer stops programs that pretend to be part of Windows or are clearly mining, without asking first. It never deletes files on its own.')}
      <li><div><label class="s-title" for="idleSel">Count me as away after</label><p>Hidden miners wait until you stop using the PC. Bouncer gets stricter once you've been away this long.</p></div>
        <select id="idleSel">${[1, 2, 5, 10, 15].map(m => `<option value="${m}" ${s.idleMinutes === m ? 'selected' : ''}>${m} minute${m > 1 ? 's' : ''}</option>`).join('')}</select></li>
    </ul>
    <section class="card" aria-labelledby="h-admin">
      <h2 id="h-admin">Permissions</h2>
      ${admin ? `<p class="status-line good">${icon('shield')}Running as administrator. Bouncer can see and stop everything.</p>`
        : `<p class="status-line">${icon('info')}Running with normal rights. Some system programs and Defender's exclusion list are only visible to administrators.</p><div><button type="button" class="btn" data-admin>Restart as admin</button></div>`}
    </section>
    <section class="card" aria-labelledby="h-trust">
      <h2 id="h-trust">Files you trust</h2>
      ${s.trusted?.length ? `<ul class="rows">${s.trusted.map(p => `<li class="risk-ok">${icon('check')}<span class="r-main"><strong>${esc(fileName(p))}</strong><code>${esc(p)}</code></span>
        <span class="r-acts"><button type="button" class="btn small ghost" data-untrust="${esc(p)}">Stop trusting</button></span></li>`).join('')}</ul>`
        : `<p class="muted">None yet. When you press "I trust it" on a warning, the file shows up here.</p>`}
    </section>
    <section class="card" aria-labelledby="h-about">
      <h2 id="h-about">About</h2>
      <p>Bouncer ${esc(S.state?.version || '')}. Files are checked by Microsoft Defender's engine (through Windows' scan interface), plus Bouncer's own rules for miners and hidden programs. Nothing is uploaded anywhere.</p>
      <p class="muted">${S.state?.amsi ? 'Defender engine: connected.' : 'Defender engine: not available. Another antivirus may be in charge, so Bouncer relies on its own rules only.'}</p>
      <p><a href="https://github.com/qatada16/bouncer" target="_blank" rel="noopener">Source code and updates on GitHub</a></p>
    </section>`;
  $('#idleSel').onchange = e => saveSetting('idleMinutes', +e.target.value);
}
async function saveSetting(key, value) {
  try { S.state.settings = await api('setting', { key, value }); return true; } catch (e) { fail(e); return false; }
}
document.addEventListener('click', async e => {
  const sw = e.target.closest('[data-setting]');
  if (sw) {
    const v = sw.getAttribute('aria-checked') !== 'true';
    sw.setAttribute('aria-checked', v); // instant feedback; reverted if saving fails
    if (!await saveSetting(sw.dataset.setting, v)) sw.setAttribute('aria-checked', !v);
  }
  const ut = e.target.closest('[data-untrust]');
  if (ut) { try { await api('trustRemove', { path: ut.dataset.untrust }); S.state.settings.trusted = S.state.settings.trusted.filter(p => p !== ut.dataset.untrust); renderSettings(); toast('Bouncer will check that file again.'); } catch (err) { fail(err); } }
});

// ---------- rail footer ----------
function renderRailFoot() {
  const st = S.state;
  $('#railFoot').innerHTML = `
    <span class="line ${st.amsi ? 'good' : 'bad'}">${icon(st.amsi ? 'shield' : 'warning')}<span>${st.amsi ? 'Defender engine connected' : 'Defender engine unavailable'}</span></span>
    ${st.admin ? '' : `<span class="line">${icon('info')}<span>Normal rights. <button type="button" class="linkish" data-admin>Restart as admin</button></span></span>`}
    <span>Version ${esc(st.version || '')}</span>`;
}

// ---------- live events ----------
on('finding', f => {
  const i = S.findings.findIndex(x => x.id === f.id);
  i >= 0 ? (S.findings[i] = f) : S.findings.unshift(f);
  renderFindings();
  if (f.severity !== 'info' && !S.scan) say(`Needs a look: ${f.title}`);
});
on('scanProgress', p => {
  S.scan = { ...(S.scan || { scope: 'quick' }), ...p };
  if (S.page === 'home' && !$('#rope')) { renderDoor(); renderHero(); }
  updateScan(S.scan);
});
on('scanDone', r => {
  S.scan = null; S.result = r;
  renderHero();
  if (S.page === 'home') { renderDoor(); $('#resultBox')?.focus(); }
  say(r.cancelled ? `Check stopped after ${plural(r.checked, 'file')}.` : r.threats ? `Check finished. Found ${plural(r.threats, 'problem')}.` : `Check finished. Nothing suspicious in ${plural(r.checked, 'file')}.`);
});
on('stats', st => {
  S.stats = st;
  updateGauges(st);
  if (S.page === 'live') renderProcs();
});
on('watchActivity', a => {
  const i = S.activity.findIndex(x => x.path === a.path);
  if (i >= 0) S.activity.splice(i, 1);
  S.activity.unshift(a);
  S.activity.length = Math.min(S.activity.length, 60);
  if (S.page === 'folders') renderFeed();
});
on('command', c => {
  if (c === 'quickScan') { location.hash = 'home'; startScan('quick'); }
  if (c === 'showAlerts') { location.hash = 'home'; setTimeout(() => $('#openSlot .ticket .btn')?.focus(), 50); }
});

// ---------- start ----------
(async () => {
  try {
    [S.state, S.findings] = await Promise.all([api('state'), api('findings')]);
    S.stats = S.state.stats;
    if (S.state.scanning) S.scan = { scope: 'quick', phase: 'finding', found: 0, checked: 0, total: 0, threats: 0 };
    renderRailFoot();
    renderHero();
    go(location.hash.slice(1) || 'home', false);
  } catch (e) {
    document.body.insertAdjacentHTML('afterbegin', `<p role="alert" style="padding:20px;background:var(--velvet);color:#fff">Bouncer's engine didn't answer: ${esc(e)}</p>`);
  }
})();
