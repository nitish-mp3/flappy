'use strict';
// Shared state, requests, feedback, validation, the side panel, routing and the status line.
const $ = id => document.getElementById(id);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const when = t => t ? new Date(t * 1000).toLocaleString() : 'never';
const clock = t => { const d = new Date(t * 1000); return d.toLocaleTimeString([], {hour12: false}) + '.' + String(d.getMilliseconds()).padStart(3, '0'); };
const ago = s => s < 60 ? Math.max(0, Math.round(s)) + ' s ago' : s < 3600 ? Math.round(s / 60) + ' min ago' : s < 86400 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago';
const ms = v => v == null ? 'no data yet' : v + ' ms';
const plural = (n, one, many = one + 's') => `${n.toLocaleString()} ${n === 1 ? one : many}`;

const app = {names: {}, config: null, saved: null, dirty: false, status: {}, runtime: {interfaces: []}, traffic: {}, engine: {}, dpts: {}, importing: false, restarting: 0};
const views = {};       // name -> {title, hint, render(el), poll?, every?, key?}
let current = null, pollTimer = 0, renderCount = 0;

async function api(path, body, options) {
  const request = options || (body === undefined ? {cache: 'no-store'} :
    {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  let response, data;
  try { response = await fetch('api/' + path, request); }
  catch { throw new Error('Cannot reach Flappy. Check that the add-on is running.'); }
  try { data = await response.json(); } catch { throw new Error(`Flappy did not answer (HTTP ${response.status})`); }
  if (!response.ok || (data.error && !('timestamp' in data))) throw new Error(data.error || 'Request failed');
  return data;
}

// One change at a time, so a second click never sends an outdated revision.
let chain = Promise.resolve();
const queued = task => (chain = chain.then(task, task));

// ── Feedback ────────────────────────────────────────────────────────
function toast(message, {tone = 'ok', undo} = {}) {
  const item = document.createElement('div');
  item.className = 'toast ' + tone;
  item.setAttribute('role', tone === 'error' ? 'alert' : 'status');
  item.innerHTML = `<span>${esc(message)}</span>${undo ? '<button class="undo">Undo</button>' : ''}<button class="x" aria-label="Dismiss">✕</button>`;
  if (undo) { item.dataset.undo = '1'; item.querySelector('.undo').onclick = () => { item.remove(); undo(); }; }
  item.querySelector('.x').onclick = () => item.remove();
  let timer;
  const later = () => timer = setTimeout(() => item.remove(), tone === 'error' ? 12000 : undo ? 9000 : 4500);
  item.onmouseenter = item.onfocusin = () => clearTimeout(timer);
  item.onmouseleave = item.onfocusout = later;
  later();
  const stack = $('toasts');
  stack.append(item);
  while (stack.children.length > 3) stack.firstElementChild.remove();
}
const failed = error => toast(error.message || String(error), {tone: 'error'});
const dropUndo = () => document.querySelectorAll('.toast[data-undo]').forEach(t => t.remove());

// Shows that a button is working, blocks a second click and reports failure.
async function busy(button, label, task) {
  if (button.getAttribute('aria-busy') === 'true') return;
  const before = button.innerHTML;
  button.setAttribute('aria-busy', 'true'); button.disabled = true; button.textContent = label;
  try { return await task(); }
  catch (e) { failed(e); }
  finally { button.removeAttribute('aria-busy'); button.disabled = false; button.innerHTML = before; }
}

// The first click asks, the second one acts. Used where a mistake costs something.
function confirmClick(button, question, action) {
  if (button.dataset.armed) {
    clearTimeout(button.disarm); delete button.dataset.armed; button.innerHTML = button.label;
    return action(button);
  }
  button.label = button.innerHTML; button.dataset.armed = '1'; button.textContent = question;
  button.disarm = setTimeout(() => { delete button.dataset.armed; button.innerHTML = button.label; }, 4000);
}

async function copy(text) {
  try {
    if (navigator.clipboard && isSecureContext) await navigator.clipboard.writeText(text);
    else {
      // Home Assistant is often opened over plain http, where the clipboard API is absent.
      const area = document.createElement('textarea');
      area.value = text; document.body.append(area); area.select();
      const ok = document.execCommand('copy'); area.remove();
      if (!ok) throw new Error('refused');
    }
    toast(`Copied ${text}`);
  } catch { toast('The browser did not allow copying.', {tone: 'error'}); }
}

// Redraws only when something changed, keeping the focused and the selected row.
function setHTML(el, html) {
  if (el.drawn !== html) {
    const active = el.contains(document.activeElement) ? document.activeElement : null;
    const key = active?.closest('[data-key]')?.dataset.key, control = active?.dataset.control;
    el.innerHTML = html; el.drawn = html;
    if (key !== undefined) {
      const row = el.querySelector(`[data-key="${CSS.escape(key)}"]`);
      (control ? row?.querySelector(`[data-control="${control}"]`) : row)?.focus({preventScroll: true});
    }
  }
  if (panel.key !== null) {
    const row = el.querySelector(`tr[data-key="${CSS.escape(panel.key)}"]`);
    if (row) { row.setAttribute('aria-selected', 'true'); panel.row = row; }
  }
}
const loadingRows = columns => `<tr class="loading"><td colspan="${columns}">Loading…</td></tr>`;
const emptyRow = (columns, text) => `<tr><td class="wide empty" colspan="${columns}">${text}</td></tr>`;

// Telegram payloads arrive as hex. With the datapoint type from ETS they become real values.
function decodeValue(hex, dpt) {
  if (!hex) return '';
  const bytes = hex.match(/../g).map(b => parseInt(b, 16));
  const view = new DataView(new Uint8Array(bytes).buffer);
  const [main, sub] = String(dpt || '').split('.').map(Number);
  const n = bytes.length;
  if (main === 1) return bytes[0] ? 'on (1)' : 'off (0)';
  if (main === 5 && n === 1) return sub === 1 ? Math.round(bytes[0] * 100 / 255) + ' %' : String(bytes[0]);
  if (main === 9 && n === 2) return float9(view.getUint16(0)) + (sub === 1 ? ' °C' : '');
  if (main === 6 && n === 1) return String(view.getInt8(0));
  if (main === 7 && n === 2) return String(view.getUint16(0));
  if (main === 8 && n === 2) return String(view.getInt16(0));
  if (main === 12 && n === 4) return String(view.getUint32(0));
  if (main === 13 && n === 4) return String(view.getInt32(0));
  if (main === 14 && n === 4) return String(+view.getFloat32(0).toFixed(3));
  return n === 1 ? String(bytes[0]) : bytes.map(b => b.toString(16).padStart(2, '0')).join(' ');
}
const float9 = raw => +(0.01 * ((raw & 0x7FF) - (raw & 0x8000 ? 2048 : 0)) * 2 ** ((raw >> 11) & 15)).toFixed(2);

const tabs = (map, selected) => `<div class="tabs" role="tablist">${Object.entries(map).map(([key, label]) =>
  `<button role="tab" data-tab="${key}" data-key="${key}" aria-selected="${key === selected}">${label}</button>`).join('')}</div>`;

// Known addresses, offered while typing any address.
function fillAddresses(names) {
  app.names = names || {};
  $('ga').innerHTML = Object.entries(app.names).slice(0, 5000).map(([a, n]) => `<option value="${esc(a)}">${esc(n)}</option>`).join('');
}

// ── Validation, shown under the field it belongs to ─────────────────
function problem(input) {
  const value = input.value.trim();
  if (input.required && !value) return 'This is needed.';
  if (input.type === 'number') {
    if (input.validity.badInput || (value && !Number.isFinite(Number(value)))) return 'Enter a number.';
    if (value && ((input.min !== '' && Number(value) < Number(input.min)) || (input.max !== '' && Number(value) > Number(input.max))))
      return `Use a number from ${input.min} to ${input.max}.`;
  }
  if (value && input.dataset.check === 'group') {
    const parts = value.split('/').map(Number);
    const limits = {1: [65535], 2: [31, 2047], 3: [31, 7, 255]}[parts.length];
    if (!/^\d+(\/\d+){0,2}$/.test(value) || parts.some((p, i) => p > limits[i]) || parts.every(p => !p))
      return 'Not a group address. Use a form like 1/2/3 (up to 31/7/255).';
  }
  if (value && input.dataset.check === 'device') {
    const parts = value.split('.').map(Number);
    if (!/^\d+\.\d+\.\d+$/.test(value) || parts[0] > 15 || parts[1] > 15 || parts[2] > 255) return 'Use a device address like 1.1.5.';
  }
  return '';
}
function mark(input, message) {
  const label = input.closest('label') || input.parentElement;
  label.querySelector('.error')?.remove();
  input.toggleAttribute('aria-invalid', !!message);
  if (message) label.insertAdjacentHTML('beforeend', `<span class="error" role="alert">${esc(message)}</span>`);
}
function validate(form) {
  let first = null;
  for (const input of form.querySelectorAll('input, select')) {
    if (input.closest('[hidden]')) continue;
    const message = problem(input);
    mark(input, message);
    if (message) first ||= input;
  }
  first?.focus();
  return !first;
}

// ── Side panel ──────────────────────────────────────────────────────
const panel = {row: null, key: null, dirty: false};

// Runs `next` now, or after the user agrees to drop what they typed.
function guard(next, stay) {
  if (!panel.dirty || $('panel').hidden) { next(); return true; }
  $('panel-guard').hidden = false;
  $('guard-discard').onclick = () => { panel.dirty = false; $('panel-guard').hidden = true; next(); };
  $('guard-keep').onclick = () => { $('panel-guard').hidden = true; stay?.(); };
  $('guard-keep').focus();
  return false;
}
function openPanel(title, html, row) {
  panel.row?.removeAttribute('aria-selected');
  panel.row = row || null; panel.key = row?.dataset.key ?? null; panel.dirty = false;
  row?.setAttribute('aria-selected', 'true');
  $('panel-title').textContent = title;
  $('panel-guard').hidden = true;
  // A fresh element each time: a slow reply meant for an earlier panel lands nowhere.
  const body = document.createElement('div');
  body.className = 'panel-content';
  body.innerHTML = html;
  $('panel-body').replaceChildren(body);
  const opening = $('panel').hidden;
  $('panel').hidden = false;
  if (opening) { $('panel').classList.remove('enter'); void $('panel').offsetWidth; $('panel').classList.add('enter'); }
  const form = body.querySelector('form[data-edit]');
  if (form) {
    const save = form.querySelector('button.primary');
    if (form.dataset.edit === 'existing') save.disabled = true;
    const touched = () => { panel.dirty = true; save.disabled = false; };
    form.addEventListener('input', e => { touched(); if (e.target.getAttribute('aria-invalid') !== null) mark(e.target, problem(e.target)); });
    form.addEventListener('click', e => { if (e.target.matches('[data-add], [data-drop]')) touched(); });
  }
  // Start in the first field, except where the panel is mainly for reading.
  const field = [...body.querySelectorAll('input:not([type="checkbox"]):not([type="file"]), select')].find(i => !i.closest('.label-form'));
  (field || $('panel-close')).focus({preventScroll: true});
  return body;
}
function closePanel() {
  const back = $('panel').contains(document.activeElement) ? panel.row : null;
  $('panel').hidden = true; panel.row?.removeAttribute('aria-selected');
  Object.assign(panel, {row: null, key: null, dirty: false});
  if (back?.isConnected) back.focus();
}

// ── Unsaved configuration ───────────────────────────────────────────
function changed() {
  app.dirty = JSON.stringify(app.config) !== JSON.stringify(app.saved);
  $('s-unsaved').hidden = !app.dirty;
  if (app.dirty) $('s-pending').hidden = true;
}
async function loadConfig() {
  app.config = await api('config'); app.saved = structuredClone(app.config);
  app.dirty = false; $('s-unsaved').hidden = true;
}
function save() {
  if (!app.dirty) return;
  if ($('view').querySelector('.settings [aria-invalid]')) { toast('Fix the highlighted setting first.', {tone: 'error'}); return; }
  return busy($('save'), 'Saving…', async () => {
    await api('config', app.config);
    await loadConfig();
    dropUndo();
    toast('Saved. Restart Flappy to apply it.');
    await refreshStatus(); show(current);
  });
}
async function restart() {
  await api('restart', {});
  app.restarting = Date.now();
  $('s-pending').hidden = true;
  setLink('warn', 'Restarting…');
  toast('Restarting. KNX connections come back by themselves.', {tone: 'info'});
}

// ── Routing ─────────────────────────────────────────────────────────
function show(name) {
  if (!views[name]) name = 'control';
  if (name !== current) closePanel();
  current = name;
  clearTimeout(pollTimer);
  const view = views[name], el = $('view'), render = ++renderCount;
  el.innerHTML = `<div class="title"><h1>${view.title}</h1><p>${view.hint}</p></div>`;
  document.title = `${view.title} · Flappy KNX`;
  document.querySelectorAll('#nav a[href^="#"]').forEach(a => {
    if (a.hash === '#' + name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  Promise.resolve().then(() => view.render(el)).then(
    () => { if (render === renderCount) schedule(name); },
    error => {
      if (render !== renderCount) return;
      el.querySelectorAll('.loading, .scroll .working').forEach(row => row.remove());
      el.insertAdjacentHTML('beforeend', `<div class="failure" role="alert"><p>${esc(error.message)}</p><button class="primary">Try again</button></div>`);
      el.querySelector('.failure button').onclick = () => show(name);
    });
}
function schedule(name) {
  const view = views[name];
  if (name !== current || !view.poll) return;
  clearTimeout(pollTimer);
  pollTimer = setTimeout(async () => {
    try { if (!document.hidden) await view.poll(); } catch (e) { console.warn(e.message); }
    schedule(name);
  }, view.every || 2000);
}

// ── Status line ─────────────────────────────────────────────────────
const setLink = (tone, text) => { $('s-link').className = 'dot ' + tone; $('s-link').textContent = text; };
let failures = 0, refreshing = null;
function refreshStatus() {
  refreshing ||= readStatus().finally(() => refreshing = null);
  return refreshing;
}
async function readStatus() {
  try {
    const [status, runtime, traffic, engine] = await Promise.all(['status', 'interfaces', 'traffic', 'engine'].map(p => api(p)));
    Object.assign(app, {status, runtime, traffic, engine});
    if (!$('offline').hidden) { $('offline').hidden = true; if (!app.restarting) toast('Connected again.'); }
    failures = 0;
    const fresh = !runtime.stale;
    if (app.restarting) {
      const waited = Date.now() - app.restarting;
      if (fresh && !runtime.needs_restart && waited > 2000) { app.restarting = 0; toast('Flappy is running again.'); }
      else if (waited > 60000) { app.restarting = 0; toast('The restart is taking too long. Check the add-on log in Home Assistant.', {tone: 'error'}); }
    }
    if (app.restarting) setLink('warn', 'Restarting…'); else setLink(fresh ? 'ok' : 'warn', fresh ? 'Running' : 'Status is stale');
    const active = runtime.interfaces.find(i => i.active);
    $('s-active').textContent = active?.name || status.backend?.host || 'none';
    $('s-active').className = active || status.backend ? '' : 'bad-text';
    const rate = traffic.rate || [];
    $('s-rate').textContent = rate.length ? (rate.slice(-6, -1).reduce((a, b) => a + b, 0) / 5).toFixed(0) : 0;
    const loops = traffic.loops?.length || 0;
    $('nav-health').hidden = !loops && !traffic.storm;
    $('nav-health').textContent = loops ? plural(loops, 'loop') : 'overload';
    $('s-pending').hidden = !runtime.needs_restart || app.dirty || !!app.restarting;
    $('version').textContent = 'Version ' + status.version;
  } catch {
    if (app.restarting && Date.now() - app.restarting < 60000) return setLink('warn', 'Restarting…');
    setLink('bad', 'No connection');
    if (++failures >= 2) $('offline').hidden = false;
  }
}

function shortcuts() {
  guard(() => openPanel('Keyboard shortcuts', `<dl>
    <dt><kbd>/</kbd></dt><dd>Search on this page</dd><dt><kbd>Ctrl</kbd> <kbd>S</kbd></dt><dd>Save changes</dd>
    <dt><kbd>Space</kbd></dt><dd>Pause or resume live telegrams</dd><dt><kbd>↑</kbd> <kbd>↓</kbd></dt><dd>Move between rows</dd>
    <dt><kbd>Enter</kbd></dt><dd>Open the selected row</dd><dt><kbd>Esc</kbd></dt><dd>Close this panel</dd><dt><kbd>?</kbd></dt><dd>Show this list</dd></dl>`));
}

document.addEventListener('keydown', event => {
  const target = event.target, typing = /INPUT|SELECT|TEXTAREA/.test(target.tagName) && target.type !== 'checkbox';
  if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's') { event.preventDefault(); save(); return; }
  if (event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.key === 'Escape') { if (!$('panel').hidden) guard(closePanel); return; }
  if (typing) return;
  const row = target.matches?.('tr[data-row]') ? target : null;
  if (row && event.key === 'Enter') { event.preventDefault(); row.cells[1]?.click(); }
  else if (row && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
    event.preventDefault();
    (event.key === 'ArrowDown' ? row.nextElementSibling : row.previousElementSibling)?.focus();
  }
  else if (event.key === '?') shortcuts();
  else if (event.key === '/') { const s = $('view').querySelector('input[type="search"]'); if (s) { event.preventDefault(); s.focus(); } }
  else views[current]?.key?.(event);
});
document.addEventListener('click', event => {
  const button = event.target.closest('[data-copy]');
  if (button) copy(button.dataset.copy);
});
window.addEventListener('beforeunload', e => { if (app.dirty || panel.dirty || app.importing) { e.preventDefault(); e.returnValue = ''; } });
window.addEventListener('hashchange', () => {
  const name = location.hash.slice(1);
  if (name === current || !app.config) return;
  const from = current;
  guard(() => { if (location.hash !== '#' + name) history.replaceState(null, '', '#' + name); panel.dirty = false; show(name); },
    () => history.replaceState(null, '', '#' + from));
});
$('panel-close').onclick = () => guard(closePanel);
$('keys').onclick = shortcuts;
$('save').onclick = save;
$('discard').onclick = e => confirmClick(e.target, 'Click again to discard', button => busy(button, 'Discarding…', async () => {
  await loadConfig(); dropUndo(); closePanel(); show(current); toast('Changes discarded.');
  await refreshStatus();
}));
// Restart interrupts KNX connections for a moment, so it takes two clicks.
$('restart').onclick = e => confirmClick(e.target, 'Click again: connections drop briefly', button => busy(button, 'Restarting…', restart));
$('diagnostics').onclick = async event => {
  event.preventDefault();
  const link = event.currentTarget;
  if (link.getAttribute('aria-busy')) return;
  link.setAttribute('aria-busy', 'true');
  try {
    const response = await fetch('api/diagnostics');
    if (!response.ok) throw new Error(`Flappy could not build the file (HTTP ${response.status})`);
    const url = URL.createObjectURL(await response.blob());
    const file = document.createElement('a');
    file.href = url; file.download = 'flappy-diagnostics.json'; file.click();
    URL.revokeObjectURL(url);
    toast('Diagnostics downloaded. Passwords are not included.');
  } catch (e) { failed(e); }
  finally { link.removeAttribute('aria-busy'); }
};

window.addEventListener('DOMContentLoaded', async function boot() {
  try { await loadConfig(); }
  catch (e) {
    $('view').innerHTML = `<div class="failure" role="alert"><p>${esc(e.message)}</p><p class="dim">Trying again every few seconds.</p></div>`;
    setLink('bad', 'No connection');
    setTimeout(boot, 3000);
    return;
  }
  try {
    const entities = await api('entities');
    for (const e of entities.entities) for (const [key, address] of Object.entries(e.addresses)) app.dpts[address] ||= e.dpt?.[key];
    for (const u of entities.unmapped) app.dpts[u.address] ||= u.dpt;
    for (const [address, label] of Object.entries(entities.labels || {})) if (label.dpt) app.dpts[address] = label.dpt;
    fillAddresses(entities.names);
  } catch (e) { toast('Could not load ETS names: ' + e.message, {tone: 'error'}); }
  await refreshStatus();
  show(location.hash.slice(1));
  setInterval(() => { if (!document.hidden) refreshStatus(); }, 3000);
});
