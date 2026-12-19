'use strict';
// Overview, telegram monitor, group addresses, bus health and events.
const rateStrip = rate => {
  const top = Math.max(10, ...rate), peak = Math.max(0, ...rate);
  return `<div class="rate" role="img" aria-label="Telegrams per second over the last minute, peak ${peak}">${
    rate.map(n => `<i class="${n > 40 ? 'hot' : ''}" style="height:${Math.max(2, n / top * 100)}%" title="${plural(n, 'telegram')}"></i>`).join('')
  }</div><div class="axis"><span>60 s ago</span><span>peak ${peak} per second</span><span>now</span></div>`;
};
const watchToast = (address, on) => toast(on ? `Watching ${address}. Find it above the telegram list.` : `Stopped watching ${address}.`);

// ── Overview ────────────────────────────────────────────────────────
function problems() {
  const {runtime, traffic, engine, config, status} = app, list = [];
  const add = (level, text, link, label) => list.push({level, text, link, label});
  const fallbacks = runtime.interfaces.filter(i => i.role === 'fallback');
  if (!config?.interfaces.length) add('warn', 'No KNX interface is configured. Importing works without one; failover, monitoring and rules need it.', '#interfaces', 'Add one');
  if (runtime.stale) add('warn', 'Interface status has not updated for 15 seconds.', '#events', 'See events');
  if (fallbacks.length && !fallbacks.some(i => i.healthy)) add('bad', 'No interface is reachable. KNX commands are not getting through.', '#interfaces', 'Check interfaces');
  else for (const i of fallbacks) if (i.healthy === false) add('warn', `${i.name} is down, so it cannot take over.`, '#interfaces', 'Check it');
  for (const l of traffic.loops || []) add('bad', `Telegrams are looping from ${l.source} to ${l.destination}.`, '#health', 'Investigate');
  if (traffic.storm) add('bad', 'The bus is overloaded (more than 40 telegrams a second).', '#health', 'Find the source');
  for (const c of (traffic.commands || []).filter(c => c.missed).slice(0, 4)) add('warn', `${c.command}: the actuator did not answer ${c.missed} of ${c.sent} commands.`, '#health', 'Details');
  if (config?.engine_enabled && !runtime.needs_restart) {
    if (!engine.bus) add('bad', 'Control has no bus connection.', '#interfaces', 'Check interfaces');
    if (config.mqtt_publish && engine.timestamp && !engine.mqtt) add('bad', 'Flappy cannot reach the MQTT broker, so Home Assistant sees no entities.', '#entities', 'Open');
    if (engine.error) add('warn', 'Control: ' + engine.error, '#entities', 'Open');
  }
  for (const r of Object.values(engine.rules || {})) if (r.paused) add('bad', 'A rule is paused because it fired too often.', '#rules', 'Open rules');
  if (status.sessions && !status.active_sessions && fallbacks.length) add('warn', 'Nothing is connected to Flappy. Point the client at this host, port ' + (config?.listen_port || 3671) + '.', '#settings', 'Settings');
  return list;
}

function overviewBody() {
  const {runtime, status, config, engine, traffic} = app;
  const fallbacks = runtime.interfaces.filter(i => i.role === 'fallback');
  const connected = status.active_sessions > 0, live = fallbacks.some(i => i.active);
  const issues = problems();
  return `<div class="path">
    <div class="node"><b>Clients</b>${status.active_sessions || 0} connected${config?.engine_enabled ? `<br>${engine.entities || 0} Flappy entities` : ''}</div>
    <div class="wire ${connected ? '' : 'off'}"></div>
    <div class="node"><b>Flappy</b>port ${config?.listen_port ?? ''}<br>interface switches: ${status.total_failovers || 0}</div>
    <div class="wire ${live ? '' : 'off'}"></div>
    <ol class="links">${fallbacks.map((i, n) => `<li class="${i.active ? 'live' : ''}"><a href="#interfaces" data-key="${esc(i.id)}"><b>${n + 1}. ${esc(i.name)}</b><span class="dim">${esc(i.endpoint || '')}</span></a>
      <span class="dot ${i.healthy ? 'ok' : i.healthy === false ? 'bad' : ''}">${i.active ? 'In use' : i.healthy ? 'Standby' : i.healthy === false ? 'Down' : 'Checking'}</span></li>`).join('') || '<li><a href="#interfaces">Add an interface</a></li>'}</ol>
  </div>
  <h2 class="section">${issues.length ? `Needs attention (${issues.length})` : '<span class="dot ok">Everything looks healthy</span>'}</h2>
  <ul class="problems">${issues.map((p, n) => `<li><span class="dot ${p.level}"></span><span class="grow">${esc(p.text)}</span><a href="${p.link}" data-key="issue-${n}">${p.label}</a></li>`).join('')}</ul>
  <h2 class="section">Bus traffic</h2>${rateStrip(traffic.rate || Array(60).fill(0))}`;
}
views.overview = {
  title: 'Overview', hint: 'The route a command takes, and anything wrong with it.', every: 3000,
  render(el) { el.insertAdjacentHTML('beforeend', '<div class="scroll" id="overview"></div>'); this.poll(); },
  poll() { setHTML($('overview'), overviewBody()); },
};

// ── Telegram monitor ────────────────────────────────────────────────
let stored = [];
try { stored = JSON.parse(localStorage.getItem('flappy-watch')) || []; } catch { /* unreadable: start empty */ }
const monitor = {address: '', source: '', kind: '', range: '', paused: false, watch: stored, watchOnly: false, rows: [], last: 0, waiting: 0, generation: 0, loading: false};
const LIMIT = 500;

function setWatch(address, on) {
  monitor.watch = monitor.watch.filter(a => a !== address);
  if (on) monitor.watch.push(address);
  if (!monitor.watch.length) monitor.watchOnly = false;
  try { localStorage.setItem('flappy-watch', JSON.stringify(monitor.watch)); } catch { /* private window */ }
}
function telegramQuery(extra) {
  const q = new URLSearchParams(extra);
  if (monitor.watchOnly) q.set('watch', monitor.watch.join(','));
  else if (monitor.address) q.set('address', monitor.address);
  if (monitor.source) q.set('source', monitor.source);
  if (monitor.kind) q.set('kind', monitor.kind);
  if (monitor.range) q.set('since', Math.floor(Date.now() / 1000) - Number(monitor.range));
  return 'telegrams?' + q;
}
const telegramRow = t => `<tr data-row data-key="${t.id}" tabindex="0"><td>${clock(t.time)}</td><td>${esc(t.source)}</td><td>${esc(t.destination)}</td><td class="wide">${esc(t.name)}</td>
  <td>${esc(t.kind)}${t.repeated ? ' <span class="warn-text">repeat</span>' : ''}</td><td>${esc(decodeValue(t.data, app.dpts[t.destination]))}</td></tr>`;
const filtered = () => !!(monitor.address || monitor.source || monitor.kind || monitor.range || monitor.watchOnly);

async function reloadTelegrams() {
  const generation = ++monitor.generation;
  monitor.loading = true;     // live updates wait, so no row arrives twice
  const table = () => $('telegrams')?.closest('table');
  table()?.setAttribute('aria-busy', 'true');
  try {
    const {telegrams} = await api(telegramQuery({limit: 200}));
    if (generation !== monitor.generation || current !== 'monitor') return;
    monitor.rows = telegrams; monitor.waiting = 0;
    monitor.last = telegrams[0]?.id || 0;
    $('telegrams').innerHTML = telegrams.map(telegramRow).join('');
    $('older').hidden = telegrams.length < 200;
    monitorState();
  } catch (e) {
    if (generation !== monitor.generation || current !== 'monitor') return;
    $('telegrams').innerHTML = emptyRow(6, esc(e.message));
  } finally { if (generation === monitor.generation) { monitor.loading = false; table()?.removeAttribute('aria-busy'); } }
}
function monitorState() {
  if (current !== 'monitor') return;
  const paused = monitor.paused;
  $('pause').textContent = paused ? 'Resume live' : 'Pause';
  $('live').className = 'dot ' + (paused ? 'warn' : 'ok pulse');
  $('live').textContent = paused ? (monitor.waiting ? `Paused, ${monitor.waiting >= LIMIT ? LIMIT + '+' : monitor.waiting} new` : 'Paused') : 'Live';
  $('f-clear').disabled = !filtered();
  $('monitor-note').hidden = monitor.rows.length > 0;
  $('monitor-note').textContent = filtered() ? 'No telegrams match this filter. New matches appear here as they happen.' : 'No telegrams yet. They appear as soon as anything crosses Flappy.';
}
function watchChips() {
  $('watching').hidden = !monitor.watch.length;
  $('watching').innerHTML = `<label class="check"><input type="checkbox" class="switch" id="watch-only" ${monitor.watchOnly ? 'checked' : ''}> Show only watched</label>` +
    monitor.watch.map(a => `<button data-unwatch="${esc(a)}" title="Stop watching ${esc(a)}">${esc(a)} ✕</button>`).join('');
}
function telegramPanel(t, row) {
  const dpt = app.dpts[t.destination], grouped = t.destination.includes('/'), data = t.data || '';
  const raw = data ? parseInt(data, 16) : null;
  const body = openPanel(t.destination, `<p>${esc(t.name || 'No ETS name for this address')}</p><dl>
    <dt>Time</dt><dd>${when(t.time)}</dd><dt>From device</dt><dd>${esc(t.source)}</dd><dt>Type</dt><dd>${esc(t.kind)}</dd>
    <dt>Value</dt><dd>${esc(decodeValue(data, dpt)) || 'none'}</dd><dt>Raw bytes</dt><dd>${esc(data) || 'none'}</dd>
    <dt>Datapoint type</dt><dd>${esc(dpt || 'not set yet')}</dd>
    ${!dpt && data.length === 4 ? `<dt>As temperature</dt><dd>${float9(raw)}</dd>` : ''}
    ${!dpt && data.length === 2 ? `<dt>As percent</dt><dd>${Math.round(raw * 100 / 255)} %</dd>` : ''}
    <dt>Direction</dt><dd>${t.sent ? 'sent by a client of Flappy' : 'received from the bus'}</dd><dt>Hop count</dt><dd>${t.hops}</dd></dl>
    ${grouped ? labelForm(t.destination, t.name) : ''}
    <div class="actions">${grouped ? `<button id="t-only">Show only this address</button><button id="t-watch">${monitor.watch.includes(t.destination) ? 'Stop watching' : 'Watch'}</button>` : ''}<button id="t-source">Show only this device</button><button data-copy="${esc(t.destination)}">Copy address</button></div>`, row);
  wireLabel(body, t.destination, () => reloadTelegrams());
  const narrow = change => { Object.assign(monitor, change, {watchOnly: false, paused: false}); show('monitor'); };
  body.querySelector('#t-only')?.addEventListener('click', () => narrow({address: t.destination}));
  body.querySelector('#t-source').addEventListener('click', () => narrow({source: t.source}));
  body.querySelector('#t-watch')?.addEventListener('click', e => {
    const on = !monitor.watch.includes(t.destination); setWatch(t.destination, on);
    e.target.textContent = on ? 'Stop watching' : 'Watch'; watchChips(); watchToast(t.destination, on);
  });
}
function setPaused(paused) {
  if (monitor.paused === paused) return;
  monitor.paused = paused;
  if (paused) monitorState(); else reloadTelegrams().then(monitorState);
}

views.monitor = {
  title: 'Telegrams', hint: 'Press / to filter, space to pause.', every: 1000,
  render(el) {
    el.insertAdjacentHTML('beforeend', `<div class="toolbar">
      <input type="search" id="f-address" placeholder="Address 1/2/3, 1/2/* or name" aria-label="Group address or name" value="${esc(monitor.address)}">
      <input type="search" id="f-source" placeholder="From device 1.1.5" aria-label="Source device" value="${esc(monitor.source)}" class="short">
      <select id="f-kind" aria-label="Telegram type"><option value="">All types</option><option value="write">Write</option><option value="read">Read</option><option value="response">Response</option></select>
      <select id="f-range" aria-label="Time range"><option value="">All history</option><option value="300">Last 5 minutes</option><option value="900">Last 15 minutes</option><option value="3600">Last hour</option><option value="86400">Last 24 hours</option></select>
      <button id="f-clear">Clear filters</button><span class="grow"></span><span class="live-group"><span id="live" class="dot" role="status"></span><button id="pause">Pause</button></span></div>
      <div class="chips" id="watching"></div><p class="notice" id="monitor-note" hidden></p>
      <div class="scroll"><table><thead><tr><th>Time</th><th>From</th><th>To</th><th>Name</th><th>Type</th><th>Value</th></tr></thead><tbody id="telegrams">${loadingRows(6)}</tbody></table>
      <p class="pad"><button id="older" hidden>Load older</button></p></div>`);
    $('f-kind').value = monitor.kind; $('f-range').value = monitor.range;
    let timer;
    const filter = () => {
      monitor.address = $('f-address').value.trim(); monitor.source = $('f-source').value.trim();
      monitor.kind = $('f-kind').value; monitor.range = $('f-range').value;
      if (monitor.address && monitor.watchOnly) { monitor.watchOnly = false; watchChips(); }
      monitor.generation++;          // results for the previous filter are no longer wanted
      monitor.loading = true;
      $('telegrams').closest('table').setAttribute('aria-busy', 'true');
      $('f-clear').disabled = !filtered();
      clearTimeout(timer); timer = setTimeout(() => current === 'monitor' ? reloadTelegrams() : monitor.loading = false, 250);
    };
    for (const id of ['f-address', 'f-source', 'f-kind', 'f-range']) $(id).addEventListener('input', filter);
    $('f-clear').onclick = () => { Object.assign(monitor, {address: '', source: '', kind: '', range: '', watchOnly: false}); show('monitor'); };
    $('pause').onclick = () => setPaused(!monitor.paused);
    $('watching').onclick = e => {
      if (e.target.id === 'watch-only') { monitor.watchOnly = e.target.checked; reloadTelegrams(); }
      else if (e.target.dataset.unwatch) {
        const address = e.target.dataset.unwatch;
        setWatch(address, false); watchChips(); reloadTelegrams();
        toast(`Stopped watching ${address}.`, {undo: () => { setWatch(address, true); if (current === 'monitor') watchChips(); }});
      }
    };
    $('telegrams').onclick = e => {
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      const telegram = monitor.rows.find(t => t.id === Number(row.dataset.key));
      if (!telegram) return;
      setPaused(true);      // the row must not slide away while it is being read
      guard(() => telegramPanel(telegram, row));
    };
    $('older').onclick = e => busy(e.target, 'Loading…', async () => {
      setPaused(true);
      const {telegrams} = await api(telegramQuery({limit: 200, before: monitor.rows.at(-1).id}));
      if (current !== 'monitor') return;
      monitor.rows.push(...telegrams);
      $('telegrams').insertAdjacentHTML('beforeend', telegrams.map(telegramRow).join(''));
      $('older').hidden = telegrams.length < 200;
      if (!telegrams.length) toast('That was the oldest telegram.', {tone: 'info'});
    });
    watchChips(); monitorState();
    return reloadTelegrams();
  },
  key(e) { if (e.key === ' ' && !['BUTTON', 'A', 'INPUT'].includes(e.target.tagName)) { e.preventDefault(); setPaused(!monitor.paused); } },
  async poll() {
    if (monitor.loading) return;
    const generation = monitor.generation;
    const after = monitor.paused && monitor.rows.length ? monitor.rows[0].id : monitor.last;
    const {telegrams} = await api(telegramQuery(after ? {after, limit: LIMIT} : {limit: 200}));
    if (generation !== monitor.generation || current !== 'monitor') return;
    if (monitor.paused) { monitor.waiting = telegrams.length; monitorState(); return; }
    if (!telegrams.length) return;
    monitor.last = telegrams[0].id;
    monitor.rows = telegrams.concat(monitor.rows).slice(0, LIMIT);
    const body = $('telegrams');
    body.querySelector('tr:not([data-row])')?.remove();
    body.insertAdjacentHTML('afterbegin', telegrams.map(telegramRow).join(''));
    while (body.rows.length > LIMIT) body.deleteRow(-1);
    monitorState();
  },
};

// ── Group addresses: one row each, updating in place ────────────────
const overview = {rows: [], search: '', sort: 'recent', seen: {}};
function addressRows() {
  const needle = overview.search.toLowerCase();
  const prefix = needle.endsWith('*') ? needle.replace(/\*+$/, '') : null;
  const rows = overview.rows.filter(r => !needle || (prefix !== null ? r.address.startsWith(prefix) : r.address.includes(needle) || r.name.toLowerCase().includes(needle)));
  const order = {
    recent: (a, b) => b.time - a.time,
    busy: (a, b) => b.count - a.count,
    address: (a, b) => a.address.localeCompare(b.address, undefined, {numeric: true}),
  }[overview.sort];
  return rows.sort(order);
}
function drawAddresses() {
  const rows = addressRows(), shown = rows.slice(0, 500);
  setHTML($('address-rows'), shown.map(r => {
    const fresh = overview.seen[r.address] !== undefined && overview.seen[r.address] !== r.time;
    return `<tr data-row data-key="${esc(r.address)}" tabindex="0"><td>${esc(r.address)}</td><td class="wide">${esc(r.name)}</td><td class="${fresh ? 'flash' : ''}">${esc(decodeValue(r.data, app.dpts[r.address])) || esc(r.kind)}</td>
      <td>${esc(r.source)}</td><td>${ago(Date.now() / 1000 - r.time)}</td><td>${r.count.toLocaleString()}</td></tr>`;
  }).join('') || emptyRow(6, overview.rows.length ? 'No address matches this search.' : 'Nothing seen on the bus yet.'));
  for (const r of overview.rows) overview.seen[r.address] = r.time;
  $('address-count').textContent = rows.length > shown.length ? `Showing 500 of ${rows.length}. Narrow the search to see the rest.` : plural(rows.length, 'address', 'addresses');
}
function addressPanel(r, row) {
  const body = openPanel(r.address, `<p>${esc(r.name || 'No ETS name for this address')}</p><dl>
    <dt>Last value</dt><dd>${esc(decodeValue(r.data, app.dpts[r.address])) || 'none'}</dd><dt>Datapoint type</dt><dd>${esc(app.dpts[r.address] || 'not set yet')}</dd>
    <dt>Last from</dt><dd>${esc(r.source)}</dd><dt>Last seen</dt><dd>${when(r.time)}</dd><dt>Telegrams</dt><dd>${r.count.toLocaleString()}</dd></dl>
    ${labelForm(r.address, r.name)}
    <div class="actions"><button id="a-history">Show its telegrams</button><button id="a-watch">${monitor.watch.includes(r.address) ? 'Stop watching' : 'Watch'}</button><button data-copy="${esc(r.address)}">Copy address</button></div>`, row);
  wireLabel(body, r.address, () => current === 'addresses' && views.addresses.poll());
  body.querySelector('#a-history').onclick = () => { Object.assign(monitor, {address: r.address, source: '', kind: '', range: '', watchOnly: false, paused: false}); location.hash = 'monitor'; };
  body.querySelector('#a-watch').onclick = e => { const on = !monitor.watch.includes(r.address); setWatch(r.address, on); e.target.textContent = on ? 'Stop watching' : 'Watch'; watchToast(r.address, on); };
}
views.addresses = {
  title: 'Group addresses', hint: 'Every address seen on the bus, with its latest value.', every: 2000,
  async render(el) {
    el.insertAdjacentHTML('beforeend', `<div class="toolbar"><input type="search" id="a-search" placeholder="Address, 1/2/* or name" aria-label="Search addresses" value="${esc(overview.search)}">
      <select id="a-sort" aria-label="Sort by"><option value="recent">Most recent first</option><option value="busy">Busiest first</option><option value="address">By address</option></select>
      <span class="grow"></span><span class="dim" id="address-count"></span></div>
      <div class="scroll"><table><thead><tr><th>Address</th><th>Name</th><th>Value</th><th>From</th><th>Seen</th><th>Count</th></tr></thead><tbody id="address-rows">${loadingRows(6)}</tbody></table></div>`);
    $('a-sort').value = overview.sort;
    $('a-search').oninput = e => { overview.search = e.target.value.trim(); drawAddresses(); };
    $('a-sort').onchange = e => { overview.sort = e.target.value; drawAddresses(); };
    $('address-rows').onclick = e => {
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      const item = overview.rows.find(r => r.address === row.dataset.key);
      if (item) guard(() => addressPanel(item, row));
    };
    overview.seen = {};
    await this.poll();
  },
  async poll() {
    const {addresses} = await api('addresses');
    if (current !== 'addresses') return;
    overview.rows = addresses;
    drawAddresses();
  },
};

// ── Bus health ──────────────────────────────────────────────────────
const health = {tab: 'summary'};
function healthBody() {
  const t = app.traffic, c = t.counts || {}, n = v => (v || 0).toLocaleString();
  const table = (head, rows) => `<table><thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table>`;
  const link = (kind, value, key = value) => `data-row data-key="${esc(key)}" data-${kind}="${esc(value)}" tabindex="0"`;
  if (health.tab === 'commands') return (t.commands || []).length ? table(['Command', 'Status address', 'Sent', 'No reply', 'Last reply', 'Slowest', 'Last from'],
    t.commands.map(x => `<tr ${link('address', x.command)}><td>${esc(x.command)}</td><td>${esc(x.status)}</td><td>${x.sent}</td><td class="${x.missed ? 'bad-text' : ''}">${x.missed}</td><td>${ms(x.last_ms)}</td><td>${ms(x.max_ms || null)}</td><td class="wide">${esc(x.last_source)}</td></tr>`))
    : '<p class="empty">Reply times appear once you import an ETS project (so Flappy knows which status address answers which command) and a command is sent.</p>';
  if (health.tab === 'devices') return (t.sources || []).length ? table(['Device', 'Telegrams'],
    t.sources.map(([device, count]) => `<tr ${link('source', device)}><td>${esc(device)}</td><td class="wide">${n(count)}</td></tr>`)) : '<p class="empty">Nothing received yet.</p>';
  if (health.tab === 'alerts') return (t.alerts || []).length ? table(['Time', 'What happened'],
    t.alerts.map((a, i) => `<tr ${a.address ? link('address', a.address, `alert-${i}`) : ''}><td>${when(a.time)}</td><td class="wide">${esc(a.message)}</td></tr>`)) : '<p class="empty">No alerts.</p>';
  const loops = (t.loops || []).length ? `<h2 class="section bad-text">Active loops</h2>${table(['From', 'To', 'Copies', 'Hop counts', 'Since'],
    t.loops.map(l => `<tr><td>${esc(l.source)}</td><td>${esc(l.destination)}</td><td>${l.count}</td><td>${esc(l.hops.join(', '))}</td><td class="wide">${when(l.since)}</td></tr>`))}
    <p class="pad">Falling hop counts mean the telegram goes round through couplers or IP routers. Look for two paths between the same lines.</p>` : '';
  return `${loops}<div class="columns"><section><h2 class="section">Delays</h2><dl class="figures">
    <dt>Interface confirms a command</dt><dd>typical ${ms(t.confirm_ms?.p50)}, worst 5% ${ms(t.confirm_ms?.p95)}</dd>
    <dt>Actuator reports back</dt><dd>typical ${ms(t.status_ms?.p50)}, worst 5% ${ms(t.status_ms?.p95)}</dd></dl></section>
  <section><h2 class="section">Counted since start</h2><dl class="figures">
    <dt>Commands never confirmed</dt><dd>${n(c.unconfirmed)}</dd><dt>Bus send errors</dt><dd>${n(c.bus_errors)}</dd>
    <dt>Repeated on the bus</dt><dd>${n(c.repeated)} <span class="dim">a device was slow to acknowledge</span></dd>
    <dt>Identical copies</dt><dd>${n(c.duplicates)}</dd><dt>Looping copies dropped</dt><dd>${n(c.suppressed)}</dd>
    <dt>Telegrams seen</dt><dd>${n(c.total)}</dd>${t.history_dropped ? `<dt>Missing from history</dt><dd class="warn-text">${n(t.history_dropped)}</dd>` : ''}</dl></section></div>`;
}
function drawHealth() {
  const t = app.traffic;
  setHTML($('health-rate'), rateStrip(t.rate || Array(60).fill(0)));
  setHTML($('health-tabs'), tabs({summary: 'Delays and errors', commands: `Commands (${(t.commands || []).length})`, devices: 'Busiest devices', alerts: `Alerts (${(t.alerts || []).length})`}, health.tab));
  setHTML($('health'), healthBody());
}
views.health = {
  title: 'Bus health', hint: 'Delays, lost replies, loops and overload. Click a row to see its telegrams.', every: 2000,
  render(el) {
    el.insertAdjacentHTML('beforeend', '<div id="health-rate" class="gap"></div><div id="health-tabs"></div><div class="scroll" id="health"></div>');
    $('health-tabs').onclick = e => { const tab = e.target.dataset.tab; if (tab) { health.tab = tab; drawHealth(); } };
    $('health').onclick = e => {
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      Object.assign(monitor, {address: row.dataset.address || '', source: row.dataset.source || '', kind: '', range: '', watchOnly: false, paused: false});
      location.hash = 'monitor';
    };
    drawHealth();
  },
  poll: drawHealth,
};

// ── Events ──────────────────────────────────────────────────────────
const eventFilter = {search: ''};
let events = [];
function drawEvents() {
  const names = Object.fromEntries((app.config?.interfaces || []).map(i => [i.id, i.name]));
  const needle = eventFilter.search.toLowerCase();
  const rows = events.map(e => ({...e, who: names[e.interface_id] || e.interface_id || 'Flappy'}))
    .filter(e => !needle || `${e.who} ${e.kind} ${e.message}`.toLowerCase().includes(needle));
  setHTML($('event-rows'), rows.map(e => `<tr><td>${when(e.timestamp)}</td><td>${esc(e.who)}</td><td>${esc(e.kind)}</td><td class="wide">${esc(e.message)}</td></tr>`).join('')
    || emptyRow(4, needle ? 'No events match this search.' : 'No events recorded yet.'));
}
views.events = {
  title: 'Events', hint: 'Failovers, interfaces going down and coming back.', every: 5000,
  async render(el) {
    el.insertAdjacentHTML('beforeend', `<div class="toolbar"><input type="search" id="e-search" placeholder="Search events" aria-label="Search events" value="${esc(eventFilter.search)}"></div>
      <div class="scroll"><table><thead><tr><th>Time</th><th>Interface</th><th>Event</th><th>Details</th></tr></thead><tbody id="event-rows">${loadingRows(4)}</tbody></table></div>`);
    $('e-search').oninput = e => { eventFilter.search = e.target.value; drawEvents(); };
    await this.poll();
  },
  async poll() { const data = await api('events'); if (current !== 'events') return; events = data.events; drawEvents(); },
};
