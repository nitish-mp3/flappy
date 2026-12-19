'use strict';
// Entities (ETS import and review), rules, interfaces and settings.
const PLATFORMS = {light: 'Light', switch: 'Switch', cover: 'Cover', climate: 'Climate', sensor: 'Sensor', binary_sensor: 'Binary sensor'};
const KEYS = {
  switch: 'Switch', switch_state: 'Switch status', brightness: 'Brightness', brightness_state: 'Brightness status',
  move: 'Up / down', stop: 'Stop', position: 'Position', position_state: 'Position status',
  temperature: 'Current temperature', setpoint: 'Target temperature', setpoint_state: 'Target status', value_state: 'Value',
};
const FIELDS = {
  switch: ['switch', 'switch_state'], light: ['switch', 'switch_state', 'brightness', 'brightness_state'],
  cover: ['move', 'stop', 'position', 'position_state'], climate: ['temperature', 'setpoint', 'setpoint_state'],
  sensor: ['value_state'], binary_sensor: ['value_state'],
};
const options = (map, selected) => Object.entries(map).map(([v, label]) => `<option value="${v}" ${v === selected ? 'selected' : ''}>${label}</option>`).join('');
const uid = prefix => prefix + '-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 6);

// ── Entities ────────────────────────────────────────────────────────
const catalog = {data: {entities: [], unmapped: []}, tab: 'entities', search: '', platform: '', review: false};

async function loadEntities() {
  catalog.data = await api('entities');
  fillAddresses(catalog.data.names);
  for (const e of catalog.data.entities) for (const [key, address] of Object.entries(e.addresses)) app.dpts[address] ||= e.dpt?.[key];
  for (const [address, label] of Object.entries(catalog.data.labels || {})) if (label.dpt) app.dpts[address] = label.dpt;
}

// ── Naming an address and saying what its values mean ───────────────
const DPTS = {
  '1.001': 'On / off', '1.008': 'Up / down', '1.007': 'Step / stop', '1.002': 'True / false', '5.001': 'Percent, 0 to 100',
  '5.010': 'Count, 0 to 255', '9.001': 'Temperature, °C', '9.004': 'Light level, lux', '9.005': 'Wind speed, m/s',
  '9.007': 'Humidity, %', '9.008': 'CO2, ppm', '7.001': 'Count, 0 to 65535', '13.013': 'Energy, kWh', '14.056': 'Power, W',
};
const dptOptions = selected => `<option value="">Not set</option>${Object.entries(selected && !DPTS[selected] ? {[selected]: 'Type ' + selected, ...DPTS} : DPTS)
  .map(([v, label]) => `<option value="${v}" ${v === selected ? 'selected' : ''}>${label} (${v})</option>`).join('')}`;
function labelForm(address, name) {
  const dpt = app.dpts[address] || '';
  return `<h3>Name and type</h3><form data-edit="existing" class="label-form" novalidate>
    <label>Name<input name="name" value="${esc(name || '')}" maxlength="80" placeholder="Hall ceiling light"></label>
    <label>What the value means<select name="dpt">${dptOptions(dpt)}</select></label>
    ${dpt ? '' : '<p class="hint">The bus carries only raw bytes. Choose the type to see real values, or import your ETS project to set them all at once.</p>'}
    <div class="actions"><button class="primary">Save name and type</button><button type="button" data-device>Make it a device</button></div></form>`;
}
function wireLabel(body, address, saved) {
  const form = body.querySelector('.label-form');
  if (!form) return;
  form.onsubmit = event => {
    event.preventDefault();
    const name = form.elements.name.value.trim(), dpt = form.elements.dpt.value;
    busy(form.querySelector('button.primary'), 'Saving…', async () => {
      await queued(async () => { await api('entities', {label: {address, name, dpt}}); if (!dpt) delete app.dpts[address]; await loadEntities(); });
      if (body.isConnected) closePanel();
      toast(`${address} saved.`);
      saved?.(name, dpt);
    });
  };
  form.querySelector('[data-device]').onclick = async () => {
    panel.dirty = false;            // what was typed is carried into the new form
    const dpt = form.elements.dpt.value, name = form.elements.name.value.trim();
    if (!catalog.data.revision) { try { await loadEntities(); } catch (e) { failed(e); return; } }
    addPanel({name, dpt, address, platform: dpt.startsWith('1.') || !dpt ? 'switch' : 'sensor'});
  };
}
function redrawEntities() {
  if (current !== 'entities') return;
  $('entity-table').drawn = null;     // checkboxes may differ from what was last drawn
  drawEntities();
}
// Resolves true when saved. Failures are reported and the table shows what is really stored.
const changeEntities = (changes, add) => queued(async () => {
  try {
    await api('entities', {revision: catalog.data.revision || 0, changes, add});
    await loadEntities(); redrawEntities();
    return true;
  } catch (e) {
    failed(e);
    try { await loadEntities(); } catch { /* the connection banner covers this */ }
    redrawEntities();
    return false;
  }
});
function matching() {
  const needle = catalog.search.toLowerCase();
  if (catalog.tab === 'unmapped') return catalog.data.unmapped.filter(u => !needle || `${u.address} ${u.name} ${u.reason}`.toLowerCase().includes(needle));
  return catalog.data.entities.filter(e => (!catalog.platform || e.platform === catalog.platform) &&
    (!catalog.review || e.confidence === 'low' || e.confidence === 'medium') &&
    (!needle || `${e.name} ${e.room} ${Object.values(e.addresses).join(' ')}`.toLowerCase().includes(needle)));
}
function engineLine() {
  const e = app.engine;
  if (!app.config.engine_enabled) return `<span class="dot warn">Control is off.</span> <button id="engine-on" data-key="engine-on">Turn control on</button>`;
  if (app.runtime.needs_restart || app.dirty) return '<span class="dot warn">Save and restart to apply your changes.</span>';
  const bus = `bus ${e.bus ? 'connected' : 'not connected'}${e.dropped_commands ? `, ${e.dropped_commands} commands dropped while the bus was down` : ''}`;
  if (!app.config.mqtt_publish) return `<span class="dot ${e.bus ? 'ok' : 'bad'}">Control on: ${bus}. Not shown in Home Assistant.</span> <button id="publish-ha" data-key="publish-ha">Show in Home Assistant</button>`;
  return `<span class="dot ${e.bus && e.mqtt ? 'ok' : 'bad'}">Control on: ${bus}, MQTT ${e.mqtt ? 'connected' : 'not connected'}, ${e.entities || 0} published to Home Assistant.</span> ${esc(e.error || '')}`;
}
function drawEntities() {
  if (current !== 'entities') return;
  const rows = matching(), shown = rows.slice(0, 500), d = catalog.data, entities = catalog.tab === 'entities';
  setHTML($('engine-line'), engineLine());
  setHTML($('entity-tabs'), tabs({entities: `Devices (${d.entities.length})`, unmapped: `Not mapped (${d.unmapped.length})`}, catalog.tab));
  $('x-platform').hidden = $('x-review-label').hidden = $('bulk').hidden = !entities;
  if (entities) for (const [id, label, enabled] of [['bulk-on', 'Enable', true], ['bulk-off', 'Disable', false]]) {
    const count = rows.filter(e => e.enabled !== enabled).length;
    $(id).textContent = count ? `${label} ${count}` : label;
    $(id).disabled = !count;
    $(id).title = `${label} every entity matching the current filter`;
  }
  let html;
  if (!shown.length) {
    html = d.entities.length || d.unmapped.length
      ? `<p class="empty">${catalog.search || catalog.platform || catalog.review ? 'Nothing matches this filter.' : entities ? 'No entities yet.' : 'Every group address became part of an entity.'}</p>`
      : '<div class="start"><h2>No entities yet</h2><p>Import your ETS project file to create them all at once, or add one by hand.</p><div class="actions"><button class="primary" data-start="import">Import ETS project</button><button data-start="add">Add by hand</button></div></div>';
  } else if (!entities) {
    html = `<table><thead><tr><th>Address</th><th>Name</th><th>Type</th><th>Why it is not an entity</th></tr></thead><tbody>${
      shown.map(u => `<tr><td>${esc(u.address)}</td><td>${esc(u.name)}</td><td>${esc(u.dpt || '')}</td><td class="wide">${esc(u.reason)}</td></tr>`).join('')}</tbody></table>`;
  } else {
    html = `<table><thead><tr><th>On</th><th>Name</th><th>Room</th><th>Type</th><th>Addresses</th><th>Match</th></tr></thead><tbody>${
      shown.map(e => `<tr data-row data-key="${esc(e.id)}" tabindex="0"><td><input type="checkbox" class="switch" data-control="enable" ${e.enabled ? 'checked' : ''} aria-label="Enable ${esc(e.name)}"></td><td class="wide">${esc(e.name)}</td><td>${esc(e.room)}</td><td>${PLATFORMS[e.platform] || esc(e.platform)}</td>
        <td>${esc(Object.values(e.addresses).join(', '))}</td><td class="${e.confidence === 'low' ? 'warn-text' : 'dim'}">${esc(e.confidence)}</td></tr>`).join('')}</tbody></table>`;
  }
  setHTML($('entity-table'), html);
  $('entity-count').textContent = rows.length > shown.length ? `Showing 500 of ${rows.length}` : '';
}
function setEnabled(list, enabled) {
  return changeEntities(list.map(e => ({id: e.id, enabled}))).then(ok => {
    if (!ok) return;
    const what = list.length === 1 ? `“${list[0].name}”` : plural(list.length, 'entity', 'entities');
    toast(`${what} ${enabled ? 'enabled' : 'disabled'}.`, {undo: () => changeEntities(list.map(e => ({id: e.id, enabled: !enabled})))
      .then(undone => undone && toast('Undone.'))});
  });
}
function entityPanel(e, row) {
  const body = openPanel(e.name, `<form data-edit="existing" novalidate>
    <label>Name<input name="name" value="${esc(e.name)}" maxlength="80" required></label>
    <label>Room<input name="room" value="${esc(e.room)}" maxlength="80"></label>
    <label>Type<select name="platform">${options(PLATFORMS, e.platform)}</select></label>
    <label class="check"><input type="checkbox" class="switch" name="enabled" ${e.enabled ? 'checked' : ''}> Create in Home Assistant</label>
    <div class="actions"><button class="primary">Save entity</button></div></form>
    <dl>${Object.entries(e.addresses).map(([key, a]) => `<dt>${KEYS[key] || esc(key)}</dt><dd>${esc(a)} <span class="dim">${esc(e.dpt?.[key] || '')}</span></dd>`).join('')}</dl>
    <p class="hint">Flappy guessed this from names and datapoint types (match: ${esc(e.confidence)}). Your changes survive the next import.</p>`, row);
  body.querySelector('form').onsubmit = event => {
    event.preventDefault();
    const form = event.target, f = form.elements;
    if (!validate(form)) return;
    busy(form.querySelector('button.primary'), 'Saving…', async () => {
      if (await changeEntities([{id: e.id, name: f.name.value, room: f.room.value, platform: f.platform.value, enabled: f.enabled.checked}])) {
        if (body.isConnected) closePanel();
        toast(`“${f.name.value.trim()}” saved.`);
      }
    });
  };
}
const gaInput = (name, value = '', required = false) => `<input name="${name}" list="ga" value="${esc(value)}" placeholder="1/2/3" data-check="group" autocomplete="off" ${required ? 'required' : ''}>`;
function addPanel(from = {}) {
  const body = openPanel('Add a device', `<form data-edit="new" novalidate>
    <label>Type<select name="platform">${options(PLATFORMS, from.platform || 'light')}</select></label>
    <label>Name<input name="name" value="${esc(from.name || '')}" maxlength="80" required></label><label>Room<input name="room" maxlength="80"></label>
    <fieldset id="ga-fields"></fieldset>
    <div class="actions"><button class="primary">Add device</button></div></form>`);
  const form = body.querySelector('form');
  const fields = () => {
    const platform = form.elements.platform.value;
    // The first address makes the entity work; the others are optional extras.
    body.querySelector('#ga-fields').innerHTML = FIELDS[platform].map((key, n) => `<label>${KEYS[key]}${n ? ' (optional)' : ''}${gaInput('ga-' + key, '', !n)}</label>`).join('')
      + (platform === 'sensor' ? `<label>What the value means<select name="dpt">${dptOptions(from.dpt || '9.001')}</select></label>` : '');
    if (from.address) body.querySelector('#ga-fields input').value = from.address;
  };
  form.elements.platform.onchange = fields; fields();
  form.onsubmit = event => {
    event.preventDefault();
    if (!validate(form)) return;
    const f = form.elements, platform = f.platform.value;
    const addresses = Object.fromEntries(FIELDS[platform].map(key => [key, f['ga-' + key].value.trim()]));
    busy(form.querySelector('button.primary'), 'Adding…', async () => {
      if (await changeEntities([], {platform, name: f.name.value, room: f.room.value, dpt: f.dpt?.value, addresses})) {
        if (body.isConnected) closePanel();
        toast(`“${f.name.value.trim()}” added. Operate it on the Control page.`);
        if (current === 'control') { $('devices').drawn = null; drawControl(); }
      }
    });
  };
}

// XMLHttpRequest, because fetch cannot report how much of a large file has been sent.
function upload(file, password, progress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open('POST', 'api/ets');
    request.setRequestHeader('Content-Type', 'application/octet-stream');
    request.setRequestHeader('X-Project-Password', encodeURIComponent(password));
    request.upload.onprogress = e => e.lengthComputable && progress(e.loaded / e.total);
    request.upload.onload = () => progress(1);
    request.onload = () => {
      let data = {};
      try { data = JSON.parse(request.responseText); } catch { /* reported below */ }
      if (request.status === 200 && !data.error) resolve(data);
      else reject(new Error(data.error || `Flappy did not answer (HTTP ${request.status})`));
    };
    request.onerror = () => reject(new Error('The upload was interrupted. Check the connection and try again.'));
    request.send(file);
  });
}
function importPanel() {
  const project = catalog.data.project;
  const body = openPanel('Import ETS project', `<form novalidate>
    <p>In ETS, export the project and choose the <b>.knxproj</b> file here.</p>
    <label>Project file<input type="file" name="file" accept=".knxproj" required></label>
    <label>Project password<input type="password" name="password" autocomplete="off"><small>Only if the project has one. It is not stored.</small></label>
    <div class="actions"><button class="primary">Import project</button></div>
    <progress hidden max="1"></progress><p class="hint" id="import-result" role="status"></p></form>
    <div id="next-step"></div>
    ${catalog.data.can_undo ? '<div class="actions"><button type="button" id="undo-import">Undo last import</button></div>' : ''}
    ${project ? `<p class="hint">Last import: ${esc(typeof project === 'string' ? project : project.name || '')}. Importing again keeps your edits and hand-added entities.</p>` : ''}`);
  body.querySelector('#undo-import')?.addEventListener('click', e => confirmClick(e.target, 'Click again to go back', button => busy(button, 'Restoring…', async () => {
    await queued(async () => { await api('entities', {undo_import: true}); await loadEntities(); });
    redrawEntities();
    if (body.isConnected) closePanel();
    toast('Restored the entities from before the last import.');
  })));
  const form = body.querySelector('form'), out = body.querySelector('#import-result'), bar = body.querySelector('progress');
  form.onsubmit = async event => {
    event.preventDefault();
    const input = form.elements.file, file = input.files[0];
    mark(input, !file ? 'Choose the project file.' : !/\.knxproj$/i.test(file.name) ? 'This is not a .knxproj file.' : file.size > 100 * 1024 * 1024 ? 'The file is larger than 100 MB.' : '');
    if (input.hasAttribute('aria-invalid')) return;
    if (app.importing) { toast('An import is already running.', {tone: 'info'}); return; }
    app.importing = true;
    let seconds = 0, timer = 0;
    await busy(form.querySelector('button'), 'Importing…', async () => {
      out.className = 'hint'; bar.hidden = false; bar.value = 0;
      body.querySelector('#next-step').innerHTML = '';
      try {
        const result = await upload(file, form.elements.password.value, done => {
          if (done < 1) { bar.value = done; out.textContent = `Uploading, ${Math.round(done * 100)} %`; return; }
          if (timer) return;
          bar.removeAttribute('value');
          const tick = () => out.textContent = `Reading the project, ${seconds++} s. Large projects take a few minutes.`;
          tick(); timer = setInterval(tick, 1000);
        });
        const summary = `Imported ${plural(result.addresses, 'group address', 'group addresses')}: ${plural(result.entities, 'entity', 'entities')}, ${result.unmapped} not mapped.`;
        await loadEntities(); redrawEntities();
        toast(summary);
        out.className = 'ok-text'; out.textContent = summary;
        const next = body.querySelector('#next-step');
        if (!app.config.engine_enabled || !app.config.mqtt_publish) offerEngine(next);
        else out.textContent += ' Home Assistant gets them within a few seconds.';
        if (current === 'control') { $('devices').drawn = null; drawControl(); }
        next.insertAdjacentHTML('afterbegin', '<div class="actions"><button type="button" id="next-knx">Create in KNX integration instead</button></div>');
        next.querySelector('#next-knx').onclick = knxPanel;
      } catch (e) {
        out.className = 'bad-text'; out.textContent = e.message;
        if (!body.isConnected) failed(e);       // the panel was closed, so say it out loud
      } finally { clearInterval(timer); bar.hidden = true; }
    });
    app.importing = false;
  };
}
const EXPORT_STATES = {new: 'Will be created', created: 'Created', exists: 'Already there', removed: 'Deleted in Home Assistant', skipped: 'Skipped', failed: 'Failed'};
async function knxPanel() {
  const body = openPanel('Create in KNX integration', '<p class="working" role="status">Asking Home Assistant what it already has…</p>');
  const draw = (result, finished) => {
    const c = result.counts, rows = result.entities.filter(r => ['failed', 'skipped', 'removed'].includes(r.status));
    body.innerHTML = `<p>${finished ? '<span class="dot ok">Done.</span>' : 'Home Assistant’s own KNX integration will own these, so you can edit them there. Existing entities are never changed.'}</p>
      <dl>${Object.entries(c).map(([k, n]) => `<dt>${EXPORT_STATES[k] || esc(k)}</dt><dd>${n}</dd>`).join('') || '<dt>Enabled entities</dt><dd>0</dd>'}</dl>
      ${!finished && c.new ? `<div class="actions"><button class="primary" id="do-export">Create ${plural(c.new, 'entity', 'entities')}</button></div>` : ''}
      ${!finished && !c.new ? '<p class="hint">Nothing new to create.</p>' : ''}
      ${!finished && c.removed ? '<label class="check"><input type="checkbox" id="recreate"> Also recreate the ones deleted in Home Assistant</label><div class="actions"><button id="do-recreate" disabled>Recreate</button></div>' : ''}
      ${rows.length ? `<h3>Needs a look</h3>${rows.map(r => `<p><b>${esc(r.name)}</b><br><span class="dim">${esc(r.detail)}</span></p>`).join('')}` : ''}`;
    const run = (button, recreate) => busy(button, 'Creating, keep waiting…', async () => {
      const done = await api('export', {create: true, recreate});
      draw(done, true);
      const bad = done.counts.failed || 0;
      toast(`Created ${plural(done.counts.created || 0, 'entity', 'entities')} in the KNX integration${bad ? `, ${bad} failed` : ''}.`, {tone: bad ? 'error' : 'ok'});
    });
    body.querySelector('#do-export')?.addEventListener('click', e => run(e.target, false));
    body.querySelector('#recreate')?.addEventListener('change', e => body.querySelector('#do-recreate').disabled = !e.target.checked);
    body.querySelector('#do-recreate')?.addEventListener('click', e => run(e.target, true));
  };
  try { draw(await api('export', {create: false}), false); }
  catch (e) {
    body.innerHTML = `<p class="bad-text" role="alert">${esc(e.message)}</p><div class="actions"><button>Try again</button></div>`;
    body.querySelector('button').onclick = knxPanel;
  }
}
function offerEngine(box) {
  box.innerHTML = `<p>${app.config.engine_enabled ? 'They are ready on the Control page. ' : ''}Flappy can also show them in Home Assistant itself. This needs the Mosquitto broker add-on.${app.dirty ? ' Your other unsaved changes are saved too.' : ''}</p><div class="actions"><button type="button" class="primary">Show in Home Assistant and restart</button></div>`;
  box.querySelector('button').onclick = e => busy(e.target, 'Restarting…', async () => {
    Object.assign(app.config, {engine_enabled: true, mqtt_publish: true});
    await api('config', app.config); await loadConfig();
    await restart();
    box.textContent = 'Restarting. Entities appear in Home Assistant once the engine connects.';
  });
}
views.entities = {
  title: 'Devices', hint: 'What you can operate, and what Home Assistant gets.', every: 4000,
  async render(el) {
    el.insertAdjacentHTML('beforeend', `<p class="notice" id="engine-line"></p>
      <div class="toolbar"><button id="import" class="primary">Import ETS project</button><button id="to-knx">Create in KNX integration</button><button id="add-entity">Add by hand</button></div>
      <div id="entity-tabs"></div>
      <div class="toolbar"><input type="search" id="x-search" placeholder="Name, room or address" aria-label="Search entities" value="${esc(catalog.search)}">
      <select id="x-platform" aria-label="Type"><option value="">All types</option>${options(PLATFORMS, catalog.platform)}</select>
      <label class="check" id="x-review-label"><input type="checkbox" id="x-review" ${catalog.review ? 'checked' : ''}> Uncertain only</label>
      <span class="grow"></span><span class="dim" id="entity-count"></span>
      <span id="bulk" class="actions"><button id="bulk-on">Enable</button><button id="bulk-off">Disable</button></span></div>
      <div class="scroll" id="entity-table"><p class="working">Loading…</p></div>`);
    $('import').onclick = () => guard(importPanel);
    $('to-knx').onclick = () => guard(knxPanel);
    $('add-entity').onclick = () => guard(addPanel);
    $('entity-tabs').onclick = e => { const tab = e.target.dataset.tab; if (tab) guard(() => { catalog.tab = tab; closePanel(); drawEntities(); }); };
    $('x-search').oninput = e => { catalog.search = e.target.value.trim(); drawEntities(); };
    $('x-platform').onchange = e => { catalog.platform = e.target.value; drawEntities(); };
    $('x-review').onchange = e => { catalog.review = e.target.checked; drawEntities(); };
    for (const [id, enabled] of [['bulk-on', true], ['bulk-off', false]]) $(id).onclick = e => {
      const list = matching().filter(x => x.enabled !== enabled);
      busy(e.target, 'Saving…', () => setEnabled(list, enabled)).then(drawEntities);
    };
    $('engine-line').onclick = e => {
      if (e.target.id === 'engine-on') turnOn({engine_enabled: true}, e.target);
      else if (e.target.id === 'publish-ha') turnOn({mqtt_publish: true}, e.target);
    };
    $('entity-table').onclick = e => {
      const start = e.target.dataset.start;
      if (start) { guard(start === 'import' ? importPanel : addPanel); return; }
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      const item = catalog.data.entities.find(x => x.id === row.dataset.key);
      if (e.target.dataset.control === 'enable') { e.target.disabled = true; $('entity-table').drawn = null; setEnabled([item], e.target.checked); }
      else guard(() => entityPanel(item, row));
    };
    await loadEntities(); drawEntities();
  },
  poll() { setHTML($('engine-line'), engineLine()); },     // the table is not redrawn under the user
};

// ── Rules ───────────────────────────────────────────────────────────
let rules = {revision: 0, rules: []};
const valueHint = 'on, off, toggle or a number';
const stepText = s => `${s.address} ${s.value || 'any'}`;

// `change` receives the latest list, so quick successive edits build on each other.
const saveRules = change => queued(async () => {
  let ok = true;
  try { await api('rules', {revision: rules.revision, rules: change(rules.rules)}); }
  catch (e) { failed(e); ok = false; }
  try { rules = await api('rules'); } catch (e) { if (ok) failed(e); }
  if (current === 'rules') { $('rule-rows').drawn = null; drawRules(); }
  return ok;
});
function drawRules() {
  if (current !== 'rules') return;
  const live = app.engine.rules || {};
  setHTML($('rule-line'), !app.config.engine_enabled ? '<span class="dot warn">Control is off, so rules do not run.</span> <a href="#settings">Turn it on in Settings</a>'
    : app.runtime.needs_restart || app.dirty ? '<span class="dot warn">Save and restart Flappy to start the engine.</span>'
    : `<span class="dot ${app.engine.bus ? 'ok' : 'bad'}">${app.engine.bus ? 'Rules are running' : 'No bus connection, so rules cannot run'}</span>`);
  setHTML($('rule-rows'), rules.rules.map(r => {
    const s = live[r.id];
    return `<tr data-row data-key="${esc(r.id)}" tabindex="0"><td><input type="checkbox" class="switch" data-control="enable" ${r.enabled ? 'checked' : ''} aria-label="Enable ${esc(r.name)}"></td><td>${esc(r.name)}</td>
      <td>${esc(stepText(r.when))}${r.when.source ? ' from ' + esc(r.when.source) : ''}</td><td class="wide">${esc(r.then.map(a => stepText(a) + (a.delay ? ` after ${a.delay} s` : '')).join(', '))}</td>
      <td>${s?.paused ? '<span class="bad-text">paused: firing too often</span>' : s ? `${plural(s.count, 'time')}, last ${when(s.last)}` : 'not yet'}</td></tr>`;
  }).join('') || emptyRow(5, 'No rules yet. A rule sends telegrams when another one arrives, even while Home Assistant restarts. Choose “New rule” to make one.'));
}
const ruleStep = (kind, s = {}) => `<fieldset class="step" data-kind="${kind}">
  <div class="pair"><label>Address${gaInput('address', s.address || '', true)}</label>
  <label>Value<input name="value" value="${esc(s.value || '')}" placeholder="${kind === 'then' ? valueHint : 'on, off or a number'}" required></label></div>
  <div class="pair"><label>Datapoint type<input name="dpt" value="${esc(s.dpt || app.dpts[s.address] || '1.001')}" required></label>
  ${kind === 'then' ? `<label>Delay (seconds)<input name="delay" type="number" min="0" max="86400" step="any" value="${s.delay || 0}"></label>` : '<span></span>'}</div>
  <div><button type="button" class="quiet" data-drop>Remove this ${kind === 'then' ? 'action' : 'condition'}</button></div></fieldset>`;
function rulePanel(rule, row) {
  const existing = !!rule;
  const r = rule || {id: uid('rule'), name: '', enabled: true, when: {}, if: [], then: [{}]};
  const body = openPanel(existing ? r.name : 'New rule', `<form data-edit="${existing ? 'existing' : 'new'}" novalidate>
    <label>Name<input name="name" value="${esc(r.name)}" maxlength="80" required></label>
    <h3>When a write arrives</h3>
    <div class="pair"><label>Address${gaInput('w-address', r.when.address || '', true)}</label>
    <label>Value<input name="w-value" value="${esc(r.when.value || '')}" placeholder="any"></label></div>
    <div class="pair"><label>Datapoint type<input name="w-dpt" value="${esc(r.when.dpt || '1.001')}" required></label>
    <label>Only from device<input name="w-source" value="${esc(r.when.source || '')}" placeholder="any" data-check="device"></label></div>
    <h3>Only if</h3><div id="ifs">${r.if.map(s => ruleStep('if', s)).join('')}</div><div><button type="button" data-add="if">Add condition</button></div>
    <h3>Then send</h3><div id="thens">${r.then.map(s => ruleStep('then', s)).join('')}</div><div><button type="button" data-add="then">Add action</button></div>
    <p class="hint">Firing again restarts delayed actions. A plain button-to-light link is faster and safer programmed in ETS.</p>
    <div class="actions"><button class="primary">Save rule</button>${existing ? '<button type="button" class="danger" id="delete-rule">Delete</button>' : ''}</div></form>`, row);
  const form = body.querySelector('form');
  form.addEventListener('click', e => {
    const kind = e.target.dataset.add;
    if (kind) {
      body.querySelector(`#${kind}s`).insertAdjacentHTML('beforeend', ruleStep(kind));
      body.querySelector(`#${kind}s .step:last-child input`).focus();
    }
    if ('drop' in e.target.dataset) e.target.closest('.step').remove();
  });
  body.querySelector('#delete-rule')?.addEventListener('click', e => busy(e.target, 'Deleting…', async () => {
    const index = rules.rules.findIndex(x => x.id === r.id), removed = rules.rules[index];
    if (!await saveRules(list => list.filter(x => x.id !== r.id))) return;
    if (body.isConnected) closePanel();
    toast(`Rule “${removed.name}” deleted.`, {undo: () => saveRules(list => list.toSpliced(index, 0, removed)).then(ok => ok && toast('Rule restored.'))});
  }));
  form.onsubmit = event => {
    event.preventDefault();
    if (!validate(form)) return;
    if (!form.querySelector('.step[data-kind="then"]')) { toast('Add at least one action under “Then send”.', {tone: 'error'}); return; }
    const read = name => form.elements[name].value.trim();
    const steps = kind => [...form.querySelectorAll(`.step[data-kind="${kind}"]`)].map(set =>
      Object.fromEntries([...set.querySelectorAll('input')].map(i => [i.name, i.value.trim()])));
    const out = {id: r.id, name: read('name'), enabled: r.enabled, if: steps('if'), then: steps('then'),
      when: {address: read('w-address'), value: read('w-value'), dpt: read('w-dpt'), source: read('w-source')}};
    busy(form.querySelector('button.primary'), 'Saving…', async () => {
      const ok = await saveRules(list => existing ? list.map(x => x.id === r.id ? {...out, enabled: x.enabled} : x) : [...list, out]);
      if (!ok) return;
      if (body.isConnected) closePanel();
      toast(`Rule “${out.name}” saved.`);
    });
  };
}
views.rules = {
  title: 'Rules', hint: 'Run inside Flappy, next to the bus.', every: 3000,
  async render(el) {
    el.insertAdjacentHTML('beforeend', `<p class="notice" id="rule-line"></p><div class="toolbar"><button id="new-rule" class="primary" disabled>New rule</button></div>
      <div class="scroll"><table><thead><tr><th>On</th><th>Name</th><th>When</th><th>Then</th><th>Fired</th></tr></thead><tbody id="rule-rows">${loadingRows(5)}</tbody></table></div>`);
    $('new-rule').onclick = () => guard(() => rulePanel());
    $('rule-rows').onclick = e => {
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      const rule = rules.rules.find(x => x.id === row.dataset.key);
      if (e.target.dataset.control !== 'enable') { guard(() => rulePanel(rule, row)); return; }
      const enabled = e.target.checked;
      e.target.disabled = true;
      saveRules(list => list.map(x => x.id === rule.id ? {...x, enabled} : x)).then(ok => ok && toast(`Rule “${rule.name}” turned ${enabled ? 'on' : 'off'}.`));
    };
    rules = await api('rules');
    if (current !== 'rules') return;
    $('new-rule').disabled = false;
    drawRules();
  },
  poll: drawRules,
};

// ── Interfaces ──────────────────────────────────────────────────────
let found = [];
const where = i => i.type === 'usb' ? 'USB ' + i.device : `${i.host}:${i.port}`;

function interfaceRows(role) {
  const list = app.config.interfaces.filter(i => i.role === role);
  return list.map((i, n) => {
    const live = app.runtime.interfaces.find(r => r.id === i.id);
    const state = !live ? '<span class="dim">after restart</span>' : `<span class="dot ${live.healthy ? 'ok' : live.healthy === false ? 'bad' : ''}">${live.active ? 'In use' : live.healthy === false ? 'Down' : !live.healthy ? 'Checking' : role === 'fallback' ? 'Standby' : 'Up'}</span>`;
    const move = (step, label, possible) => `<button data-move="${step}" data-control="move${step}" aria-label="Move ${esc(i.name)} ${label.toLowerCase()}" ${possible ? '' : 'disabled'}>${label}</button>`;
    return `<tr data-row data-key="${esc(i.id)}" tabindex="0"><td>${role === 'fallback' ? n + 1 : ''}</td><td>${esc(i.name)}</td><td>${esc(where(i))}${i.secure ? ', Secure' : ''}</td><td>${state}</td>
      <td>${live?.latency_ms == null ? '' : Math.round(live.latency_ms) + ' ms'}</td><td class="wide">${esc(live?.error || '')}</td>
      <td>${role === 'fallback' ? `${move(-1, 'Up', n > 0)} ${move(1, 'Down', n < list.length - 1)}` : ''}</td></tr>`;
  }).join('') || emptyRow(7, role === 'fallback' ? 'No interface yet. Add one by address, or let Flappy find it on the network or USB.' : 'Interfaces here are watched but never used to send.');
}
function drawInterfaces() {
  if (current !== 'interfaces') return;
  setHTML($('fallback-rows'), interfaceRows('fallback'));
  setHTML($('monitor-rows'), interfaceRows('monitor'));
}
function moveInterface(item, step) {
  const all = app.config.interfaces, list = all.filter(i => i.role === 'fallback');
  const other = list[list.indexOf(item) + step];
  if (!other) return;
  const a = all.indexOf(item), b = all.indexOf(other);
  [all[a], all[b]] = [all[b], all[a]];
  changed(); drawInterfaces();
  toast(`${item.name} is now priority ${list.indexOf(item) + step + 1}. Save to apply.`, {tone: 'info'});
}
function editInterface(item, row) {
  const existing = app.config.interfaces.some(i => i.id === item.id);
  const v = {name: '', type: 'ip', role: 'fallback', host: '', port: 3671, protocol: 'auto', device: '', mode: 'auto', baud: 19200, secure: false, user_id: 1, telegrams: false, extra_args: '', knx_address: '', client_address: '', ...item};
  const live = app.runtime.interfaces.find(r => r.id === item.id);
  const text = (key, label, extra = '') => `<label>${label}<input name="${key}" value="${esc(v[key])}" ${extra}></label>`;
  const secret = (key, label) => `<label>${label}<input type="password" name="${key}" value="${esc(v[key] || '')}" autocomplete="new-password" placeholder="${v[key + '_set'] ? 'Saved. Leave blank to keep' : ''}"></label>`;
  const select = (key, label, map) => `<label>${label}<select name="${key}">${options(map, String(v[key]))}</select></label>`;
  const body = openPanel(existing ? v.name : 'Add interface', `
    ${live && live.role === 'fallback' && live.healthy && !live.active && !app.runtime.stale ? '<div class="actions"><button id="use-now">Use this interface now</button></div>' : ''}
    <form data-edit="${existing ? 'existing' : 'new'}" novalidate>${text('name', 'Name', 'required maxlength="64"')}
    <div class="pair">${select('type', 'Connection', {ip: 'IP', usb: 'USB'})}${select('role', 'Job', {fallback: 'Fallback', monitor: 'Watch only'})}</div>
    <fieldset data-for="ip"><div class="pair">${text('host', 'Address', 'placeholder="192.168.1.10"')}${text('port', 'Port', 'type="number" min="1" max="65535" required')}</div>
      ${select('protocol', 'Protocol', {auto: 'Automatic', udp: 'UDP', tcp: 'TCP'})}
      <div class="actions"><button type="button" id="probe">Test connection</button></div><p class="hint" id="probe-result" role="status"></p>
      <label class="check"><input type="checkbox" class="switch" name="secure" ${v.secure ? 'checked' : ''}> KNX IP Secure</label>
      <fieldset data-for="secure">${secret('device_password', 'Device password')}${secret('user_password', 'User password')}${text('user_id', 'User ID', 'type="number" min="1" max="127" required')}</fieldset></fieldset>
    <fieldset data-for="usb">${text('device', 'Device path', 'placeholder="/dev/hidraw0"')}
      <div class="pair">${select('mode', 'Mode', {auto: 'Automatic', usb: 'USB', tpuart: 'TPUART', ft12: 'FT1.2'})}${text('baud', 'Baud rate', 'type="number" min="300" max="921600" required')}</div>
      <div class="pair">${text('knx_address', 'KNX address', 'placeholder="automatic" data-check="device"')}${text('client_address', 'Client addresses', 'placeholder="automatic"')}</div>
      ${text('extra_args', 'Extra knxd options')}</fieldset>
    <label class="check"><input type="checkbox" class="switch" name="telegrams" ${v.telegrams ? 'checked' : ''}> Listen for telegrams on this interface</label>
    <div class="actions"><button class="primary">${existing ? 'Apply' : 'Add'}</button>${existing ? '<button type="button" class="danger" id="remove">Remove</button>' : ''}</div></form>
    ${live ? `<dl><dt>Checks failed</dt><dd>${live.failures} of ${live.checks}</dd><dt>Last up</dt><dd>${when(live.last_up)}</dd><dt>Last down</dt><dd>${when(live.last_down)}</dd>
      ${live.telegrams ? `<dt>Telegram listener</dt><dd>${esc(live.telegrams.state)}, ${live.telegrams.received} received, ${live.telegrams.duplicates} duplicates ${esc(live.telegrams.error || '')}</dd>` : ''}</dl>` : ''}`, row);
  const form = body.querySelector('form'), f = form.elements;
  const sync = () => {
    body.querySelector('[data-for="ip"]').hidden = f.type.value !== 'ip';
    body.querySelector('[data-for="usb"]').hidden = f.type.value !== 'usb';
    body.querySelector('[data-for="secure"]').hidden = !f.secure.checked;
    f.host.required = f.type.value === 'ip'; f.device.required = f.type.value === 'usb';
  };
  form.onchange = sync; sync();
  body.querySelector('#probe').onclick = e => {
    const out = body.querySelector('#probe-result');
    const wrong = [f.host, f.port].filter(input => { const m = problem(input); mark(input, m); return m; });
    if (wrong.length) { wrong[0].focus(); return; }
    out.className = 'hint'; out.textContent = '';
    busy(e.target, 'Testing…', async () => {
      const r = await api('health', {host: f.host.value.trim(), port: Number(f.port.value)});
      out.className = r.reachable ? 'ok-text' : 'bad-text';
      out.textContent = r.reachable ? 'The interface answered. Tunnel slots and passwords are checked when connecting.' : 'No answer. Check address, power and network.';
    });
  };
  body.querySelector('#use-now')?.addEventListener('click', e => confirmClick(e.target, 'Click again to switch now', button => busy(button, 'Switching…', async () => {
    await api('select', {id: item.id});
    toast(`Switching to ${item.name}. Automatic failback still follows your settings.`);
    button.parentElement.remove();
  })));
  body.querySelector('#remove')?.addEventListener('click', () => {
    const index = app.config.interfaces.findIndex(i => i.id === item.id);
    app.config.interfaces.splice(index, 1);
    changed(); closePanel(); drawInterfaces();
    toast(`${item.name} removed. Save to apply.`, {undo: () => {
      app.config.interfaces.splice(index, 0, item); changed(); drawInterfaces(); toast(`${item.name} is back.`);
    }});
  });
  form.onsubmit = event => {
    event.preventDefault();
    if (!validate(form)) return;
    const usb = f.type.value === 'usb';
    const out = {id: item.id || uid('iface'), name: f.name.value.trim(), type: f.type.value, role: f.role.value, telegrams: f.telegrams.checked};
    if (usb) {
      Object.assign(out, {device: f.device.value.trim(), mode: f.mode.value, baud: Number(f.baud.value), extra_args: f.extra_args.value.trim()});
      for (const key of ['knx_address', 'client_address']) if (f[key].value.trim()) out[key] = f[key].value.trim();
      // Identity found by scanning stays only while the path is unchanged.
      if (out.device === item.device) for (const key of ['serial', 'vendor_id', 'product_id']) if (item[key]) out[key] = item[key];
    } else {
      Object.assign(out, {host: f.host.value.trim(), port: Number(f.port.value), protocol: f.protocol.value, secure: f.secure.checked, user_id: Number(f.user_id.value)});
      for (const key of ['device_password', 'user_password']) {
        if (f[key].value) out[key] = f[key].value;
        else if (item[key + '_set']) out[key + '_set'] = true;
      }
    }
    const index = app.config.interfaces.findIndex(i => i.id === out.id);
    if (index < 0) app.config.interfaces.push(out); else app.config.interfaces[index] = out;
    changed(); closePanel(); drawInterfaces();
    toast(`${out.name} ${index < 0 ? 'added' : 'updated'}. Save to apply.`, {tone: 'info'});
  };
}
function findPanel() {
  const body = openPanel('Find interfaces', `<label>Scan from this computer's address<input id="local-ip" placeholder="automatic"></label>
    <div class="actions"><button id="scan-ip" class="primary">Scan network</button><button id="scan-usb">Scan USB</button></div><div id="found" aria-live="polite"></div>`);
  const out = body.querySelector('#found');
  const scan = (type, button) => busy(button, 'Scanning…', async () => {
    out.innerHTML = '<p class="working">Looking for interfaces…</p>';
    let result;
    try { result = type === 'usb' ? await api('usb') : await api('discover', {local_ip: body.querySelector('#local-ip').value.trim() || '0.0.0.0'}); }
    catch (e) { out.innerHTML = `<p class="bad-text" role="alert">${esc(e.message)}</p>`; return; }
    found = (result.devices || []).map(d => type === 'usb'
      ? {name: [d.vendor, d.product].filter(Boolean).join(' ') || 'USB interface', type: 'usb', device: d.path, serial: d.serial || '', vendor_id: d.vendor_id || '', product_id: d.product_id || ''}
      : {name: d.name || d.host, type: 'ip', host: d.host, port: d.port, tunnelling: d.tunnelling});
    out.innerHTML = found.length
      ? `<p class="hint">Found ${plural(found.length, 'interface')}.</p>` + found.map((d, n) => `<p class="found"><b>${esc(d.name)}</b><br><span class="dim">${esc(where(d))}${d.tunnelling === false ? ', no tunnelling advertised' : ''}</span><br><button data-found="${n}">Set up</button></p>`).join('')
      : `<p class="hint">${esc(result.error || 'Nothing found. You can still add it by address or device path.')}</p>`;
  });
  body.querySelector('#scan-ip').onclick = e => scan('ip', e.target);
  body.querySelector('#scan-usb').onclick = e => scan('usb', e.target);
  out.onclick = e => { if (e.target.dataset.found !== undefined) { const {tunnelling, ...item} = found[e.target.dataset.found]; editInterface(item); } };
}
views.interfaces = {
  title: 'Interfaces', hint: 'Flappy uses the highest one that answers.', every: 3000,
  render(el) {
    const head = '<thead><tr><th>Priority</th><th>Name</th><th>Where</th><th>State</th><th>Reply</th><th>Last problem</th><th></th></tr></thead>';
    el.insertAdjacentHTML('beforeend', `<div class="toolbar"><button id="add-interface" class="primary">Add interface</button><button id="find">Find on network or USB</button></div>
      <div class="scroll" id="interface-tables"><table>${head}<tbody id="fallback-rows"></tbody></table>
      <p class="pad hint">An interface on another floor or line only works as a backup if your line couplers pass group telegrams between the lines.</p>
      <h2 class="section">Watch only</h2><table>${head}<tbody id="monitor-rows"></tbody></table></div>`);
    $('add-interface').onclick = () => guard(() => editInterface({}));
    $('find').onclick = () => guard(findPanel);
    $('interface-tables').onclick = e => {
      const row = e.target.closest('tr[data-row]'); if (!row) return;
      const item = app.config.interfaces.find(i => i.id === row.dataset.key);
      if (e.target.dataset.move) moveInterface(item, Number(e.target.dataset.move));
      else guard(() => editInterface(item, row));
    };
    drawInterfaces();
  },
  poll: drawInterfaces,
};

// ── Settings ────────────────────────────────────────────────────────
const SETTINGS = [
  ['Switching between interfaces', [
    ['failback_mode', 'When a higher interface returns', {auto: 'Switch back automatically', manual: 'Stay until I switch'}],
    ['failback_delay_seconds', 'Wait before switching back (seconds)', [0, 3600]],
    ['health_check_interval', 'Check every (seconds)', [1, 300]],
    ['connection_timeout', 'Give up on a check after (seconds)', [1, 30]],
    ['health_check_fall', 'Failed checks before marking down', [1, 20]],
    ['health_check_rise', 'Good checks before marking up', [1, 20]],
    ['drain_timeout_seconds', 'Time to finish commands before switching (seconds)', [1, 30]],
    ['notify_on_failover', 'Notify Home Assistant when Flappy switches', 'check'],
  ]],
  ['Clients', [
    ['frontend_protocol', 'Clients connect with', {udp: 'UDP', tcp: 'TCP'}],
    ['listen_port', 'Listen on port', [1, 65535]],
    ['max_sessions', 'Most clients at once', [1, 16]],
    ['session_timeout', 'Drop a silent client after (seconds)', [30, 3600]],
  ]],
  ['Control and protection', [
    ['engine_enabled', 'Control devices from Flappy and run rules', 'check'],
    ['mqtt_publish', 'Show devices in Home Assistant (needs an MQTT broker)', 'check'],
    ['suppress_loops', 'Drop telegrams that are looping', 'check'],
    ['log_level', 'Log detail', {debug: 'Debug', info: 'Info', warning: 'Warnings', error: 'Errors only'}],
  ]],
];
let settingsTab = 0;
const settingText = (kind, value) => kind === 'check' ? (value ? 'on' : 'off') : Array.isArray(kind) ? String(value) : kind[value] || String(value);
function markSetting(label, key, kind) {
  const edited = app.config[key] !== app.saved[key];
  label.classList.toggle('edited', edited);
  label.querySelector('small').textContent = edited ? `was ${settingText(kind, app.saved[key])}` : '';
}
views.settings = {
  title: 'Settings', hint: 'Changes apply after saving and restarting.',
  render(el) {
    const control = ([key, label, kind]) => {
      const value = app.config[key];
      const input = kind === 'check' ? `<input type="checkbox" class="switch" data-setting="${key}" ${value ? 'checked' : ''}>`
        : Array.isArray(kind) ? `<input type="number" data-setting="${key}" min="${kind[0]}" max="${kind[1]}" value="${esc(value)}" required>`
        : `<select data-setting="${key}">${options(kind, value)}</select>`;
      return `<label data-row-for="${key}"><span>${label}<small></small></span>${input}</label>`;
    };
    el.insertAdjacentHTML('beforeend', '<div id="settings-tabs"></div><div class="scroll"><div class="settings"></div></div>');
    const box = el.querySelector('.settings');
    const draw = () => {
      setHTML($('settings-tabs'), tabs(Object.fromEntries(SETTINGS.map(([title], n) => [n, title])), String(settingsTab)));
      const list = SETTINGS[settingsTab][1];
      box.innerHTML = list.map(control).join('');
      for (const [key, , kind] of list) markSetting(box.querySelector(`[data-row-for="${key}"]`), key, kind);
    };
    $('settings-tabs').onclick = e => { if (e.target.dataset.tab) { settingsTab = Number(e.target.dataset.tab); draw(); } };
    draw();
    box.oninput = e => {
      const input = e.target, key = input.dataset.setting;
      const message = input.type === 'number' ? problem(input) || (Number.isInteger(Number(input.value)) ? '' : 'Use a whole number.') : '';
      mark(input, message);
      if (message) return;
      app.config[key] = input.type === 'checkbox' ? input.checked : input.type === 'number' ? Number(input.value) : input.value;
      changed();
      markSetting(input.closest('label'), key, SETTINGS[settingsTab][1].find(s => s[0] === key)[2]);
    };
  },
};
