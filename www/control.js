'use strict';
// Operate the house straight from Flappy: rooms, devices, live state. No broker, no HA integration.
const control = {values: {}, pending: {}, room: '', search: '', dragging: false, loaded: false, starting: 0};

// What the bus last said for an address, or what was just asked for while the answer is on its way.
function lastData(address) {
  const wanted = control.pending[address];
  if (wanted && wanted.until > Date.now()) return wanted.data;
  return control.values[address] || '';
}
const hex = n => n.toString(16).padStart(2, '0');
// A device without a status address is followed through the address that commands it.
const stateAddress = (e, state, command) => e.addresses[state] || e.addresses[command];

const choice = (e, key, options, current) => options.map(([value, label]) =>
  `<button data-act="${key}" data-value="${value}" data-control="${key}-${value}" aria-pressed="${current === value}" aria-label="${esc(e.name)}: ${label}">${label}</button>`).join('');
const slider = (e, key, value, label) =>
  `<input type="range" min="0" max="100" value="${value ?? 0}" data-act="${key}" data-control="${key}" aria-label="${esc(e.name)}: ${label}"><output>${value == null ? '–' : value + ' %'}</output>`;

function deviceControls(e) {
  const a = e.addresses;
  if (e.platform === 'switch' || e.platform === 'light') {
    const data = lastData(stateAddress(e, 'switch_state', 'switch'));
    const level = lastData(stateAddress(e, 'brightness_state', 'brightness'));
    return [a.switch ? choice(e, 'switch', [['ON', 'On'], ['OFF', 'Off']], data ? (parseInt(data, 16) ? 'ON' : 'OFF') : '')
      : `<span>${data ? (parseInt(data, 16) ? 'On' : 'Off') : 'no status yet'}</span>`,
    a.brightness ? slider(e, 'brightness', level ? Math.round(parseInt(level, 16) * 100 / 255) : null, 'brightness') : ''];
  }
  if (e.platform === 'cover') {
    const data = lastData(stateAddress(e, 'position_state', 'position'));
    const open = data ? 100 - Math.round(parseInt(data, 16) * 100 / 255) : null;
    const buttons = (a.move ? choice(e, 'move', [['OPEN', 'Up']], '') : '') + (a.stop ? choice(e, 'stop', [['STOP', 'Stop']], '') : '')
      + (a.move ? choice(e, 'move', [['CLOSE', 'Down']], '') : '');
    return [buttons, a.position ? slider(e, 'position', open, 'percent open') : open == null ? '' : `<span>${open} % open</span>`];
  }
  if (e.platform === 'climate') {
    const now = lastData(a.temperature), target = lastData(stateAddress(e, 'setpoint_state', 'setpoint'));
    const set = target ? float9(parseInt(target, 16)) : null;
    const step = (delta, sign) => `<button data-act="setpoint" data-value="${(set ?? 21) + delta}" data-control="set${sign}" aria-label="${esc(e.name)}: ${sign === '+' ? 'warmer' : 'cooler'}">${sign}</button>`;
    return [a.setpoint ? `${step(-0.5, '−')}<b class="setpoint">${set == null ? '–' : set + ' °C'}</b>${step(0.5, '+')}` : '',
      now ? `<span class="dim">now ${float9(parseInt(now, 16))} °C</span>` : ''];
  }
  const data = lastData(a.value_state);
  return [data ? `<b>${esc(decodeValue(data, e.dpt?.value_state))}</b>` : '<span class="dim">no value yet</span>', ''];
}

function setupSteps() {
  const interfaces = app.config.interfaces.filter(i => i.role === 'fallback');
  const devices = catalog.data.entities.filter(e => e.enabled).length;
  const on = app.config.engine_enabled, linked = on && app.engine.bus && !app.runtime.needs_restart;
  const starting = !!app.restarting || (on && !linked && Date.now() - control.starting < 30000);
  return [
    {done: interfaces.length > 0, title: 'Connect to KNX', text: interfaces.length ? interfaces.map(i => i.name).join(', ') : 'Add the IP or USB interface of this house.',
      actions: interfaces.length ? '' : '<a class="button primary" href="#interfaces">Add interface</a>'},
    {done: devices > 0, title: 'Add your devices', text: devices ? plural(devices, 'device') + ' ready' : 'Import the ETS project file, or type group addresses in yourself.',
      actions: devices ? '' : '<button class="primary" data-do="import">Import ETS project</button><button data-do="add">Add by hand</button>'},
    {done: linked, title: 'Turn control on', text: linked ? 'Flappy is connected to the bus.' : starting ? 'Starting…' : app.dirty ? 'Save your changes first.' : on ? 'Waiting for the bus. Check the interface is reachable.' : 'Flappy restarts once. Nothing else to install.',
      actions: on || app.dirty ? '' : '<button class="primary" data-do="on">Turn on</button>'},
  ];
}
function drawControl() {
  if (current !== 'control' || control.dragging || !control.loaded) return;
  const steps = setupSteps(), ready = steps.every(s => s.done);
  setHTML($('setup'), ready ? '' : `<ol class="setup">${steps.map((s, n) => `<li class="${s.done ? 'done' : ''}">
    <span class="mark" aria-label="${s.done ? 'Done' : 'Step ' + (n + 1)}">${s.done ? '✓' : n + 1}</span>
    <div><b>${s.title}</b><p class="dim">${esc(s.text)}</p></div><div class="actions">${s.actions}</div></li>`).join('')}</ol>`);
  const all = catalog.data.entities.filter(e => e.enabled), needle = control.search.toLowerCase();
  const rooms = [...new Set(all.map(e => e.room || 'No room'))].sort((a, b) => a.localeCompare(b, undefined, {numeric: true}));
  if (control.room && !rooms.includes(control.room)) control.room = '';
  setHTML($('rooms'), rooms.length > 1 ? tabs(Object.fromEntries([['', 'All rooms'], ...rooms.map(r => [esc(r), esc(r)])]), esc(control.room)) : '');
  const shown = all.filter(e => (!control.room || (e.room || 'No room') === control.room) && (!needle || `${e.name} ${e.room}`.toLowerCase().includes(needle)));
  const table = rooms.map(room => {
    const list = shown.filter(e => (e.room || 'No room') === room);
    if (!list.length) return '';
    return `<tr class="room"><th colspan="3">${esc(room)}</th></tr>` + list.map(e => {
      const [main, extra] = deviceControls(e);
      return `<tr data-key="${esc(e.id)}"><td class="wide">${esc(e.name)}</td><td><div class="controls">${main}</div></td><td><div class="controls">${extra}</div></td></tr>`;
    }).join('');
  }).join('');
  setHTML($('devices'), shown.length ? `<table class="devices${ready ? '' : ' idle'}"><tbody>${table}</tbody></table>`
    : `<p class="empty">${all.length ? 'No device matches.' : 'Your rooms and devices appear here.'}</p>`);
}

async function send(entity, key, value) {
  try {
    await api('control', {id: entity.id, key, value});
  } catch (e) { failed(e); $('devices').drawn = null; drawControl(); return; }
  // Show the new state at once; the real one replaces it as soon as the actuator reports.
  const state = {switch: ['switch_state', value === 'ON' ? '01' : '00'], brightness: ['brightness_state', hex(Number(value))],
    position: ['position_state', hex(Math.round((100 - value) * 255 / 100))]}[key];
  if (state) control.pending[stateAddress(entity, state[0], key)] = {data: state[1], until: Date.now() + 2500};
  if (key === 'setpoint') {
    let mantissa = Math.round(value * 100), exponent = 0;
    while (mantissa > 2047 || mantissa < -2048) { mantissa = Math.round(mantissa / 2); exponent++; }
    const raw = (mantissa < 0 ? 0x8000 : 0) | (exponent << 11) | (mantissa & 0x7FF);
    control.pending[stateAddress(entity, 'setpoint_state', 'setpoint')] = {data: hex(raw >> 8) + hex(raw & 255), until: Date.now() + 2500};
  }
  if (key === 'move' || key === 'stop') toast(`${entity.name}: ${{OPEN: 'up', CLOSE: 'down', STOP: 'stop'}[value]} sent.`);
  $('devices')?.querySelector(`[data-key="${CSS.escape(entity.id)}"]`)?.classList.add('sent');
  drawControl();
}

async function turnOn(settings, button) {
  await busy(button, 'Starting…', async () => {
    Object.assign(app.config, settings);
    await api('config', app.config); await loadConfig();
    control.starting = Date.now();
    await restart();
  });
}

views.control = {
  title: 'Control', hint: 'Operate your devices straight from Flappy.', every: 1000,
  async render(el) {
    control.loaded = false; control.dragging = false;
    el.insertAdjacentHTML('beforeend', `<div id="setup" class="gap"></div>
      <div class="toolbar"><input type="search" id="c-search" placeholder="Device or room" aria-label="Search devices" value="${esc(control.search)}">
      <span class="grow"></span><span id="publish"></span></div><div id="rooms"></div>
      <div class="scroll" id="devices"><p class="working">Loading…</p></div>`);
    $('c-search').oninput = e => { control.search = e.target.value.trim(); drawControl(); };
    $('rooms').onclick = e => { if (e.target.dataset.tab !== undefined) { control.room = e.target.textContent === 'All rooms' ? '' : e.target.textContent; drawControl(); } };
    $('setup').onclick = e => {
      const action = e.target.dataset.do;
      if (action === 'import') guard(importPanel);
      else if (action === 'add') guard(() => addPanel());
      else if (action === 'on') turnOn({engine_enabled: true}, e.target);
    };
    $('publish').onclick = e => { if (e.target.id === 'publish-on') turnOn({engine_enabled: true, mqtt_publish: true}, e.target); };
    const devices = $('devices');
    const entity = target => catalog.data.entities.find(x => x.id === target.closest('tr[data-key]').dataset.key);
    devices.onclick = e => { const b = e.target.closest('button[data-act]'); if (b) send(entity(b), b.dataset.act, b.dataset.value); };
    // The table must not be redrawn under a slider that is being dragged.
    devices.addEventListener('pointerdown', e => { if (e.target.type === 'range') control.dragging = true; });
    devices.addEventListener('pointerup', () => setTimeout(() => control.dragging = false, 100));
    devices.addEventListener('pointercancel', () => control.dragging = false);
    devices.oninput = e => { if (e.target.type === 'range') e.target.nextElementSibling.textContent = e.target.value + ' %'; };
    devices.onchange = e => {
      if (e.target.type !== 'range') return;
      control.dragging = false;
      const percent = Number(e.target.value), key = e.target.dataset.act;
      send(entity(e.target), key, key === 'brightness' ? Math.round(percent * 255 / 100) : percent);
    };
    await Promise.all([loadEntities(), this.read()]);
    control.loaded = true; drawControl();
  },
  async read() {
    const {addresses} = await api('addresses');
    control.values = Object.fromEntries(addresses.map(r => [r.address, r.data]));
  },
  async poll() {
    await this.read();
    if (current !== 'control') return;
    setHTML($('publish'), app.config.engine_enabled && !app.config.mqtt_publish && !app.dirty
      ? '<button id="publish-on" data-key="publish" title="Needs the Mosquitto broker. Flappy restarts once.">Also show in Home Assistant</button>' : '');
    drawControl();
  },
};
