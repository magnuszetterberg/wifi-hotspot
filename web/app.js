// Browser UI for hotspot.py. Polls /api/status and renders it; settings are
// saved to the server as they are edited, so every open browser shows the same.
'use strict';

const POLL_MS = 3000;
const BUSY_POLL_MS = 1000;
const SAVE_DELAY_MS = 500;

const $ = (id) => document.getElementById(id);

let st = null;             // latest status from the server
let lastEventId = null;    // events up to here have been shown
let pollTimer = null;
let epoch = 0;             // bumped by local edits and actions; older poll replies are stale
let shownConfig = '';      // JSON of the server config the form currently shows
let saveTimer = null;
let saving = Promise.resolve();

// ---- small helpers --------------------------------------------------------

const ICONS = {
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4V4h11v1"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.7"/><path d="M20 3v5h-5"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13M10 11v5M14 11v5"/>',
  pin: '<path d="M9 4h6l-1 6 4 4H6l4-4zM12 14v6"/>',
  eye: '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
  wifi: '<path d="M3 9.5a13 13 0 0 1 18 0M6.5 13a8 8 0 0 1 11 0M10 16.5a3 3 0 0 1 4 0"/><circle cx="12" cy="19.5" r=".6"/>',
  wired: '<rect x="8" y="3" width="8" height="6" rx="1"/><rect x="3" y="15" width="7" height="6" rx="1"/><rect x="14" y="15" width="7" height="6" rx="1"/><path d="M12 9v3M6.5 15v-3h11v3"/>',
  warning: '<path d="M12 4 2.5 20h19zM12 10v4M12 17v.5"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8v.5"/>',
};

function setIcon(el, name) {
  el.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${ICONS[name]}</svg>`;
  return el;
}

/** Create an element. Text always goes in as text nodes, never as HTML. */
function h(tag, props = {}, ...children) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...children.filter((c) => c !== null && c !== undefined));
  return el;
}

function iconButton(icon, title, key, onclick) {
  const button = h('button', { type: 'button', className: 'icon-button', title, onclick });
  button.setAttribute('aria-label', title);
  button.dataset.key = key;
  return setIcon(button, icon);
}

function setText(id, text) {
  if ($(id).textContent !== text) $(id).textContent = text;
}

function toast(text) {
  const el = h('div', { className: 'toast', textContent: text });
  $('toasts').append(el);
  setTimeout(() => el.remove(), 4000);
}

const alertQueue = [];

function showAlert(heading, body, commands = []) {
  alertQueue.push({ heading, body, commands });
  nextAlert();
}

function nextAlert() {
  if ($('alert-dialog').open || !alertQueue.length) return;
  const { heading, body, commands } = alertQueue.shift();
  setText('alert-heading', heading);
  setText('alert-body', body);
  setText('alert-commands', commands.join('\n'));
  $('alert-commands').hidden = !commands.length;
  $('alert-dialog').showModal();
}

async function copyText(text) {
  let ok = false;
  try {
    await navigator.clipboard.writeText(text); // only exists on HTTPS or localhost
    ok = true;
  } catch {
    const area = h('textarea', { value: text, className: 'offscreen', readOnly: true });
    document.body.append(area);
    area.select();
    try { ok = document.execCommand('copy'); } catch { /* reported below */ }
    area.remove();
  }
  toast(ok ? `Copied ${text}` : `Couldn’t copy. The address is ${text}`);
}

function formatDuration(seconds) {
  if (seconds < 60) return `${seconds}s`;
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`;
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
}

function randomPassword(length = 12) {
  const alphabet = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let out = '';
  while (out.length < length) {
    const [byte] = crypto.getRandomValues(new Uint8Array(1));
    if (byte < 252) out += alphabet[byte % 36]; // 252 = 7 * 36: no modulo bias
  }
  return out;
}

// ---- IPv4 (the server validates again; this is for live feedback) ------------

function parseIp(text) {
  const parts = text.trim().split('.');
  if (parts.length !== 4 || !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256)) return null;
  return parts.reduce((n, p) => n * 256 + Number(p), 0);
}

const formatIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

function network(ip, prefix) {
  const size = 2 ** (32 - prefix);
  const first = Math.floor(ip / size) * size;
  return { first, last: first + size - 1, size, prefix };
}

const isHost = (net, ip) => ip > net.first && ip < net.last;

/** Same rule as default_range() in core.py. */
function defaultRange(net, gateway) {
  let [start, end] = net.size >= 256 ? [net.first + 100, net.first + 200] : [net.first + 2, net.last - 1];
  if (start <= gateway && gateway <= end) start = gateway + 1;
  return [start, end];
}

// ---- server -----------------------------------------------------------------

class LoggedOut extends Error {}
class Unreachable extends Error {}

async function api(method, path, body) {
  let res;
  try {
    res = await fetch(path, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'hotspot' },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(15000),
    });
  } catch {
    throw new Unreachable('Can’t reach the hotspot server.');
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/login') {
    showLogin();
    throw new LoggedOut(data.error);
  }
  if (!res.ok) {
    const error = new Error(data.error || `Server error ${res.status}`);
    error.heading = data.heading;
    throw error;
  }
  return data;
}

/** Run an action from a click: send it, show the new status, report errors. */
async function act(method, path, body, heading = 'That didn’t work') {
  epoch++;
  try {
    const data = await api(method, path, body);
    epoch++;
    applyReply(data);
  } catch (e) {
    if (e instanceof LoggedOut) return;
    if (st) render(st); // e.g. make the button usable again
    if (e instanceof Unreachable) showOffline();
    else showAlert(e.heading || heading, e.message);
  }
  schedulePoll();
}

function applyReply(data) {
  if (data.status) render(data.status);
  if (data.toast) toast(data.toast);
  if (data.alert) showAlert(data.alert.heading, data.alert.body);
}

function schedulePoll(delay) {
  clearTimeout(pollTimer);
  pollTimer = setTimeout(poll, delay ?? (st?.busy ? BUSY_POLL_MS : POLL_MS));
}

async function poll() {
  clearTimeout(pollTimer);
  const sentAt = epoch;
  try {
    const data = await api('GET', `/api/status?since=${lastEventId ?? ''}`);
    $('offline-banner').hidden = true;
    showApp();
    for (const e of data.events) {
      if (e.id <= lastEventId) continue;
      if (e.kind === 'toast') toast(e.heading);
      else showAlert(e.heading, e.body, e.commands);
    }
    lastEventId = data.event_id;
    if (sentAt === epoch) render(data); // else: something changed here meanwhile
  } catch (e) {
    if (e instanceof LoggedOut) return; // polling resumes after login
    if (e instanceof Unreachable) showOffline();
    else console.error(e);
  }
  schedulePoll();
}

/** Starting or stopping the hotspot can cut this browser off: say how to get back. */
function showOffline() {
  let hint = '';
  if (st && (st.busy || st.active || st.current)) {
    const port = location.port ? `:${location.port}` : '';
    hint = ` If the hotspot is starting or running, join “${st.config.ssid}” and open `
      + `${location.protocol}//${st.config.gateway}${port}/. If it was just stopped, go back to your usual network.`;
  }
  setText('offline-text', `Can’t reach the hotspot server. Retrying…${hint}`);
  $('offline-banner').hidden = false;
}

// ---- login ------------------------------------------------------------------

function showLogin() {
  clearTimeout(pollTimer);
  clearTimeout(saveTimer);
  saveTimer = null;
  st = null;
  lastEventId = null;
  shownConfig = '';
  epoch++;
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  for (const id of ['app', 'logout', 'summary', 'hotspot-button', 'offline-banner', 'error-banner', 'fw-banner']) $(id).hidden = true;
  setText('host', '');
  $('login').hidden = false;
  $('login-password').focus();
}

function showApp() {
  if (!$('app').hidden) return;
  $('login').hidden = true;
  $('app').hidden = false;
  for (const id of ['logout', 'summary', 'hotspot-button']) $(id).hidden = false;
}

// ---- tabs -------------------------------------------------------------------

const tabs = [...document.querySelectorAll('[role=tab]')];
const tabName = (tab) => tab.id.slice('tab-'.length);
let currentTab = null;

/** Show a tab. The name is kept in the address, so a reload stays on it. */
function selectTab(name, remember = true) {
  currentTab = name;
  for (const tab of tabs) {
    const selected = tabName(tab) === name;
    tab.setAttribute('aria-selected', String(selected));
    tab.tabIndex = selected ? 0 : -1;
    $(`panel-${tabName(tab)}`).hidden = !selected;
  }
  if (remember) history.replaceState(null, '', `#${name}`);
  if (st) updateLockedNote();
  if (st && name === 'traffic') refreshTraffic();
}

const tabFromAddress = () => tabs.map(tabName).find((name) => `#${name}` === location.hash);

function updateLockedNote() {
  $('locked-note').hidden = !st.active || !$(`panel-${currentTab}`).classList.contains('settings');
}

/** Put a dot on a tab that needs attention, with the reason as tooltip. */
function flagTab(name, reason) {
  $(`tab-${name}`).classList.toggle('flagged', Boolean(reason));
  $(`tab-${name}`).title = reason || '';
}

for (const [i, tab] of tabs.entries()) {
  tab.addEventListener('click', () => selectTab(tabName(tab)));
  tab.addEventListener('keydown', (event) => {
    const target = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[event.key];
    if (target === undefined) return;
    event.preventDefault();
    const next = tabs[(target + tabs.length) % tabs.length];
    selectTab(tabName(next));
    next.focus();
  });
}
window.addEventListener('hashchange', () => { if (tabFromAddress()) selectTab(tabFromAddress()); });

$('login-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const button = event.target.querySelector('button');
  button.disabled = true;
  $('login-error').hidden = true;
  try {
    await api('POST', '/api/login', { password: $('login-password').value.trim() });
    $('login-password').value = '';
    await poll();
  } catch (e) {
    setText('login-error', e.message);
    $('login-error').hidden = false;
    $('login-password').select();
  } finally {
    button.disabled = false;
  }
});

$('logout').addEventListener('click', async () => {
  await flushSave();
  try {
    await api('POST', '/api/logout');
  } catch (e) {
    if (!(e instanceof LoggedOut)) toast(e.message);
    return;
  }
  showLogin();
});

// ---- settings form ------------------------------------------------------------

/** Replace a select's options if they changed. options: [value, label][] */
function setOptions(select, options, value) {
  const json = JSON.stringify(options);
  if (select.dataset.options !== json) {
    select.dataset.options = json;
    select.replaceChildren(...options.map(([v, label]) => new Option(label, v)));
  }
  select.value = String(value);
  if (select.selectedIndex < 0 && options.length) select.selectedIndex = 0;
}

function fillForm(cfg) {
  const { options } = st;
  setOptions($('security'), options.security.map((s) => [s.key, s.label]), cfg.security);
  setOptions($('channel'), options.channels.map((c) => [String(c), String(c)]), cfg.channel);
  setOptions($('preset'), [...options.presets.map((p, i) => [String(i), p.label]), ['custom', 'Custom']], 'custom');
  [$('prefix').min, $('prefix').max] = options.prefix_range;
  [$('lease').min, $('lease').max] = options.lease_range;
  setDevices(cfg.iface, cfg.lan_mac);
  $('ssid').value = cfg.ssid;
  $('password').value = cfg.password;
  $('gateway').value = cfg.gateway;
  $('prefix').value = cfg.prefix;
  $('dhcp-start').value = cfg.dhcp_start;
  $('dhcp-end').value = cfg.dhcp_end;
  $('lease').value = cfg.lease_minutes;
  $('open-firewall').checked = cfg.open_firewall;
  $('detect-static').checked = cfg.detect_static;
  $('lan-enabled').checked = cfg.lan_enabled;
  shownConfig = JSON.stringify(cfg);
}

function setDevices(iface, lanMac) {
  setOptions($('iface'), st.wifi_devices.map((d) => [d, d]), iface);
  const adapters = st.lan_adapters.map((d) => [d.mac, `${d.name} (${d.mac})`]);
  setOptions($('lan-adapter'), adapters.length ? adapters : [['', 'No Ethernet adapter found']], lanMac);
}

function numberFrom(id, [min, max], fallback) {
  const n = Math.round($(id).valueAsNumber);
  return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : fallback;
}

function selectedAdapter() {
  return st.lan_adapters.find((d) => d.mac === $('lan-adapter').value);
}

function readForm() {
  const adapter = selectedAdapter();
  return {
    iface: $('iface').value,
    ssid: $('ssid').value,
    security: $('security').value,
    password: $('password').value,
    channel: Number($('channel').value),
    gateway: $('gateway').value.trim(),
    prefix: numberFrom('prefix', st.options.prefix_range, st.config.prefix),
    dhcp_start: $('dhcp-start').value.trim(),
    dhcp_end: $('dhcp-end').value.trim(),
    lease_minutes: numberFrom('lease', st.options.lease_range, st.config.lease_minutes),
    open_firewall: $('open-firewall').checked,
    detect_static: $('detect-static').checked,
    lan_enabled: $('lan-enabled').checked,
    lan_name: adapter ? adapter.name : '',
    lan_mac: adapter ? adapter.mac : '',
  };
}

function formNetwork() {
  const gateway = parseIp($('gateway').value);
  return { gateway, net: gateway === null ? null : network(gateway, numberFrom('prefix', st.options.prefix_range, st.config.prefix)) };
}

/** Everything in the form that follows from other fields. */
function updateFormDetails() {
  const { gateway, net } = formNetwork();
  $('password-row').hidden = $('security').value !== 'wpa2';
  $('lan-adapter-row').hidden = !$('lan-enabled').checked;
  const adapter = selectedAdapter();
  const states = { absent: 'Not plugged in', unavailable: 'No cable' };
  setText('lan-adapter-state', adapter ? states[adapter.state] || `Cable connected · ${adapter.state}`
    : 'Plug in the Ethernet adapter');

  setText('subnet-info', net
    ? `${formatIp(net.first)}/${net.prefix} · netmask ${formatIp(2 ** 32 - net.size)} · ${net.size - 2} hosts` : '');
  $('gateway').setAttribute('aria-invalid', String(!net || !isHost(net, gateway)));
  for (const id of ['dhcp-start', 'dhcp-end']) {
    const ip = parseIp($(id).value);
    $(id).setAttribute('aria-invalid', String(!!net && (ip === null || !isHost(net, ip) || ip === gateway)));
  }
  flagTab('addressing', document.querySelector('#panel-addressing [aria-invalid=true]') ? 'An address here is not valid' : '');
  const preset = st.options.presets.findIndex((p) => net && p.prefix === net.prefix && parseIp(p.gateway) === gateway);
  $('preset').value = preset < 0 ? 'custom' : String(preset);
}

function setRange(net, gateway) {
  const [start, end] = defaultRange(net, gateway);
  $('dhcp-start').value = formatIp(start);
  $('dhcp-end').value = formatIp(end);
}

function onEdit(event) {
  const { id } = event.target;
  if (id === 'preset') {
    const preset = st.options.presets[Number($('preset').value)];
    if (preset) {
      $('gateway').value = preset.gateway;
      $('prefix').value = preset.prefix;
      setRange(network(parseIp(preset.gateway), preset.prefix), parseIp(preset.gateway));
    }
  } else if (id === 'gateway' || id === 'prefix') {
    // Move the DHCP range along when it no longer fits the subnet.
    const { gateway, net } = formNetwork();
    const [start, end] = [parseIp($('dhcp-start').value), parseIp($('dhcp-end').value)];
    const fits = net && start !== null && end !== null && isHost(net, start) && isHost(net, end)
      && !(start <= gateway && gateway <= end);
    if (net && !fits) setRange(net, gateway);
  }
  updateFormDetails();
  epoch++;
  clearTimeout(saveTimer);
  saveTimer = setTimeout(save, SAVE_DELAY_MS);
}

function save() {
  clearTimeout(saveTimer);
  saveTimer = null;
  const form = readForm();
  saving = saving.then(async () => {
    try {
      const data = await api('PUT', '/api/config', form);
      if (saveTimer) return; // edited again meanwhile; that save will follow
      epoch++;
      shownConfig = JSON.stringify(data.status.config);
      render(data.status);
    } catch (e) {
      if (e instanceof Unreachable) showOffline();
      else if (!(e instanceof LoggedOut)) toast(`Settings not saved: ${e.message}`);
    }
  });
  return saving;
}

/** Wait until the server has the form's latest contents. */
const flushSave = () => (saveTimer ? save() : saving);

for (const section of document.querySelectorAll('.settings')) {
  section.addEventListener('input', onEdit);
}
for (const id of ['prefix', 'lease']) {
  // Show the value that is really used once the field is left.
  $(id).addEventListener('change', () => {
    const form = readForm();
    $(id).value = id === 'prefix' ? form.prefix : form.lease_minutes;
    updateFormDetails();
  });
}

$('password-show').addEventListener('click', () => {
  const show = $('password').type === 'password';
  $('password').type = show ? 'text' : 'password';
  $('password-show').setAttribute('aria-pressed', String(show));
});
$('password-new').addEventListener('click', () => {
  $('password').value = randomPassword();
  $('password').dispatchEvent(new Event('input', { bubbles: true }));
});

// ---- start / stop ---------------------------------------------------------------

$('hotspot-button').addEventListener('click', async () => {
  const start = !st.active;
  $('hotspot-button').disabled = true;
  await flushSave();
  if (!st) return; // logged out meanwhile
  if (start) await act('POST', '/api/start', { config: readForm() }, 'Can’t start the hotspot');
  else await act('POST', '/api/stop', {}, 'Can’t stop the hotspot');
});
$('fw-cleanup').addEventListener('click', () => act('POST', '/api/firewall/cleanup', {}));
$('scan').addEventListener('click', () => act('POST', '/api/scan', {}));
$('addr-copy').addEventListener('click', () => copyText(st.config.gateway));

// ---- reserved addresses -----------------------------------------------------------

let editing = null; // the reservation being edited, or null for a new one
let filledIn = {};  // values we put in the dialog: replaced on another pick, unlike typed ones

/** The address a device uses now, if it can be reserved. */
const usableIp = (client) => client.ips.find(
  (ip, i) => !(ip in client.old) && client.kinds[i] !== 'outside hotspot subnet') || '';

/** Offer the connected devices that have no reservation yet. */
function updateDeviceChoices() {
  const devices = editing ? [] : st.clients.filter((c) => !c.reservation);
  $('res-device-field').hidden = !devices.length;
  const typed = $('res-mac').value.trim().toLowerCase().replaceAll('-', ':');
  setOptions($('res-device'), [['', 'Choose a device, or type its MAC address below'],
    ...devices.map((c) => [c.mac, [c.hostname, usableIp(c) || c.ips[0] || 'IP unknown', c.mac, c.wired ? 'wired' : null]
      .filter(Boolean).join(' · ')])], typed);
}

$('res-mac').addEventListener('input', updateDeviceChoices);
$('res-device').addEventListener('change', async () => {
  const client = st.clients.find((c) => c.mac === $('res-device').value);
  if (!client) return;
  $('res-mac').value = client.mac;
  $('res-error').hidden = true;
  if ($('res-name').value === filledIn.name) $('res-name').value = filledIn.name = client.hostname || '';
  $('res-save').disabled = true; // until the matching IP is in
  try {
    const { ip } = await api('POST', '/api/reservations/suggest', { mac: client.mac, prefer: usableIp(client) });
    if ($('res-device').value === client.mac && $('res-ip').value === filledIn.ip) $('res-ip').value = filledIn.ip = ip;
  } catch (e) {
    if (!(e instanceof LoggedOut)) toast(e.message);
  } finally {
    $('res-save').disabled = false;
  }
});

async function openReservation({ existing = null, mac = '', ip = '', name = '' } = {}) {
  await flushSave(); // suggestions are for the subnet in the form
  let net = st?.res_net;
  if (existing) {
    ({ mac, ip, name } = existing);
  } else {
    try {
      ({ ip, net } = await api('POST', '/api/reservations/suggest', { mac, prefer: ip }));
    } catch (e) {
      if (!(e instanceof LoggedOut)) toast(e.message);
      return;
    }
  }
  editing = existing;
  setText('res-heading', existing ? 'Edit reservation' : 'Reserve an address');
  setText('res-save', existing ? 'Save' : 'Reserve');
  setText('res-ip-label', net ? `IP address in ${net}` : 'IP address');
  $('res-mac').value = mac;
  $('res-ip').value = ip;
  $('res-name').value = name;
  filledIn = { ip, name };
  updateDeviceChoices();
  $('res-error').hidden = true;
  $('res-dialog').showModal();
}

$('res-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  $('res-save').disabled = true;
  epoch++;
  try {
    const data = await api('POST', '/api/reservations', {
      mac: $('res-mac').value,
      ip: $('res-ip').value,
      name: $('res-name').value,
      original_mac: editing ? editing.mac : '',
    });
    epoch++;
    $('res-dialog').close();
    applyReply(data);
  } catch (e) {
    setText('res-error', e.message);
    $('res-error').hidden = false;
  } finally {
    $('res-save').disabled = false;
  }
});
$('res-cancel').addEventListener('click', () => $('res-dialog').close());
$('res-add').addEventListener('click', () => openReservation());
$('alert-dialog').addEventListener('close', () => setTimeout(nextAlert));

function reserveClient(client) {
  if (client.reservation) return openReservation({ existing: client.reservation });
  return openReservation({ mac: client.mac, ip: usableIp(client), name: client.hostname || '' });
}

// ---- rendering -----------------------------------------------------------------------

/** Replace a list's rows without stealing keyboard focus or a text selection. */
function setRows(list, rows) {
  const selection = document.getSelection();
  if (!selection.isCollapsed && list.contains(selection.anchorNode)) return;
  const focusKey = list.contains(document.activeElement) ? document.activeElement.dataset.key : null;
  list.replaceChildren(...rows);
  if (focusKey) [...list.querySelectorAll('[data-key]')].find((el) => el.dataset.key === focusKey)?.focus();
}

function row(icon, title, subtitle, ...buttons) {
  return h('div', { className: 'row' },
    setIcon(h('span', { className: 'row-icon' }), icon),
    h('span', { className: 'text' },
      h('span', { className: 'title', textContent: title }),
      h('span', { className: 'subtitle', textContent: subtitle })),
    ...buttons);
}

function reservationRow(r) {
  const details = [r.ip, r.name ? r.mac : null, r.issue].filter(Boolean).join(' · ');
  const el = row(r.issue ? 'warning' : 'pin', r.name || r.mac, details,
    h('button', { type: 'button', textContent: 'Edit', onclick: () => openReservation({ existing: r }) }),
    iconButton('trash', 'Remove reservation', `trash-${r.mac}`,
      () => act('DELETE', `/api/reservations/${encodeURIComponent(r.mac)}`)));
  el.querySelector('button').dataset.key = `edit-${r.mac}`;
  return el;
}

function clientRow(c) {
  const details = c.ips.map((ip, i) => {
    const notes = [c.kinds[i]];
    if (ip in c.old) notes.push(`old, last used ${formatDuration(c.old[ip])} ago`);
    const text = notes.filter(Boolean).join(', ');
    return text ? `${ip} (${text})` : ip;
  });
  if (!c.ips.length) details.push('IP unknown (static outside the subnet, or still getting one)');
  const r = c.reservation;
  if (r && !c.ips.includes(r.ip)) details.push(`reserved ${r.ip}: switches when it reconnects or renews its lease`);
  details.push(c.mac);
  if (c.wired) details.push(c.port ? `wired via ${c.port}` : 'wired');
  if (c.signal !== undefined) details.push(`${c.signal} dBm`);
  if (c.seconds !== undefined) details.push(`connected ${formatDuration(c.seconds)}`);

  const ip = c.ips.length && !(c.ips[0] in c.old) ? c.ips[0] : null;
  return row(c.wired ? 'wired' : 'wifi', c.hostname || r?.name || ip || c.mac, details.join(' · '),
    ip ? iconButton('copy', 'Copy IP', `copy-${c.mac}`, () => copyText(ip)) : null,
    iconButton('pin', r ? 'Edit reservation' : 'Reserve an IP for this device', `pin-${c.mac}`, () => reserveClient(c)));
}

function typingInSettings() {
  const el = document.activeElement;
  return el?.matches('.settings input:not([type=checkbox])') ?? false;
}

function render(status) {
  st = status;
  const cfg = st.config;
  const busy = Boolean(st.busy);

  // Settings: follow the server unless someone is editing here.
  const locked = st.active || busy;
  if (!shownConfig || (JSON.stringify(cfg) !== shownConfig && !saveTimer && (locked || !typingInSettings()))) fillForm(cfg);
  else setDevices($('iface').value, $('lan-adapter').value || cfg.lan_mac);
  updateFormDetails();
  for (const section of document.querySelectorAll('.settings')) {
    section.classList.toggle('locked', locked);
    for (const el of section.querySelectorAll('input, select, button')) el.disabled = locked;
  }
  $('firewall-row').hidden = !st.has_ufw;

  // Status
  setText('host', st.host);
  setText('summary', st.summary);
  $('spinner').hidden = !busy;
  $('hotspot-button').disabled = busy;
  $('hotspot-button').classList.toggle('on', st.active);
  $('summary').classList.toggle('on', st.active);
  setText('hotspot-label', busy ? 'Working…' : st.active ? 'Disable hotspot' : 'Enable hotspot');
  $('status-card').hidden = !st.active;
  setText('addr-text', `${cfg.gateway} — bind your server to 0.0.0.0 or ${cfg.gateway}, not localhost`);
  $('lan-status-row').hidden = !st.lan_status;
  setText('lan-status', st.lan_status || '');
  const remote = !/^(localhost|127\.|\[::1\])/.test(location.hostname);
  $('disconnect-note').hidden = st.active || busy || !st.current || !remote;
  setText('disconnect-note', `If this browser reaches ${st.host} through “${st.current}”, it loses this page when the hotspot `
    + `starts. To get back, join “${cfg.ssid}” and open ${location.protocol}//${cfg.gateway}${location.port ? `:${location.port}` : ''}/.`);
  $('status').hidden = $('status-card').hidden && $('disconnect-note').hidden;
  if (!currentTab) selectTab(tabFromAddress() || (st.active ? 'clients' : 'network'), false);
  updateLockedNote();
  $('fw-banner').hidden = !st.leftover_fw || busy;
  $('error-banner').hidden = !st.error;
  setText('error-text', st.error ? `Can’t read the hotspot’s state: ${st.error}` : '');

  // Reserved addresses
  const notice = st.res_notice;
  $('res-notice').hidden = !notice;
  flagTab('reservations', notice?.level === 'warning' ? notice.title : '');
  if (notice) {
    setIcon($('res-notice-icon'), notice.level);
    setText('res-notice-title', notice.title);
    setText('res-notice-text', notice.subtitle);
  }
  setRows($('res-list'), st.reservations.map(reservationRow));
  $('res-empty').hidden = st.reservations.length > 0;

  // Clients
  setText('clients-desc', `Includes devices with static IPs: the subnet is probed every ${st.options.sweep_seconds} s. `
    + (st.sniffing ? 'The traffic watcher also picks up addresses outside the subnet.'
      : 'Static IPs outside the subnet need “Detect static IPs” in the Admin tab.'));
  setRows($('client-list'), st.clients.map(clientRow));
  $('clients-empty').hidden = st.clients.length > 0;
  $('client-count').hidden = !st.active;
  // Devices may join while the dialog is open; leave the list alone while it is in use.
  if ($('res-dialog').open && document.activeElement !== $('res-device')) updateDeviceChoices();
  setText('client-count', String(st.clients.length));
  setText('clients-empty', st.active ? 'No clients connected yet' : 'Hotspot is off');
  $('scan').disabled = !st.active || busy;

  renderTraffic(); // traffic.js
}

// ---- go --------------------------------------------------------------------------------

for (const el of document.querySelectorAll('[data-icon]')) {
  setIcon(el, el.dataset.icon);
  if (el.title) el.setAttribute('aria-label', el.title);
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && st) schedulePoll(0); // background tabs are throttled
});
document.addEventListener('DOMContentLoaded', poll); // traffic.js has loaded by then
