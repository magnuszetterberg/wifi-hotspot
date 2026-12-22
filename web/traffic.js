// The Traffic tab: recording, and finding and sending recorded requests.
// Loaded after app.js and uses its helpers; app.js calls renderTraffic() with every status.
'use strict';

const REQUESTS_MS = 2000;

let shownRecording = null;      // name of the recording being looked at
const requestRows = new Map();  // request id -> its element; kept while filtered out, so answers survive
let mark = null;                // server's clock when "Show only from now on" was pressed
let requestsTimer = null;
let requestsNumber = 0;         // of the newest refresh; replies to older ones are ignored
let lastRecording = null;       // name of the one that was running at the last status

const formatSize = (bytes) => (bytes < 1e6 ? `${Math.ceil(bytes / 1e3)} kB`
  : bytes < 1e9 ? `${(bytes / 1e6).toFixed(1)} MB` : `${(bytes / 1e9).toFixed(1)} GB`);
const recordingTitle = (name) => `${name.slice(0, 10)} ${name.slice(11).replaceAll('-', ':')}`;
const clockTime = (seconds) => new Date(seconds * 1000).toLocaleTimeString();
const recordingUrl = (what) => `/api/recordings/${shownRecording}/${what}`;

// ---- recording ----------------------------------------------------------------

const currentIp = (client) => client.ips.find((ip) => !(ip in client.old));

function renderTraffic() {
  const rec = st.recording;
  const on = rec?.state === 'on';
  const devices = st.clients.filter(currentIp).map((c) => {
    const name = c.hostname || c.reservation?.name;
    return { ip: currentIp(c), wired: c.wired, label: `${name ? `${name} · ` : ''}${currentIp(c)}${c.wired ? ' · wired' : ' · Wi-Fi'}` };
  });

  $('rec-device-row').hidden = Boolean(rec);
  if (document.activeElement !== $('rec-device')) {
    setOptions($('rec-device'), [['', 'Every device'], ...devices.map((d) => [d.ip, d.label])], $('rec-device').value);
  }
  const device = $('rec-device').value;
  $('rec-peer-row').hidden = Boolean(rec) || !device;
  if (document.activeElement !== $('rec-peer')) {
    setOptions($('rec-peer'), [['', 'Anyone, also on the internet'],
      ...devices.filter((d) => d.ip !== device).map((d) => [d.ip, d.label])], $('rec-peer').value);
  }

  const chosen = rec ? rec.devices : [device, device && $('rec-peer').value].filter(Boolean);
  const involved = chosen.length === 2 ? devices.filter((d) => chosen.includes(d.ip)) : devices;
  $('rec-wifi-warning').hidden = !st.active || involved.length < 2 || involved.some((d) => d.wired);

  let state = 'Not recording';
  let detail = 'Asks for the admin password on the hotspot machine’s own screen.';
  if (!st.active) detail = 'Enable the hotspot first.';
  if (rec) {
    state = on ? `Recording since ${clockTime(rec.started)}` : `Waiting for the admin password on ${st.host}’s screen…`;
    const size = st.recordings.find((r) => r.name === rec.name)?.bytes ?? 0;
    detail = [chosen.length ? chosen.join(' ↔ ') : 'Every device', on ? formatSize(size) : null].filter(Boolean).join(' · ');
  }
  setText('rec-state', state);
  setText('rec-detail', detail);
  setText('rec-button', on ? 'Stop recording' : rec ? 'Cancel' : 'Start recording');
  $('rec-button').classList.toggle('suggested', !rec);
  $('rec-button').disabled = !rec && (!st.active || Boolean(st.busy));
  $('tab-traffic').classList.toggle('recording', on);

  // Saved recordings, without one that is still waiting for the password.
  const saved = st.recordings.filter((r) => on || r.name !== rec?.name);
  const justStarted = on && rec.name !== lastRecording;
  lastRecording = on ? rec.name : null;
  const gone = !saved.some((r) => r.name === shownRecording);
  if (justStarted) showRecording(rec.name);
  else if (gone) showRecording(saved[0]?.name ?? null);
  $('rec-view').hidden = !shownRecording;
  if (shownRecording && document.activeElement !== $('rec-name')) {
    setOptions($('rec-name'), saved.map((r) => [r.name, recordingTitle(r.name)
      + (on && r.name === rec.name ? ' (recording now)' : '')]), shownRecording);
  }
  $('note-form').hidden = !on || shownRecording !== rec.name; // a note is about this moment
  $('rec-delete').disabled = rec?.name === shownRecording;
}

$('rec-device').addEventListener('change', renderTraffic);
$('rec-peer').addEventListener('change', renderTraffic);
$('rec-button').addEventListener('click', () => {
  $('rec-button').disabled = true;
  if (st.recording) return act('POST', '/api/recordings/stop', {}, 'Can’t stop recording');
  const devices = [$('rec-device').value, $('rec-device').value && $('rec-peer').value].filter(Boolean);
  return act('POST', '/api/recordings', { devices }, 'Can’t start recording');
});

// ---- the recording being looked at ------------------------------------------------

function showRecording(name) {
  if (name === shownRecording) return;
  shownRecording = name;
  requestRows.clear();
  $('request-list').replaceChildren();
  setText('request-intro', name ? 'Loading…' : '');
  $('notes-box').hidden = true;
  clearMark();
  refreshTraffic();
}

function clearMark() {
  mark = null;
  $('marked').hidden = true;
}

async function refreshTraffic() {
  clearTimeout(requestsTimer);
  const number = ++requestsNumber;
  if (!st || !shownRecording || currentTab !== 'traffic' || document.hidden) return;
  const params = new URLSearchParams({ q: $('filter').value });
  if (mark !== null) params.set($('mark-mode').value, mark);
  let error = '';
  try {
    const data = await api('GET', `${recordingUrl('requests')}?${params}`);
    if (number !== requestsNumber) return;
    renderRequests(data);
  } catch (e) {
    if (e instanceof LoggedOut || number !== requestsNumber) return;
    error = e.message;
  }
  setText('filter-error', error);
  $('filter-error').hidden = !error;
  if (error || st?.recording?.name === shownRecording) requestsTimer = setTimeout(refreshTraffic, REQUESTS_MS);
}

async function sendRequest(id, button, result) {
  button.disabled = true;
  result.hidden = false;
  result.textContent = 'Sending…';
  try {
    const data = await api('POST', recordingUrl('send'), { id });
    result.textContent = data.response || 'Sent. The device did not answer.';
  } catch (e) {
    result.textContent = e.message;
  }
  button.disabled = false;
}

function addToFilter(term) {
  $('filter').value = `${$('filter').value.trim()} ${term}`.trim();
  refreshTraffic();
}

function requestRow(r) {
  const link = (text, term) => h('button', { type: 'button', className: 'link', textContent: text, onclick: () => addToFilter(term) });
  const meta = h('span', { className: 'subtitle' });
  const result = h('pre', { hidden: true });
  result.setAttribute('role', 'status');
  const button = h('button', { type: 'button', textContent: 'Send' });
  button.onclick = () => sendRequest(r.id, button, result);
  const row = h('li', { className: 'card request' },
    h('div', { className: 'request-top' },
      h('span', { className: 'text' }, h('span', { className: 'title', textContent: r.summary }), meta),
      r.pushed ? null : button),
    r.pushed ? h('p', { className: 'subtitle', textContent: 'Sent to the device over a connection it had opened itself, so it can’t be sent again from here.' }) : null,
    h('div', { className: 'request-links' },
      link('Hide similar', `-${r.similar}`), link('Only similar', r.similar), link(`Only to ${r.dst}`, `to:${r.dst}`)),
    h('details', {}, h('summary', { textContent: r.pushed ? 'Recorded data' : 'Recorded request and answer' }),
      h('pre', { textContent: r.data }),
      r.pushed ? null : h('pre', { textContent: r.response || '(no answer)' })),
    result);
  row.meta = meta;
  return row;
}

function renderRequests({ total, matching, forgotten, incomplete, requests, notes, folder }) {
  const intro = [total ? `${matching} of ${total} different requests match${requests.length < matching
    ? `, showing the newest ${requests.length}` : ''}. Newest first.` : 'No requests recorded yet.'];
  if (forgotten) intro.push(`${forgotten} older ones are left out because there are too many.`);
  if (incomplete) intro.push(`${incomplete} were only partly recorded and are left out.`);
  setText('request-intro', intro.join(' '));

  const wanted = requests.map((r) => {
    if (!requestRows.has(r.id)) requestRows.set(r.id, requestRow(r));
    const row = requestRows.get(r.id);
    const text = `${r.srcs.join(', ')} → ${r.dst} · ${r.proto.toUpperCase()} port ${r.port} · seen ${r.count}×, last at ${clockTime(r.last)}`;
    if (row.meta.textContent !== text) row.meta.textContent = text;
    return row;
  });
  // Move as little as possible: moving a row would drop keyboard focus inside it.
  const list = $('request-list');
  const keep = new Set(wanted);
  for (const row of [...list.children]) if (!keep.has(row)) row.remove();
  wanted.forEach((row, i) => {
    if (list.children[i] !== row) list.insertBefore(row, list.children[i] ?? null);
  });

  $('notes-box').hidden = !notes.length;
  setText('note-count', String(notes.length));
  $('notes').replaceChildren(...notes.map((n) => h('li', { textContent: `${clockTime(n.time)} ${n.text}` })));
  setText('rec-folder', `Saved in ${folder} on ${st.host}. raw.pcap has every packet and opens in Wireshark.`);
}

$('rec-name').addEventListener('change', () => {
  showRecording($('rec-name').value);
  $('rec-name').blur(); // so the list is kept up to date again
  renderTraffic();
});
$('filter-form').addEventListener('submit', (event) => { event.preventDefault(); refreshTraffic(); });
$('filter').addEventListener('input', () => { clearTimeout(requestsTimer); requestsTimer = setTimeout(refreshTraffic, 200); });
$('mark-mode').addEventListener('change', refreshTraffic);
$('mark').addEventListener('click', async () => {
  try {
    mark = (await api('GET', recordingUrl('requests'))).now; // this browser's clock may differ
  } catch (e) {
    if (!(e instanceof LoggedOut)) toast(e.message);
    return;
  }
  setText('mark-time', clockTime(mark));
  $('marked').hidden = false;
  refreshTraffic();
});
$('unmark').addEventListener('click', () => { clearMark(); refreshTraffic(); });

$('note-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  try {
    await api('POST', recordingUrl('notes'), { text: $('note').value });
    toast(`Noted: ${$('note').value}`);
    $('note').value = '';
    refreshTraffic();
  } catch (e) {
    if (!(e instanceof LoggedOut)) toast(e.message);
  }
});

$('rec-report').addEventListener('click', async () => {
  $('rec-report').disabled = true;
  try {
    const { text } = await api('GET', `${recordingUrl('report')}?${new URLSearchParams({ q: $('filter').value })}`);
    setText('report-heading', `Summary of ${recordingTitle(shownRecording)}`);
    setText('report-text', text);
    $('report-dialog').showModal();
  } catch (e) {
    if (!(e instanceof LoggedOut)) toast(e.message);
  } finally {
    $('rec-report').disabled = false;
  }
});

$('rec-delete').addEventListener('click', () => {
  if (window.confirm(`Delete the recording ${recordingTitle(shownRecording)}, with its notes and raw packets?`)) {
    act('DELETE', `/api/recordings/${shownRecording}`, undefined, 'Can’t delete the recording');
  }
});

document.addEventListener('visibilitychange', () => { if (!document.hidden) refreshTraffic(); });
// The syntax needs a login, so load it when it is first opened.
$('syntax').parentElement.addEventListener('toggle', async () => {
  if ($('syntax').children.length) return;
  try {
    const syntax = await api('GET', '/api/recordings/syntax');
    $('syntax').replaceChildren(...syntax.flatMap(([example, meaning]) => [
      h('dt', { textContent: example }), h('dd', { textContent: meaning })]));
  } catch { /* opening it again retries */ }
});
