'use strict';

const $ = (id) => document.getElementById(id);
const rows = new Map(); // request id -> its element; kept while filtered out, so answers survive
let mark = null;        // recorder's clock when "Show only from now on" was pressed
let timer = null;
let latest = 0;         // number of the newest refresh; replies to older ones are ignored

function el(tag, props = {}, ...children) {
  const node = Object.assign(document.createElement(tag), props);
  node.append(...children);
  return node;
}

async function send(id, button, result) {
  button.disabled = true;
  result.textContent = 'Sending…';
  try {
    const reply = await fetch(`/api/send/${id}`, {
      method: 'POST', headers: { 'X-Requested-With': 'replay' },
    });
    const data = await reply.json();
    result.textContent = data.error ?? (data.response || 'Sent. The device did not answer.');
  } catch {
    result.textContent = 'Can’t reach the replay server.';
  }
  button.disabled = false;
}

function addToFilter(term) {
  $('filter').value = `${$('filter').value.trim()} ${term}`.trim();
  refresh();
}

function createRow(r) {
  const meta = el('div', { className: 'meta' });
  const result = el('pre', { textContent: 'Not sent yet' });
  result.setAttribute('role', 'status');
  const button = el('button', { type: 'button', textContent: r.pushed ? 'Pushed' : 'Send', disabled: r.pushed });
  if (r.pushed) button.title = 'Sent to the device over a connection it had opened itself, so it can’t be sent again';
  button.onclick = () => send(r.id, button, result);
  const hide = el('button', { type: 'button', className: 'link', textContent: 'Hide similar' });
  hide.onclick = () => addToFilter(`-${r.similar}`);
  const only = el('button', { type: 'button', className: 'link', textContent: 'Only similar' });
  only.onclick = () => addToFilter(r.similar);
  const there = el('button', { type: 'button', className: 'link', textContent: `Only to ${r.dst}` });
  there.onclick = () => addToFilter(`to:${r.dst}`);
  const row = el('li', {},
    el('div', { className: 'top' },
      el('div', {}, el('div', { className: 'title', textContent: r.summary }), meta), button),
    el('div', { className: 'actions' }, hide, only, there),
    el('details', {}, el('summary', { textContent: 'Recorded request and answer' }),
      el('pre', { textContent: r.data }),
      el('pre', { textContent: r.response || '(no answer)' })),
    el('div', { className: 'meta', textContent: 'Answer to your request' }), result);
  row.meta = meta;
  return row;
}

function render({ device, total, matching, requests }) {
  const target = device ? ` to ${device}` : '';
  const shown = requests.length < matching ? `, showing the newest ${requests.length}` : '';
  $('intro').textContent = total
    ? `${matching} of ${total} different requests${target} match${shown}. Newest first.`
    : `No requests${target} recorded yet.`;
  const wanted = requests.map((r) => {
    if (!rows.has(r.id)) rows.set(r.id, createRow(r));
    const row = rows.get(r.id);
    row.meta.textContent = `${r.srcs.join(', ')} → ${r.dst} · ${r.proto.toUpperCase()} port ${r.port} · seen ${r.count}×, `
      + `last at ${new Date(r.last * 1000).toLocaleTimeString()}`;
    return row;
  });
  // Move as little as possible: moving a row would drop keyboard focus inside it.
  const keep = new Set(wanted);
  for (const row of [...$('list').children]) if (!keep.has(row)) row.remove();
  wanted.forEach((row, i) => {
    if ($('list').children[i] !== row) $('list').insertBefore(row, $('list').children[i] ?? null);
  });
}

async function refresh() {
  clearTimeout(timer);
  const number = ++latest;
  const params = new URLSearchParams({ q: $('filter').value });
  if (mark !== null) params.set($('mark-mode').value, mark);
  let data;
  try {
    data = await (await fetch(`/api/requests?${params}`)).json();
  } catch {
    data = { error: 'Can’t reach the replay server.' };
  }
  if (number !== latest) return;
  $('filter-error').hidden = !data.error;
  $('filter-error').textContent = data.error ?? '';
  if (!data.error) render(data);
  timer = setTimeout(refresh, 2000);
}

$('filter-form').onsubmit = (event) => { event.preventDefault(); refresh(); };
$('filter').oninput = () => { clearTimeout(timer); timer = setTimeout(refresh, 200); };
$('mark-mode').onchange = refresh;
$('mark').onclick = async () => {
  try {
    mark = await (await fetch('/api/time')).json();
  } catch {
    return refresh(); // shows the error
  }
  $('mark-time').textContent = new Date(mark * 1000).toLocaleTimeString();
  $('marked').hidden = false;
  refresh();
};
$('unmark').onclick = () => { mark = null; $('marked').hidden = true; refresh(); };

async function showNotes() {
  const notes = await (await fetch('/api/notes')).json();
  $('note-count').textContent = notes.length;
  $('notes').replaceChildren(...notes.map((n) => el('li', {
    textContent: `${new Date(n.time * 1000).toLocaleTimeString()} ${n.text}`,
  })));
}

$('note-form').onsubmit = async (event) => {
  event.preventDefault();
  let error;
  try {
    const reply = await fetch('/api/notes', {
      method: 'POST', headers: { 'X-Requested-With': 'replay' }, body: $('note').value,
    });
    ({ error } = await reply.json());
    if (!error) {
      $('note').value = '';
      await showNotes();
    }
  } catch {
    error = 'Can’t reach the replay server.';
  }
  $('note-error').hidden = !error;
  $('note-error').textContent = error ?? '';
};

showNotes().catch(() => {});
fetch('/api/syntax').then((r) => r.json()).then((syntax) => {
  for (const [example, meaning] of syntax) {
    $('syntax').append(el('dt', { textContent: example }), el('dd', { textContent: meaning }));
  }
}).catch(() => {});
refresh();
