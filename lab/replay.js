'use strict';

const list = document.getElementById('list');
const intro = document.getElementById('intro');
const rows = new Map(); // request id -> element showing how often it was seen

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

function addRow(r) {
  const meta = el('div', { className: 'meta' });
  const result = el('pre', { textContent: 'Not sent yet' });
  result.setAttribute('role', 'status');
  const button = el('button', { type: 'button', textContent: 'Send' });
  button.onclick = () => send(r.id, button, result);
  list.append(el('li', {},
    el('div', { className: 'top' },
      el('div', {}, el('div', { className: 'title', textContent: r.summary }), meta), button),
    el('details', {}, el('summary', { textContent: 'Recorded request and answer' }),
      el('pre', { textContent: r.data }),
      el('pre', { textContent: r.response || '(no answer)' })),
    el('div', { className: 'meta', textContent: 'Answer to your request' }), result));
  rows.set(r.id, meta);
}

async function refresh() {
  try {
    const { device, requests } = await (await fetch('/api/requests')).json();
    intro.textContent = requests.length
      ? `${requests.length} different requests recorded for ${device}.`
      : `Nothing recorded for ${device} yet.`;
    for (const r of requests) {
      if (!rows.has(r.id)) addRow(r);
      rows.get(r.id).textContent = `${r.proto.toUpperCase()} port ${r.port} · seen ${r.count}×, `
        + `last at ${new Date(r.last * 1000).toLocaleTimeString()}`;
    }
  } catch {
    intro.textContent = 'Can’t reach the replay server.';
  }
  setTimeout(refresh, 2000);
}

refresh();
