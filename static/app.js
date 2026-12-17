/* =================================================================════
   linkatlas — OSINT link-analysis graph. Front-end SPA (vanilla JS + vis-network).
   No build step, no framework, no licensing gates. Server = source of truth.
   =================================================================════ */
'use strict';

const API = '';
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const el = (tag, cls, html) => { const n = document.createElement(tag); if (cls) n.className = cls; if (html != null) n.innerHTML = html; return n; };
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const trunc = (s, n) => { s = String(s == null ? '' : s); return s.length > n ? s.slice(0, n - 1) + '…' : s; };
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

/* --------------------------------------------------------------- state */
const state = {
  boot: null, typeMeta: {}, categories: [], groups: [],
  graphId: null, graph: null,
  entities: [], edges: [], entById: {},
  selectedIds: new Set(),
  network: null, nodesDS: null, edgesDS: null, netReady: false,
  activeTab: 'transforms', selectedTransform: null,
  running: false, currentRun: null, es: null,
  dragMoved: false, saveTimer: null,
};

/* ------------------------------------------------------------- API util */
async function api(path, opts = {}) {
  const res = await fetch(API + path, {
    headers: { 'content-type': 'application/json' },
    ...opts,
    body: opts.body != null ? (typeof opts.body === 'string' ? opts.body : JSON.stringify(opts.body)) : undefined,
  });
  if (!res.ok) {
    let msg = res.statusText;
    try { const j = await res.json(); msg = j.detail || j.error || msg; } catch { }
    throw new Error(msg);
  }
  return res.status === 204 ? null : res.json();
}

/* --------------------------------------------------------------- toasts */
function toast(msg, kind = '', title = '', ms = 4200) {
  const root = $('#toast-root');
  const t = el('div', 'toast ' + kind);
  t.innerHTML = `<div class="tx">${title ? `<b>${esc(title)}</b>` : ''}${esc(msg)}</div><div class="clo">✕</div>`;
  const close = () => { t.style.opacity = '0'; setTimeout(() => t.remove(), 180); };
  t.querySelector('.clo').onclick = close;
  root.appendChild(t);
  if (ms) setTimeout(close, ms);
  return t;
}

/* --------------------------------------------------------------- modals */
function openModal({ title, body, footer, onMount, width }) {
  const root = $('#modal-root');
  root.innerHTML = '';
  const m = el('div', 'modal');
  if (width) m.style.width = width;
  const head = el('div', 'modal-head', `<h3>${esc(title)}</h3><div class="x">✕</div>`);
  const bodyEl = el('div', 'modal-body');
  if (typeof body === 'string') bodyEl.innerHTML = body; else bodyEl.appendChild(body);
  m.appendChild(head); m.appendChild(bodyEl);
  if (footer) { const f = el('div', 'modal-foot'); footer.forEach(b => f.appendChild(b)); m.appendChild(f); }
  root.appendChild(m);
  root.classList.remove('hidden');
  const close = () => { root.classList.add('hidden'); root.innerHTML = ''; document.removeEventListener('keydown', onKey); };
  function onKey(e) { if (e.key === 'Escape') { e.stopPropagation(); close(); } }
  document.addEventListener('keydown', onKey);
  head.querySelector('.x').onclick = close;
  root.onclick = (e) => { if (e.target === root) close(); };
  if (onMount) onMount(m, close);
  return { modal: m, body: bodyEl, close };
}
function button(label, cls, fn) { const b = el('button', cls, esc(label)); b.onclick = fn; return b; }

/* =================================================== type detection/logic */
function isIPv4(v) { return /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.test(v) && v.split('.').every(o => +o <= 255); }
function isIPv6(v) { return /^(([a-f0-9]{1,4}:){2,7}[a-f0-9]{1,4}|::1|::|[a-f0-9]{1,4}::([a-f0-9]{1,4}:)*[a-f0-9]{1,4})$/i.test(v) && v.includes(':'); }
function detectType(raw) {
  const v = String(raw == null ? '' : raw).trim();
  if (!v) return null;
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(v)) return 'emailaddress';
  if (isIPv4(v)) return 'ipv4address';
  if (isIPv6(v)) return 'ipv6address';
  if (/^https?:\/\//i.test(v)) return 'website';
  if (/^AS\s*\d+$/i.test(v)) return 'asnumber';
  if (/^\d{1,3}(\.\d{1,3}){3}\/\d{1,2}$/.test(v)) return 'netblock';
  const low = v.toLowerCase();
  if (/^[0-9a-f]+$/.test(low) && [32, 40, 64, 96, 128].includes(low.length)) return 'hash';
  if (/^(bc1[a-z0-9]{25,90}|[13][a-km-zA-HJ-NP-Z1-9]{25,39})$/.test(v)) return 'bitcoinaddress';
  if (/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/i.test(v) && !/\s/.test(v)) return 'domainname';
  if (/^\+?[\d\s().\-]{7,20}$/.test(v)) return 'phonenumber';
  if (/^[A-Za-z0-9._\-]{2,64}$/.test(v)) return 'username';
  return null;
}
const LOWER_TYPES = new Set(['domainname', 'hostname', 'nameserver', 'mailserver', 'emailaddress', 'username', 'socialprofile', 'organization']);
function normalizeValue(type, value) {
  let v = String(value == null ? '' : value).trim();
  if (LOWER_TYPES.has(type)) v = v.toLowerCase().replace(/^@/, '').replace(/\.$/, '');
  else if (type === 'website') { if (v && !/^https?:\/\//i.test(v)) v = 'https://' + v; v = v.replace(/\/+$/, ''); }
  else if (type === 'asnumber') { const m = /^AS\s*(\d+)$/i.exec(v); v = m ? 'AS' + m[1] : v.toUpperCase(); }
  return v;
}

/* ========================================================= color helpers */
function hexToRgb(h) { h = h.replace('#', ''); if (h.length === 3) h = h.split('').map(c => c + c).join(''); return [parseInt(h.slice(0, 2), 16), parseInt(h.slice(2, 4), 16), parseInt(h.slice(4, 6), 16)]; }
function shade(hex, f) { const [r, g, b] = hexToRgb(hex); const m = (x) => Math.max(0, Math.min(255, Math.round(f > 0 ? x + (255 - x) * f : x * (1 + f)))); return `rgb(${m(r)},${m(g)},${m(b)})`; }
function rgba(hex, a) { const [r, g, b] = hexToRgb(hex); return `rgba(${r},${g},${b},${a})`; }

/* ============================================================ vis network */
const VIS = () => (window.vis && (window.vis.Network || (window.vis.network && window.vis.network.Network))) || null;
const VDS = () => (window.vis && (window.vis.DataSet || (window.vis.network && window.vis.network.DataSet))) || null;

function nodeStyle(ent, selected) {
  const meta = state.typeMeta[ent.type] || { color: '#94a3b8', shape: 'circle', icon: '?' };
  const base = meta.color;
  const label = trunc(ent.label || ent.value, 22);
  const props = ent.props ? Object.entries(ent.props).slice(0, 6).map(([k, v]) => `${k}: ${v}`).join('\n') : '';
  const title = `${meta.name || ent.type}\n${ent.value}${ent.note ? '\n📝 ' + ent.note : ''}${props ? '\n—\n' + props : ''}`;
  return {
    id: ent.id, label, title,
    shape: meta.shape || 'circle',
    x: ent.x != null ? ent.x : undefined, y: ent.y != null ? ent.y : undefined,
    color: {
      background: selected ? shade(base, .28) : base,
      border: selected ? '#ffd33d' : shade(base, -.35),
      highlight: { background: shade(base, .4), border: '#ffd33d', borderWidth: 2 },
      hover: { background: shade(base, .2), border: '#fff' },
    },
    borderWidth: selected ? 3 : 2,
    shadow: selected ? { enabled: true, color: 'rgba(255,211,61,.5)', size: 22, y: 0 } : { enabled: false },
    font: { color: '#e6ebf2', size: 12, face: '"SF Mono", Menlo, Consolas, monospace', strokeWidth: 0, multi: false },
    shapeProperties: { useBorderWithImage: false },
    margin: { top: 6, right: 8, bottom: 6, left: 8 },
  };
}

function buildGraphData() {
  const nodes = state.entities.map(e => nodeStyle(e, state.selectedIds.has(e.id)));
  const edges = state.edges.map(g => ({
    id: g.id, from: g.src, to: g.dst, label: g.label || '',
    color: { color: '#3a4557', highlight: '#4c9ffe', label: '#8b98a9' },
    font: { size: 9, color: '#7b8798', strokeWidth: 0, background: 'rgba(14,17,22,.7)' },
    width: 1, hoverWidth: 2, selectionWidth: 2,
    smooth: { enabled: true, type: 'continuous', roundness: .35 },
  }));
  return { nodes, edges };
}

function initNetwork() {
  const container = $('#canvas');
  const Network = VIS(), DataSet = VDS();
  if (!Network || !DataSet) { console.error('vis-network not loaded'); return false; }
  state.nodesDS = new DataSet([]);
  state.edgesDS = new DataSet([]);
  const data = buildGraphData();
  state.nodesDS.add(data.nodes);
  state.edgesDS.add(data.edges);
  state.network = new Network(container, { nodes: state.nodesDS, edges: state.edgesDS }, {
    edges: { smooth: true },
    interaction: {
      // keyboard:false on purpose — vis's internal key handler preventDefaults
      // specials (+ - [ ] …) even while typing in modal inputs. All shortcuts
      // (⌘Z/⌘A/Delete/Esc…) are handled by setupKeyboard on document instead.
      hover: true, tooltipDelay: 220, multiselect: true, keyboard: false,
      navigationButtons: false, zoomView: true, dragNodes: true, dragView: true,
      selectable: true, hideEdgesOnDrag: false,
    },
    physics: { enabled: false },
    layout: { improvedLayout: true },
    manipulation: { enabled: false },
  });
  state.netReady = true;

  state.network.on('select', (p) => onSelect(p.nodes || [], p.edges || []));
  state.network.on('dragEnd', (p) => onDragEnd(p.nodes || []));
  state.network.on('doubleClick', (p) => onDoubleClick(p));
  state.network.on('click', (p) => { if (!p.nodes.length && !p.edges.length) { /* empty click handled elsewhere */ } });
  container.addEventListener('contextmenu', onContextMenu);
  window.addEventListener('resize', () => state.network && state.network.redraw());
  return true;
}

function syncGraphData() {
  if (!state.netReady) return;
  const data = buildGraphData();
  // prune selection of entities that no longer exist
  const alive = new Set(state.entities.map(e => e.id));
  [...state.selectedIds].forEach(id => { if (!alive.has(id)) state.selectedIds.delete(id); });
  const curN = state.nodesDS.getIds().slice();
  const curE = state.edgesDS.getIds().slice();
  const wantN = new Set(data.nodes.map(n => n.id));
  const wantE = new Set(data.edges.map(e => e.id));
  const haveN = new Set(curN), haveE = new Set(curE);
  state.nodesDS.remove(curN.filter(id => !wantN.has(id)));
  state.edgesDS.remove(curE.filter(id => !wantE.has(id)));
  state.nodesDS.add(data.nodes.filter(n => !haveN.has(n.id)));
  state.edgesDS.add(data.edges.filter(e => !haveE.has(e.id)));
  // update existing (position/selection)
  data.nodes.forEach(n => { if (haveN.has(n.id)) state.nodesDS.update(n); });
  data.edges.forEach(e => { if (haveE.has(e.id)) state.edgesDS.update(e); });
  $('#canvas-empty').classList.toggle('hidden', state.entities.length > 0);
}

/* ------------------------------------------------------------ selection */
function onSelect(nodeIds, edgeIds) {
  state.selectedIds = new Set(nodeIds.map(Number));
  applySelectionStyles();
  renderInspector();
  updateSelBadge();
  refreshTransformApplicability();
}
function applySelectionStyles() {
  if (!state.netReady) return;
  state.entities.forEach(e => {
    if (state.nodesDS.get(e.id) != null) state.nodesDS.update(nodeStyle(e, state.selectedIds.has(e.id)));
  });
  state.network.redraw();
}
function clearSelection() {
  state.selectedIds.clear();
  if (state.netReady) state.network.unselectAll();
  applySelectionStyles(); renderInspector(); updateSelBadge(); refreshTransformApplicability();
}
function selectNodes(ids) {
  state.selectedIds = new Set(ids.map(Number));
  if (state.netReady) state.network.selectNodes(ids.map(Number), true);
  applySelectionStyles(); renderInspector(); updateSelBadge(); refreshTransformApplicability();
}
function updateSelBadge() {
  const n = state.selectedIds.size;
  const badge = $('#sel-badge');
  if (n === 0) { badge.classList.add('hidden'); return; }
  badge.classList.remove('hidden');
  const first = state.entById[[...state.selectedIds][0]];
  badge.innerHTML = `<b>${n}</b> entity${n > 1 ? 'ies' : ''} selected${n === 1 && first ? ' · ' + esc(trunc(first.value, 30)) : ''} <span class="clr">✕ clear</span>`;
  badge.querySelector('.clr').onclick = clearSelection;
}

/* ------------------------------------------------------------ drag end */
function onDragEnd(nodeIds) {
  if (!nodeIds.length || !state.network) return;
  const pos = state.network.getPositions(nodeIds);
  const positions = Object.entries(pos).map(([id, p]) => ({ id: Number(id), x: Math.round(p.x), y: Math.round(p.y) }));
  positions.forEach(p => { const e = state.entById[p.id]; if (e) { e.x = p.x; e.y = p.y; } });
  clearTimeout(state.saveTimer);
  state.saveTimer = setTimeout(() => api(`/api/graphs/${state.graphId}/positions`, { method: 'POST', body: { positions } }).catch(() => { }), 250);
}

/* -------------------------------------------------------- double click */
function onDoubleClick(p) {
  if (p.nodes.length) { editEntityValue(p.nodes[0]); return; }
  // empty canvas → add entity at click position
  const pos = state.network ? state.network.DOMtoCanvas({ x: p.pointer.DOM.x, y: p.pointer.DOM.y }) : { x: 0, y: 0 };
  openAddEntity({ x: pos.x, y: pos.y });
}

/* ============================================================= inspector */
function renderInspector() {
  const box = $('#inspector');
  const ids = [...state.selectedIds];
  if (ids.length === 0) {
    box.innerHTML = `<div class="insp-empty">Select an entity to inspect it,<br>or run a transform from the left panel.<br><br>
      <span style="color:var(--fg-mute);font-size:11px">Tip: ⌘/Ctrl-click multiple nodes to run a<br>transform across all of them at once.</span></div>`;
    return;
  }
  if (ids.length > 1) {
    box.innerHTML = `<div class="insp-head"><div class="insp-type"><div class="insp-type-name">${ids.length} entities selected</div></div>
      <div class="insp-value" style="font-family:var(--sans);font-size:12px;color:var(--fg-dim)">Run a transform to apply it to all selected entities.</div></div>`;
    const sec = el('div', 'insp-section');
    sec.innerHTML = `<div class="insp-section-title">Batch actions</div>`;
    const acts = el('div', 'insp-actions');
    acts.appendChild(button('🗑 Delete all', '', () => { if (confirm(`Delete ${ids.length} entities?`)) deleteEntities(ids); }));
    sec.appendChild(acts); box.appendChild(sec);
    return;
  }
  const ent = state.entById[ids[0]];
  if (!ent) { box.innerHTML = ''; return; }
  const meta = state.typeMeta[ent.type] || { name: ent.type, color: '#94a3b8', icon: '?' };
  box.innerHTML = '';

  // header
  const head = el('div', 'insp-head');
  head.innerHTML = `
    <div class="insp-type">
      <div class="insp-swatch" style="background:${meta.color}">${meta.icon || ''}</div>
      <div class="insp-type-name" style="color:${meta.color}">${esc(meta.name || ent.type)}</div>
    </div>
    <div class="insp-value" id="insp-value" title="click to edit">${esc(ent.value)}</div>`;
  box.appendChild(head);
  head.querySelector('#insp-value').onclick = () => editEntityValue(ent.id);

  // note
  const noteSec = el('div', 'insp-section');
  noteSec.innerHTML = `<div class="insp-section-title">Note</div>`;
  const ta = el('textarea', 'note-box'); ta.value = ent.note || ''; ta.placeholder = 'Add a note…';
  ta.onchange = () => patchEntity(ent.id, { note: ta.value });
  noteSec.appendChild(ta); box.appendChild(noteSec);

  // props
  const props = safeProps(ent.props);
  const propSec = el('div', 'insp-section');
  propSec.innerHTML = `<div class="insp-section-title">Properties <span class="n">${Object.keys(props).length}</span></div>`;
  if (Object.keys(props).length) {
    const wrap = el('div');
    Object.entries(props).forEach(([k, v]) => {
      const row = el('div', 'kv-row'); row.innerHTML = `<div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div>`; wrap.appendChild(row);
    });
    propSec.appendChild(wrap);
  } else propSec.appendChild(el('div', '', '<span style="color:var(--fg-mute);font-size:11px">no properties</span>'));
  box.appendChild(propSec);

  // neighbors
  const neigh = getNeighbors(ent.id);
  if (neigh.length) {
    const nSec = el('div', 'insp-section');
    nSec.innerHTML = `<div class="insp-section-title">Connections <span class="n">${neigh.length}</span></div>`;
    const wrap = el('div');
    neigh.slice(0, 40).forEach(n => {
      const nm = state.typeMeta[n.ent.type] || { color: '#94a3b8' };
      const row = el('div', 'neighbor');
      row.innerHTML = `<div class="dot" style="background:${nm.color}"></div><div class="nv">${esc(trunc(n.ent.value, 34))}</div><div class="rel">${esc(trunc(n.rel, 16))}</div>`;
      row.onclick = () => { selectNodes([n.ent.id]); focusNode(n.ent.id); };
      wrap.appendChild(row);
    });
    nSec.appendChild(wrap); box.appendChild(nSec);
  }

  // applicable transforms
  const tSec = el('div', 'insp-section');
  const applicable = state.boot.transforms.filter(t => t.types_in.includes(ent.type) || t.types_in.includes('*'));
  tSec.innerHTML = `<div class="insp-section-title">Run transforms <span class="n">${applicable.length}</span></div>`;
  const list = el('div', 'tf-run-list');
  applicable.forEach(t => {
    const item = el('div', 'tf-run-item');
    item.innerHTML = `<span class="nm">${esc(t.name)}</span><span class="tf-lvl l${t.level}">L${t.level}</span><span class="go">▶ run</span>`;
    item.onclick = () => runTransform(t.id, [ent.id]);
    list.appendChild(item);
  });
  if (!applicable.length) list.innerHTML = '<div style="color:var(--fg-mute);font-size:11px;padding:6px">no transforms apply to this type</div>';
  tSec.appendChild(list); box.appendChild(tSec);

  // actions
  const actSec = el('div', 'insp-section');
  actSec.innerHTML = `<div class="insp-section-title">Actions</div>`;
  const acts = el('div', 'insp-actions');
  acts.appendChild(button('🎯 Focus', '', () => focusNode(ent.id)));
  acts.appendChild(button('✎ Edit value', '', () => editEntityValue(ent.id)));
  acts.appendChild(button('⧉ Duplicate', '', () => duplicateEntity(ent)));
  const del = button('🗑 Delete', 'danger', () => deleteEntities([ent.id]));
  acts.appendChild(del);
  actSec.appendChild(acts); box.appendChild(actSec);
}

function safeProps(p) { try { return typeof p === 'string' ? JSON.parse(p || '{}') : (p || {}); } catch { return {}; } }
function getNeighbors(id) {
  const out = [];
  state.edges.forEach(g => {
    if (g.src === id) { const e = state.entById[g.dst]; if (e) out.push({ ent: e, rel: g.label, dir: 'out' }); }
    else if (g.dst === id) { const e = state.entById[g.src]; if (e) out.push({ ent: e, rel: g.label, dir: 'in' }); }
  });
  return out;
}
function focusNode(id) { if (state.network) { state.network.select(id); state.network.focus(id, { scale: 1.0, animation: { duration: 500, easingFunction: 'easeInOutQuad' } }); } }

/* ==================================================== entity mutations */
async function patchEntity(id, fields) {
  try { const r = await api(`/api/graphs/${state.graphId}/entities/${id}`, { method: 'PATCH', body: fields }); await loadGraph(state.graphId); }
  catch (e) { toast(e.message, 'err'); }
}
async function deleteEntities(ids) {
  try {
    for (const id of ids) await api(`/api/graphs/${state.graphId}/entities/${id}`, { method: 'DELETE' });
    state.selectedIds.clear();
    await loadGraph(state.graphId);
    toast(`deleted ${ids.length} entit${ids.length > 1 ? 'ies' : 'y'}`, 'ok');
  } catch (e) { toast(e.message, 'err'); }
}
async function duplicateEntity(ent) {
  try {
    await api(`/api/graphs/${state.graphId}/entities`, { method: 'POST', body: { type: ent.type, value: ent.value + ' ', note: ent.note, props: safeProps(ent.props) } });
    await loadGraph(state.graphId); toast('duplicated', 'ok');
  } catch (e) { toast(e.message, 'err'); }
}

function editEntityValue(id) {
  const ent = state.entById[id]; if (!ent) return;
  const body = el('div');
  body.innerHTML = `<div class="field"><label>Value</label><input id="ev-value" value="${esc(ent.value)}"></div>
    <div class="field"><label>Label override (optional)</label><input id="ev-label" value="${esc(ent.label || '')}" placeholder="shown on the node"></div>`;
  let closeFn;
  const save = async () => {
    const v = $('#ev-value', body).value.trim(); if (!v) { $('#ev-value', body).focus(); return; }
    try { await patchEntity(id, { value: v, label: $('#ev-label', body).value.trim() }); closeFn(); }
    catch (e) { toast(e.message, 'err'); }
  };
  const m = openModal({
    title: 'Edit entity', body,
    footer: [button('Cancel', 'cancel', () => closeFn()), button('Save', 'ok', save)],
    onMount: (mm, cl) => {
      closeFn = cl;
      const inp = $('#ev-value', body);
      inp.focus(); inp.select();
      inp.addEventListener('keydown', (e) => { if (e.key === 'Enter') save(); });
    },
  });
  closeFn = m.close;
}

/* ======================================================= add entity modal */
function openAddEntity(at) {
  const body = el('div');
  let selType = null;
  body.innerHTML = `
    <div id="ev-detect" class="detect-banner hidden"></div>
    <div class="field"><label>Value</label><input id="ev-in" placeholder="example.com · 8.8.8.8 · user@example.com · https://… · +14155552671" autocomplete="off"></div>
    <div class="field"><label>Entity type</label><div id="ev-types" class="type-grid"></div>
      <div class="hint">Type auto-detected above; click to override.</div></div>`;
  const grid = $('#ev-types', body);
  state.boot.entity_types.forEach(t => {
    const o = el('div', 'type-opt');
    o.dataset.type = t.id;
    o.innerHTML = `<div class="sw" style="background:${t.color}">${t.icon || ''}</div><div class="nm">${esc(t.name)}</div>`;
    o.onclick = () => { selType = t.id; $$('.type-opt', grid).forEach(x => x.classList.toggle('selected', x === o)); };
    grid.appendChild(o);
  });
  const inp = $('#ev-in', body);
  inp.oninput = () => {
    const det = detectType(inp.value);
    const banner = $('#ev-detect', body);
    if (det) {
      const meta = state.typeMeta[det] || { name: det, color: '#94a3b8' };
      banner.classList.remove('hidden');
      banner.innerHTML = `🪄 detected: <b style="color:${meta.color}">${esc(meta.name)}</b>`;
      const opt = grid.querySelector(`.type-opt[data-type="${det}"]`);
      if (opt && (!selType || selType === detectType(inp.value))) { selType = det; $$('.type-opt', grid).forEach(x => x.classList.toggle('selected', x === opt)); }
    } else banner.classList.add('hidden');
  };
  setTimeout(() => inp.focus(), 30);
  let closeFn;
  const ok = button('Add entity', 'ok', async () => {
    const v = inp.value.trim(); if (!v) { inp.focus(); return; }
    const type = selType || detectType(v);
    if (!type) { toast('could not detect type — pick one', 'warn'); return; }
    try {
      const bodyIn = { type, value: v };
      if (at && at.x != null) { bodyIn.x = Math.round(at.x); bodyIn.y = Math.round(at.y); }
      await api(`/api/graphs/${state.graphId}/entities`, { method: 'POST', body: bodyIn });
      await loadGraph(state.graphId); closeFn(); toast(`added ${type}`, 'ok', '', 1600);
    } catch (e) { toast(e.message, 'err'); }
  });
  inp.onkeydown = (e) => { if (e.key === 'Enter') ok.click(); };
  const m = openModal({ title: 'Add entity', body, footer: [button('Cancel', 'cancel', () => closeFn()), ok], onMount: (mm, cl) => { closeFn = cl; } });
  closeFn = m.close;
}

/* ==================================================== transform panel */
function renderTransforms() {
  const panel = $('#panel-transforms');
  const q = ($('#tf-search').value || '').toLowerCase();
  const applicableOnly = $('#tf-applicable-only').checked;
  const selType = state.selectedIds.size === 1 ? (state.entById[[...state.selectedIds][0]] || {}).type : null;
  panel.innerHTML = '';
  const byCat = {};
  state.boot.transforms.forEach(t => { (byCat[t.category] = byCat[t.category] || []).push(t); });
  let shown = 0;
  state.categories.forEach(cat => {
    const items = (byCat[cat] || []).filter(t => {
      if (q && !(t.name.toLowerCase().includes(q) || t.desc.toLowerCase().includes(q) || t.types_in.some(x => x.includes(q)))) return false;
      if (applicableOnly && selType && !(t.types_in.includes(selType) || t.types_in.includes('*'))) return false;
      return true;
    });
    if (!items.length) return;
    shown += items.length;
    const catEl = el('div', 'tf-cat');
    const head = el('div', 'tf-cat-head', `<span class="caret">▼</span> ${esc(cat)} <span class="count">${items.length}</span>`);
    head.onclick = () => catEl.classList.toggle('collapsed');
    catEl.appendChild(head);
    const listEl = el('div', 'tf-items');
    items.forEach(t => listEl.appendChild(transformItem(t, selType)));
    catEl.appendChild(listEl);
    panel.appendChild(catEl);
  });
  if (!shown) panel.innerHTML = '<div class="insp-empty">no transforms match</div>';
}
function transformItem(t, selType) {
  const applicable = !selType || t.types_in.includes(selType) || t.types_in.includes('*');
  const item = el('div', 'tf-item' + (state.selectedTransform === t.id ? ' active' : '') + (selType && !applicable ? ' dimmed' : ''));
  item.dataset.id = t.id;
  const needsKey = t.needs_key ? `<span class="tf-key" title="needs API key">🔑</span>` : '';
  const slow = t.slow ? `<span class="tf-slow" title="slow">🐢</span>` : '';
  item.innerHTML = `
    <div class="tf-item-top">
      <span class="tf-name">${esc(t.name)}</span>
      <span class="tf-lvl l${t.level}">L${t.level}</span>${needsKey}${slow}
    </div>
    <div class="tf-desc">${esc(t.desc)}</div>
    <div class="tf-types">${t.types_in.map(x => `<span class="tf-type-chip">${esc((state.typeMeta[x] || { name: x }).name)}</span>`).join('')}</div>
    ${t.source ? `<div class="tf-src">source: ${esc(t.source)}</div>` : ''}`;
  item.onclick = () => onTransformClick(t);
  item.ondblclick = () => { if (state.selectedIds.size) runTransform(t.id, [...state.selectedIds]); };
  return item;
}
function onTransformClick(t) {
  state.selectedTransform = t.id;
  renderTransforms();
  if (state.selectedIds.size) {
    runTransform(t.id, [...state.selectedIds]);
  } else {
    toast('select an entity first, then run', 'warn', t.name, 2600);
  }
}
function refreshTransformApplicability() {
  if (state.activeTab === 'transforms') renderTransforms();
}

/* ======================================================= run a transform */
async function runTransform(tfId, entityIds) {
  if (state.running) { toast('a transform is already running', 'warn'); return; }
  const t = state.boot.transforms.find(x => x.id === tfId);
  if (!t) return;
  // filter to applicable entities
  const applicable = entityIds.filter(id => { const e = state.entById[id]; return e && (t.types_in.includes(e.type) || t.types_in.includes('*')); });
  if (!applicable.length) { toast(`no selected entity accepts "${t.name}"`, 'warn'); return; }
  state.running = true;
  setRunStatus(t, 0, applicable.length);
  try {
    const r = await api('/api/runs', { method: 'POST', body: { graph_id: state.graphId, transform: tfId, entity_ids: applicable } });
    openRunStream(r.run_id, t, applicable.length);
  } catch (e) {
    state.running = false; setRunStatus(null); toast(e.message, 'err', 'run failed');
  }
}

function setRunStatus(t, done, total) {
  const s = $('#status-run');
  if (!t) { s.innerHTML = ''; return; }
  const pct = total ? Math.round(done / total * 100) : 0;
  s.innerHTML = `<span class="spinner"></span> running <b>${esc(t.name)}</b> ${done}/${total}
     <span class="progress-bar"><div style="width:${pct}%"></div></span>`;
}

function openRunStream(runId, t, total) {
  if (state.es) { state.es.close(); state.es = null; }
  const es = new EventSource(`${API}/api/runs/${runId}/events`);
  state.es = es;
  let done = 0;
  es.onmessage = (ev) => {
    let d; try { d = JSON.parse(ev.data); } catch { return; }
    if (d.kind === 'entity_start') { /* progress tick */ }
    else if (d.kind === 'entity_done') {
      done++;
      setRunStatus(t, done, total);
      if (d.error) toast(d.error, 'err', trunc(d.entity_value || '', 24), 3000);
      else if (d.added) toast(`+${d.added} · ${d.summary || ''}`.trim(), 'ok', trunc(d.entity_value || '', 24), 2600);
      else if (d.summary) toast(d.summary, '', trunc(d.entity_value || '', 24), 2600);
    } else if (d.kind === 'error') { toast(d.message, 'err'); }
  };
  es.addEventListener('end', async (ev) => {
    es.close(); state.es = null; state.running = false;
    try { await loadGraph(state.graphId, { layoutNew: true }); } catch { }
    setRunStatus(null);
    toast(`transform complete`, 'ok', t.name, 1800);
  });
  es.onerror = () => { /* EventSource auto-reconnects; also handle explicit end via onmessage fallback */ };
}

/* ========================================================= graph loading */
async function loadGraph(gid, opts = {}) {
  const st = await api(`/api/graphs/${gid}`);
  state.graphId = gid; state.graph = st.graph;
  state.entities = st.entities; state.edges = st.edges;
  state.entById = {}; st.entities.forEach(e => { e.props = safeProps(e.props); state.entById[e.id] = e; });
  if (opts.layoutNew) await layoutNewNodes();
  syncGraphData();
  renderInspector(); updateSelBadge(); updateStatus();
  $('#btn-undo').disabled = !(st.graph && true);
  renderGraphsPanel();
  if (opts.fit !== false) { /* fit only on initial load */ }
}

async function layoutNewNodes() {
  // place entities with null positions radially around their seed (edge source)
  const positioned = state.entities.filter(e => e.x != null && e.y != null);
  const fresh = state.entities.filter(e => e.x == null || e.y == null);
  if (!fresh.length) return;
  // map child→parent via most recent incoming edge
  const parentOf = {};
  state.edges.forEach(g => { const dst = g.dst; if (!parentOf[dst]) parentOf[dst] = g.src; });
  const byParent = {};
  fresh.forEach(e => { const p = parentOf[e.id]; (byParent[p] = byParent[p] || []).push(e); });
  const R0 = 190;
  Object.entries(byParent).forEach(([pid, children]) => {
    const parent = state.entById[pid];
    const cx = parent && parent.x != null ? parent.x : 0;
    const cy = parent && parent.y != null ? parent.y : 0;
    children.forEach((c, i) => {
      const base = (parseInt(pid) || 0) * 0.7;
      const ang = base + (i / Math.max(children.length, 1)) * Math.PI * 2;
      const rad = R0 + (i % 3) * 46;
      c.x = Math.round(cx + Math.cos(ang) * rad);
      c.y = Math.round(cy + Math.sin(ang) * rad);
    });
  });
  // any still unpositioned → scatter near origin
  fresh.forEach((e, i) => { if (e.x == null) { e.x = Math.round((Math.random() - .5) * 400); e.y = Math.round((Math.random() - .5) * 400); } });
  // persist
  try {
    await api(`/api/graphs/${state.graphId}/positions`, { method: 'POST', body: { positions: fresh.map(e => ({ id: e.id, x: e.x, y: e.y })) } });
  } catch { }
}

/* ========================================================= graph manage */
async function loadGraphs() {
  const r = await api('/api/graphs');
  const sel = $('#graph-select');
  sel.innerHTML = '';
  r.graphs.forEach(g => {
    const o = el('option'); o.value = g.id; o.textContent = `${g.name} (${g.n_entities})`;
    if (g.id === state.graphId) o.selected = true;
    sel.appendChild(o);
  });
  renderGraphsPanel();
}
function renderGraphsPanel() {
  const panel = $('#panel-graphs'); if (!panel) return;
  api('/api/graphs').then(r => {
    panel.innerHTML = '';
    r.graphs.forEach(g => {
      const item = el('div', 'gph-item' + (g.id === state.graphId ? ' active' : ''));
      item.innerHTML = `<div class="gph-name">${g.id === state.graphId ? '●' : '○'} ${esc(g.name)}</div>
        <div class="gph-meta">${g.n_entities} entities · ${g.n_edges} edges · undo:${g.n_undo}</div>`;
      item.onclick = async () => { await switchGraph(g.id); };
      panel.appendChild(item);
    });
  });
}
async function switchGraph(gid) {
  if (state.es) { state.es.close(); state.es = null; state.running = false; }
  state.selectedIds.clear(); state.selectedTransform = null;
  await loadGraph(gid, { fit: true });
  $('#graph-select').value = gid;
  if (state.network) setTimeout(() => state.network.fit({ animation: true }), 60);
  renderGraphsPanel();
}
async function newGraph() {
  const body = el('div', '', `<div class="field"><label>Graph name</label><input id="ng-name" value="Untitled Graph" placeholder="name"></div>`);
  let closeFn;
  const ok = button('Create', 'ok', async () => {
    const name = $('#ng-name', body).value.trim() || 'Untitled Graph';
    try { const r = await api('/api/graphs', { method: 'POST', body: { name } }); await loadGraphs(); await switchGraph(r.graph.id); closeFn(); toast('graph created', 'ok'); }
    catch (e) { toast(e.message, 'err'); }
  });
  const m = openModal({ title: 'New graph', body, footer: [button('Cancel', 'cancel', () => closeFn()), ok], onMount: (mm, cl) => { closeFn = cl; setTimeout(() => $('#ng-name', body).select(), 30); } });
  closeFn = m.close;
}
async function renameGraph() {
  if (!state.graphId) return;
  const cur = (state.graph && state.graph.name) || '';
  const body = el('div', '', `<div class="field"><label>Graph name</label><input id="rg-name" value="${esc(cur)}"></div>`);
  let closeFn;
  const ok = button('Rename', 'ok', async () => {
    await api(`/api/graphs/${state.graphId}`, { method: 'PATCH', body: { name: $('#rg-name', body).value.trim() || 'Untitled' } });
    await loadGraphs(); await loadGraph(state.graphId); closeFn();
  });
  const m = openModal({ title: 'Rename graph', body, footer: [button('Cancel', 'cancel', () => closeFn()), ok], onMount: (mm, cl) => { closeFn = cl; setTimeout(() => $('#rg-name', body).select(), 30); } });
  closeFn = m.close;
}
async function deleteGraph() {
  if (!state.graphId) return;
  if (!confirm(`Delete graph "${state.graph.name}" and all its data?`)) return;
  await api(`/api/graphs/${state.graphId}`, { method: 'DELETE' });
  state.graphId = null;
  await loadGraphs();
  const r = await api('/api/graphs');
  if (r.graphs.length) await switchGraph(r.graphs[0].id);
  else { const g = await api('/api/graphs', { method: 'POST', body: { name: 'Untitled Graph' } }); await loadGraphs(); await switchGraph(g.graph.id); }
  toast('graph deleted', 'ok');
}

/* ============================================================ undo/redo */
async function undo() { try { const r = await api(`/api/graphs/${state.graphId}/undo`, { method: 'POST' }); if (r.ok) { await loadGraph(state.graphId); toast('undone', '', '', 1200); } } catch (e) { toast(e.message, 'err'); } }
async function redo() { try { const r = await api(`/api/graphs/${state.graphId}/redo`, { method: 'POST' }); if (r.ok) { await loadGraph(state.graphId); toast('redone', '', '', 1200); } } catch (e) { toast(e.message, 'err'); } }

/* =============================================================== import/export */
async function exportGraph(fmt) {
  if (!state.graphId) return;
  const url = `${API}/api/graphs/${state.graphId}/export?format=${fmt}`;
  try {
    const res = await fetch(url);
    if (!res.ok) throw new Error('export failed');
    const blob = await res.blob();
    const name = `${(state.graph.name || 'graph').replace(/[^a-z0-9]+/gi, '_')}.${fmt}`;
    const a = el('a'); a.href = URL.createObjectURL(blob); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast(`exported ${fmt.toUpperCase()}`, 'ok');
  } catch (e) { toast(e.message, 'err'); }
}
function importGraph() {
  const body = el('div');
  body.innerHTML = `<div class="field"><label>JSON file (linkatlas export)</label><input type="file" id="im-file" accept=".json,application/json"></div>
    <div class="field"><label>or paste JSON</label><textarea id="im-text" rows="8" placeholder='{"format":"linkatlas-graph",...}'></textarea></div>
    <div class="field"><label>Mode</label><select id="im-mode"><option value="current">Merge into current graph</option><option value="new">Create new graph</option></select></div>`;
  let closeFn;
  const ok = button('Import', 'ok', async () => {
    try {
      let data;
      const file = $('#im-file', body).files[0];
      if (file) data = JSON.parse(await file.text());
      else data = JSON.parse($('#im-text', body).value);
      if (data.format !== 'linkatlas-graph') throw new Error('not a linkatlas-graph export (missing format field)');
      let gid = state.graphId;
      if ($('#im-mode', body).value === 'new') { const g = await api('/api/graphs', { method: 'POST', body: { name: data.name || 'Imported Graph' } }); gid = g.graph.id; }
      const r = await api(`/api/graphs/${gid}/import`, { method: 'POST', body: { data } });
      await loadGraphs(); await switchGraph(gid); closeFn();
      toast(`imported ${r.state.entities.length} entities`, 'ok');
    } catch (e) { toast(e.message, 'err'); }
  });
  const m = openModal({ title: 'Import graph', body, footer: [button('Cancel', 'cancel', () => closeFn()), ok], onMount: (mm, cl) => { closeFn = cl; } });
  closeFn = m.close;
}

/* ================================================================ settings */
async function openSettings() {
  let cfg;
  try { cfg = await api('/api/settings'); } catch (e) { return toast(e.message, 'err'); }
  const body = el('div');
  const rows = [
    ['shodan_api_key', 'Shodan API key', 'enables the Shodan host transform'],
    ['otx_api_key', 'AlienVault OTX key', 'optional — key-free tier may 403'],
    ['virustotal_api_key', 'VirusTotal key', 'reserved for future transforms'],
    ['censys_api_key', 'Censys key', 'reserved for future transforms'],
  ];
  let html = `<div class="hint" style="margin-bottom:12px">Optional API keys. Stored server-side in the local linkatlas.db — never sent anywhere except the owning API. linkatlas itself has no license and no credit limits.</div>`;
  rows.forEach(([k, label, hint]) => {
    const s = cfg.settings[k] || { set: false };
    html += `<div class="set-row"><div class="lbl"><b>${esc(label)}</b><small>${esc(hint)}</small></div>
      <input type="password" id="set-${k}" placeholder="${s.set ? '•••••• (set — enter to replace)' : 'not set'}">
      <span class="badge ${s.set ? 'on' : ''}">${s.set ? 'configured' : 'empty'}</span></div>`;
  });
  html += `<div class="set-row"><div class="lbl"><b>Default phone region</b><small>ISO 3166-1 code used for national-format numbers (no + prefix), e.g. US, GB, DE</small></div>
    <input type="text" id="set-default_region" value="${esc((cfg.config || {}).default_region || '')}" placeholder="US" maxlength="2" style="text-transform:uppercase;width:70px">
    <span class="badge ${((cfg.config || {}).default_region || '') ? 'on' : ''}">non-secret</span></div>`;
  html += `<div class="set-row"><div class="lbl"><b>Response cache</b><small>${cfg.cache.entries} entries</small></div>
    <button class="badge" id="set-clear-cache" style="cursor:pointer">clear cache</button></div>`;
  body.innerHTML = html;
  let closeFn;
  const ok = button('Save', 'ok', async () => {
    const settings = {};
    rows.forEach(([k]) => { const v = $(`#set-${k}`, body).value.trim(); if (v) settings[k] = v; });
    const dr = $('#set-default_region', body).value.trim();
    if (dr) settings.default_region = dr;
    try { await api('/api/settings', { method: 'PUT', body: { settings } }); toast('settings saved', 'ok'); closeFn(); }
    catch (e) { toast(e.message, 'err'); }
  });
  const m = openModal({ title: 'Settings', body, footer: [button('Close', 'cancel', () => closeFn()), ok], onMount: (mm, cl) => {
    closeFn = cl;
    $('#set-clear-cache', body).onclick = async () => { await api('/api/cache/clear', { method: 'POST' }); toast('cache cleared', 'ok'); };
  } });
  closeFn = m.close;
}

/* ================================================================ export menu */
function exportMenu() {
  const body = el('div');
  body.innerHTML = `<div class="hint" style="margin-bottom:12px">Export the current graph. JSON is re-importable; GraphML/GEXF open in Gephi, Cytoscape, yEd, etc.</div>
    <div class="insp-actions" style="gap:8px">
      <button data-fmt="json" style="flex:1;padding:12px">JSON<span style="display:block;color:var(--fg-mute);font-size:10px">native · re-importable</span></button>
      <button data-fmt="graphml" style="flex:1;padding:12px">GraphML<span style="display:block;color:var(--fg-mute);font-size:10px">yEd · Gephi</span></button>
      <button data-fmt="gexf" style="flex:1;padding:12px">GEXF<span style="display:block;color:var(--fg-mute);font-size:10px">Gephi</span></button>
    </div>`;
  let closeFn;
  const m = openModal({ title: 'Export graph', body, onMount: (mm, cl) => {
    closeFn = cl;
    $$('button[data-fmt]', body).forEach(b => b.onclick = () => { exportGraph(b.dataset.fmt); closeFn(); });
  } });
  closeFn = m.close;
}

/* ============================================================ auto layout */
function forceLayout(iters = 260) {
  const nodes = state.entities.map(e => ({ id: e.id, x: e.x != null ? e.x : (Math.random() - .5) * 800, y: e.y != null ? e.y : (Math.random() - .5) * 800, fx: 0, fy: 0 }));
  if (!nodes.length) return;
  const byId = {}; nodes.forEach(n => byId[n.id] = n);
  const edges = state.edges.map(g => ({ s: byId[g.src], t: byId[g.dst] })).filter(e => e.s && e.t);
  const N = nodes.length;
  const area = Math.max(N, 1) * 40000;
  const k = Math.sqrt(area / N);
  const maxStep = Math.sqrt(area) / 8;
  for (let it = 0; it < iters; it++) {
    const temp = maxStep * (1 - it / iters) * 0.9 + 1;
    nodes.forEach(n => { n.fx = 0; n.fy = 0; });
    // repulsion
    for (let i = 0; i < N; i++) for (let j = i + 1; j < N; j++) {
      const a = nodes[i], b = nodes[j];
      let dx = a.x - b.x, dy = a.y - b.y; let d2 = dx * dx + dy * dy;
      if (d2 < 0.01) { dx = (Math.random() - .5); dy = (Math.random() - .5); d2 = dx * dx + dy * dy; }
      const d = Math.sqrt(d2);
      const f = (k * k) / d;
      const ux = dx / d, uy = dy / d;
      a.fx += ux * f; a.fy += uy * f; b.fx -= ux * f; b.fy -= uy * f;
    }
    // attraction
    edges.forEach(e => {
      const dx = e.s.x - e.t.x, dy = e.s.y - e.t.y; const d = Math.sqrt(dx * dx + dy * dy) || .01;
      const f = (d * d) / k;
      const ux = dx / d, uy = dy / d;
      e.s.fx -= ux * f; e.s.fy -= uy * f; e.t.fx += ux * f; e.t.fy += uy * f;
    });
    // apply + center gravity
    let cx = 0, cy = 0;
    nodes.forEach(n => { n.fx -= n.x * 0.02; n.fy -= n.y * 0.02; cx += n.x; cy += n.y; });
    cx /= N; cy /= N;
    nodes.forEach(n => {
      const dm = Math.sqrt(n.fx * n.fx + n.fy * n.fy) || .01;
      const lim = Math.min(dm, temp) / dm;
      n.x += n.fx * lim; n.y += n.fy * lim;
    });
    // recenters implicitly via gravity
  }
  // commit
  const positions = nodes.map(n => ({ id: n.id, x: Math.round(n.x), y: Math.round(n.y) }));
  positions.forEach(p => { const e = state.entById[p.id]; if (e) { e.x = p.x; e.y = p.y; } });
  state.nodesDS.update(positions.map(p => ({ id: p.id, x: p.x, y: p.y })));
  state.network.redraw();
  api(`/api/graphs/${state.graphId}/positions`, { method: 'POST', body: { positions } }).catch(() => { });
  state.network.fit({ animation: { duration: 600, easingFunction: 'easeInOutQuad' } });
  toast('auto-layout applied', 'ok', '', 1600);
}

/* =========================================================== context menu */
function onContextMenu(e) {
  e.preventDefault();
  const menu = $('#ctx-menu');
  menu.innerHTML = '';
  // vis getNodeAt/DOMtoCanvas take coords relative to the canvas element
  const rect = $('#canvas').getBoundingClientRect();
  const rel = { x: e.clientX - rect.left, y: e.clientY - rect.top };
  const nodeId = state.network ? state.network.getNodeAt(rel) : undefined;
  const menuX = e.clientX, menuY = e.clientY;

  if (nodeId != null) {
    const ent = state.entById[Number(nodeId)];
    if (ent && !state.selectedIds.has(ent.id)) selectNodes([ent.id]);
    const ids = state.selectedIds.size ? [...state.selectedIds] : (ent ? [ent.id] : []);
    menu.appendChild(el('div', 'ctx-head', `${ids.length} selected`));
    // applicable transforms submenu
    if (ids.length) {
      const firstType = (state.entById[ids[0]] || {}).type;
      const applicable = state.boot.transforms.filter(t => t.types_in.includes(firstType) || t.types_in.includes('*'));
      const head = el('div', 'ctx-head', 'Run transform');
      menu.appendChild(head);
      const search = el('div', 'ctx-search'); const si = el('input'); si.placeholder = 'filter…'; search.appendChild(si); menu.appendChild(search);
      const listWrap = el('div');
      const renderList = (q) => {
        listWrap.innerHTML = '';
        applicable.filter(t => !q || t.name.toLowerCase().includes(q.toLowerCase())).slice(0, 40).forEach(t => {
          const it = el('div', 'ctx-item', `<span class="ic">▶</span> ${esc(t.name)} <span class="sub">L${t.level}</span>`);
          it.onclick = () => { hideCtx(); runTransform(t.id, ids); };
          listWrap.appendChild(it);
        });
      };
      si.oninput = () => renderList(si.value);
      renderList('');
      menu.appendChild(listWrap);
      menu.appendChild(el('div', 'ctx-sep'));
    }
    const addItem = (ic, label, fn, danger) => { const it = el('div', 'ctx-item' + (danger ? ' danger' : ''), `<span class="ic">${ic}</span> ${esc(label)}`); it.onclick = () => { hideCtx(); fn(); }; menu.appendChild(it); };
    addItem('🎯', 'Focus', () => focusNode(ids[0]));
    addItem('✎', 'Edit value', () => editEntityValue(ids[0]));
    addItem('📝', 'Add note', () => { selectNodes(ids); setTimeout(() => { const ta = $('#inspector .note-box'); if (ta) ta.focus(); }, 60); });
    addItem('⧉', 'Duplicate', () => duplicateEntity(state.entById[ids[0]]));
    menu.appendChild(el('div', 'ctx-sep'));
    addItem('🗑', 'Delete', () => deleteEntities(ids), true);
  } else {
    // empty canvas
    const pos = state.network ? state.network.DOMtoCanvas(rel) : { x: 0, y: 0 };
    const addItem = (ic, label, fn) => { const it = el('div', 'ctx-item', `<span class="ic">${ic}</span> ${esc(label)}`); it.onclick = () => { hideCtx(); fn(); }; menu.appendChild(it); };
    addItem('＋', 'Add entity here', () => openAddEntity(pos));
    addItem('⤢', 'Fit view', () => state.network.fit({ animation: true }));
    addItem('⚏', 'Auto-layout', () => forceLayout());
    addItem('⇩', 'Export…', () => exportMenu());
  }
  menu.classList.remove('hidden');
  // position within viewport
  const mw = menu.offsetWidth, mh = menu.offsetHeight;
  menu.style.left = Math.min(menuX, window.innerWidth - mw - 8) + 'px';
  menu.style.top = Math.min(menuY, window.innerHeight - mh - 8) + 'px';
  const hideCtx = () => menu.classList.add('hidden');
  setTimeout(() => document.addEventListener('click', function h(ev) { if (!menu.contains(ev.target)) { hideCtx(); document.removeEventListener('click', h); } }), 0);
  document.addEventListener('keydown', function kh(ev) { if (ev.key === 'Escape') { hideCtx(); document.removeEventListener('keydown', kh); } });
}
function hideCtx() { $('#ctx-menu').classList.add('hidden'); }

/* ================================================================ status */
function updateStatus() {
  const g = state.graph ? state.graph.name : '—';
  $('#status-left').textContent = `${g} · ${state.entities.length} entities · ${state.edges.length} edges`;
  $('#status-right').textContent = `${state.boot ? state.boot.transforms.length : 0} transforms · unlimited`;
}

/* ============================================================ entity panel */
function renderEntities() {
  const panel = $('#panel-entities');
  const q = ($('#ent-search').value || '').toLowerCase();
  panel.innerHTML = '';
  const byGroup = {};
  state.boot.entity_types.forEach(t => { (byGroup[t.group] = byGroup[t.group] || []).push(t); });
  state.groups.forEach(grp => {
    const items = (byGroup[grp] || []).filter(t => !q || t.name.toLowerCase().includes(q) || t.id.includes(q));
    if (!items.length) return;
    const gEl = el('div', 'ent-group');
    gEl.appendChild(el('div', 'ent-group-head', esc(grp)));
    items.forEach(t => {
      const it = el('div', 'ent-item');
      it.draggable = true;
      it.innerHTML = `<div class="ent-swatch" style="background:${t.color};border-radius:${t.shape === 'circle' ? '50%' : t.shape === 'diamond' ? '3px' : '4px'}">${t.icon || ''}</div><div class="ent-item-name">${esc(t.name)}</div>`;
      it.onclick = () => openAddEntityForType(t.id);
      it.ondragstart = (ev) => { ev.dataTransfer.setData('text/type', t.id); it.classList.add('dragging'); };
      it.ondragend = () => it.classList.remove('dragging');
      gEl.appendChild(it);
    });
    panel.appendChild(gEl);
  });
}
function openAddEntityForType(type) {
  openAddEntity({ type });  // wrapper below preselects the type in the modal
}

/* canvas drop for entity palette drag */
function setupCanvasDrop() {
  const wrap = $('#canvas-wrap');
  wrap.addEventListener('dragover', (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
  wrap.addEventListener('drop', (e) => {
    e.preventDefault();
    const type = e.dataTransfer.getData('text/type');
    if (!type) return;
    const rect = $('#canvas').getBoundingClientRect();
    const pos = state.network ? state.network.DOMtoCanvas({ x: e.clientX - rect.left, y: e.clientY - rect.top }) : { x: 0, y: 0 };
    openAddEntity({ x: pos.x, y: pos.y, type });
  });
}

/* ============================================================ keyboard */
function setupKeyboard() {
  document.addEventListener('keydown', (e) => {
    const tag = (e.target.tagName || '').toLowerCase();
    if (tag === 'input' || tag === 'textarea' || e.target.isContentEditable) {
      if (e.key === 'Escape') e.target.blur();
      return;
    }
    const mod = e.metaKey || e.ctrlKey;
    if (mod && e.key.toLowerCase() === 'z' && !e.shiftKey) { e.preventDefault(); undo(); }
    else if (mod && (e.key.toLowerCase() === 'y' || (e.key.toLowerCase() === 'z' && e.shiftKey))) { e.preventDefault(); redo(); }
    else if (mod && e.key.toLowerCase() === 'a') { e.preventDefault(); selectAll(); }
    else if (mod && e.key.toLowerCase() === 'n') { e.preventDefault(); openAddEntity(); }
    else if (mod && e.key.toLowerCase() === 'f') { e.preventDefault(); $('#tf-search').focus(); }
    else if (e.key === 'Delete' || e.key === 'Backspace') { if (state.selectedIds.size) { e.preventDefault(); deleteEntities([...state.selectedIds]); } }
    else if (e.key === 'Escape') { clearSelection(); hideCtx(); }
  });
}
function selectAll() { selectNodes(state.entities.map(e => e.id)); }

/* ================================================================ boot */
async function boot() {
  state.boot = await api('/api/bootstrap');
  state.boot.entity_types.forEach(t => state.typeMeta[t.id] = t);
  state.categories = state.boot.categories; state.groups = state.boot.groups;
  if (!initNetwork()) { toast('vis-network failed to load', 'err'); return; }
  setupCanvasDrop(); setupKeyboard(); setupTabs(); setupTopbar();
  renderTransforms(); renderEntities();

  await loadGraphs();
  const r = await api('/api/graphs');
  if (r.graphs.length) {
    await loadGraph(r.graphs[0].id, { fit: true });
    $('#graph-select').value = r.graphs[0].id;
    setTimeout(() => state.network.fit({ animation: false }), 200);
  } else {
    const g = await api('/api/graphs', { method: 'POST', body: { name: 'Untitled Graph' } });
    await loadGraphs(); await loadGraph(g.graph.id, { fit: true });
  }
  $('#status-left').textContent = 'ready';
  setTimeout(() => updateStatus(), 50);
}

function setupTabs() {
  $$('.ptab').forEach(tab => {
    tab.onclick = () => {
      state.activeTab = tab.dataset.tab;
      $$('.ptab').forEach(t => t.classList.toggle('active', t === tab));
      $('#panel-transforms').classList.toggle('hidden', state.activeTab !== 'transforms');
      $('#panel-entities').classList.toggle('hidden', state.activeTab !== 'entities');
      $('#panel-graphs').classList.toggle('hidden', state.activeTab !== 'graphs');
      $('#tf-tools').classList.toggle('hidden', state.activeTab !== 'transforms');
      $('#ent-tools').classList.toggle('hidden', state.activeTab !== 'entities');
      if (state.activeTab === 'transforms') renderTransforms();
      if (state.activeTab === 'entities') renderEntities();
      if (state.activeTab === 'graphs') renderGraphsPanel();
    };
  });
  $('#tf-search').oninput = () => renderTransforms();
  $('#ent-search').oninput = () => renderEntities();
  $('#tf-applicable-only').onchange = () => renderTransforms();
}

function setupTopbar() {
  $('#graph-select').onchange = (e) => switchGraph(Number(e.target.value));
  $('#btn-new-graph').onclick = newGraph;
  $('#btn-rename-graph').onclick = renameGraph;
  $('#btn-delete-graph').onclick = deleteGraph;
  $('#btn-undo').onclick = undo;
  $('#btn-redo').onclick = redo;
  $('#btn-relayout').onclick = () => forceLayout();
  $('#btn-fit').onclick = () => state.network && state.network.fit({ animation: true });
  $('#btn-add-entity').onclick = () => openAddEntity();
  $('#btn-import').onclick = importGraph;
  $('#btn-export').onclick = exportMenu;
  $('#btn-settings').onclick = openSettings;
  $('#btn-close-inspector').onclick = clearSelection;
  $('#empty-add').onclick = () => openAddEntity();
  $('#btn-zoom-in').onclick = () => { const s = state.network.getScale(); state.network.moveTo({ scale: s * 1.25, animation: true }); };
  $('#btn-zoom-out').onclick = () => { const s = state.network.getScale(); state.network.moveTo({ scale: s / 1.25, animation: true }); };
  $('#btn-zoom-reset').onclick = () => state.network.moveTo({ scale: 1, animation: true });
}

/* fix: openAddEntity with a preset type (from drag) */
const _origOpenAdd = openAddEntity;
openAddEntity = function (at) {
  const presetType = at && at.type;
  _origOpenAdd(at);
  if (presetType) setTimeout(() => { const t = $(`#ev-types .type-opt[data-type="${presetType}"]`); if (t) t.click(); }, 50);
};

document.addEventListener('DOMContentLoaded', boot);