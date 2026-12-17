/* mimic — mini-Maltego graph client */
const TYPE_COLORS = {
  username: "#4f81bd", email: "#6aa84f", domain: "#e69138",
  ipv4: "#cc0000", ipv6: "#990000", phone: "#8e7cc3", person: "#45818e",
  hostname: "#3d7848", profile: "#0b5394", region: "#999999",
  org: "#a64d79", port: "#f1c232",
};
const SEED_TRANSFORM_HINT = {
  username: ["profiles_quick", "sherlock_full"],
  email: ["gravatar_lookup"],
  domain: ["dns_records", "crtsh_subdomains"],
  ipv4: ["ip_info", "shodan_host"],
  phone: ["phone_info"],
  person: ["domain_guess"],
};

let nodes, edges, network, TRANSFORMS = [], shodanEnabled = false, selectedId = null;

function color(type) { return TYPE_COLORS[type] || "#7f7f7f"; }
function setStatus(msg, err) {
  const el = document.getElementById("status");
  el.textContent = msg;
  el.style.color = err ? "#e06c75" : "#9aa5b1";
}

function initGraph() {
  nodes = new vis.DataSet([]);
  edges = new vis.DataSet([]);
  const container = document.getElementById("graph");
  network = new vis.Network(container, { nodes, edges }, {
    nodes: { shape: "box", margin: 8, font: { color: "#e8eaed", size: 13 },
             borderWidth: 0, shadow: true },
    edges: { font: { size: 10, align: "top", color: "#9aa5b1", strokeWidth: 0, background: "rgba(20,22,26,0.8)" },
             color: { color: "#5f6368", highlight: "#8ab4f8" }, smooth: true },
    physics: { barnesHut: { gravitationalConstant: -9000, springLength: 220 },
               stabilization: { iterations: 120 } },
    interaction: { hover: true, tooltipDelay: 250, zoomView: true },
  });
  network.on("click", (p) => {
    if (p.nodes.length) showInspector(p.nodes[0]); else clearInspector();
  });
  network.on("stabilizationProgress", () => setStatus("stabilizing layout…"));
  network.once("stabilizationIterationsDone", () => { setStatus("ready"); network.fit({ animation: false }); });
}

function nodeId(type, value) { return `${String(type).toLowerCase()}:${String(value).trim().toLowerCase()}`; }

function addNode(type, value, meta = {}) {
  const id = nodeId(type, value);
  if (nodes.get(id)) { nodes.update({ id, ...nodeExtras(meta) }); return id; }
  nodes.add({ id, label: String(value), color: { background: color(type), border: color(type),
               highlight: { background: color(type), border: "#ffffff" } },
               ...nodeExtras(meta) });
  return id;
}
function nodeExtras(meta) { return { mimicMeta: meta || {} }; }

function addEdge(from, to, label) {
  const id = `${from}→${to}→${label}`;
  if (edges.get(id)) return;
  edges.add({ id, from, to, label, width: 1.5 });
}

async function loadTransforms() {
  const r = await fetch("/api/transforms");
  const d = await r.json();
  TRANSFORMS = d.transforms || [];
  shodanEnabled = !!d.shodan_enabled;
  document.getElementById("shodan-flag").textContent =
    shodanEnabled ? "shodan: key present" : "shodan: no key (SHODAN_API_KEY)";
  setStatus("ready");
}

function transformsFor(type) {
  return TRANSFORMS.filter(t =>
    t.type_in === type && !(t.needs_key && !shodanEnabled));
}

function showInspector(id) {
  selectedId = id;
  const n = nodes.get(id);
  if (!n) return clearInspector();
  const type = id.split(":")[0];
  const value = id.split(":").slice(1).join(":");
  const meta = n.mimicMeta || {};
  let html = `<div class="node-title" style="border-left:4px solid ${color(type)}">
      <b>${escapeHtml(value)}</b><div class="muted">${escapeHtml(type)}</div></div>`;
  if (Object.keys(meta).length) {
    html += "<table class='meta'>" + Object.entries(meta)
      .map(([k, v]) => `<tr><td>${escapeHtml(k)}</td><td>${escapeHtml(String(v))}</td></tr>`).join("") + "</table>";
  }
  const tfs = transformsFor(type);
  if (tfs.length) {
    html += `<h3>Run transform</h3>` + tfs.map(t =>
      `<button class="tf" data-tf="${t.id}" title="${escapeHtml(t.desc)}">${escapeHtml(t.name)}</button>`
    ).join("<br>");
  } else {
    html += `<p class="muted">No transforms for entity type “${escapeHtml(type)}”.</p>`;
  }
  html += `<h3>Node</h3><button id="btn-delnode">Remove node + edges</button>`;
  const body = document.getElementById("insp-body");
  body.innerHTML = html;
  body.querySelectorAll("button.tf").forEach(b =>
    b.onclick = () => runTransform(b.dataset.tf, type, value, b));
  document.getElementById("btn-delnode").onclick = () => { removeNode(id); clearInspector(); };
}

function clearInspector() {
  selectedId = null;
  document.getElementById("insp-body").innerHTML =
    '<span class="muted">Click a node to see details and run transforms.</span>';
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function runTransform(tfId, type, value, btn) {
  btn.disabled = true;
  setStatus(`running ${tfId} on ${type}:${value} …`);
  try {
    const r = await fetch("/api/transform", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ transform: tfId, entity_type: type, value }),
    });
    const d = await r.json();
    if (d.error && !(d.results || []).length) { setStatus(`error: ${d.error}`, true); return; }
    const from = nodeId(type, value);
    (d.results || []).forEach(res => {
      const to = addNode(res.node.type, res.node.value, res.node.meta);
      addEdge(from, to, res.label || tfId);
    });
    network.fit({ animation: { duration: 400, easingEase: "easeInOutQuad" } });
    const n = (d.results || []).length;
    setStatus(`${tfId}: ${n} result${n === 1 ? "" : "s"}${d.summary ? " — " + d.summary : ""}${d.error ? " — " + d.error : ""}`, !!d.error);
  } catch (e) {
    setStatus(`error: ${e}`, true);
  } finally {
    btn.disabled = false;
  }
}

function removeNode(id) {
  edges.update(edges.get().filter(e => e.from === id || e.to === id).map(e => ({ id: e.id, deletion: true })));
  nodes.remove({ id });
}

function addSeed() {
  const type = document.getElementById("seed-type").value;
  const value = document.getElementById("seed-value").value.trim();
  if (!value) return setStatus("enter a seed value first", true);
  const id = addNode(type, value, { seed: true });
  document.getElementById("seed-value").value = "";
  network.fit({ animation: true });
  network.selectNodes([id]);
  showInspector(id);
  setStatus(`seed added: ${type}:${value}`);
}

function exportGraph() {
  const blob = new Blob([JSON.stringify({ nodes: nodes.get(), edges: edges.get() }, null, 1)],
                        { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = "mimic-graph.json";
  a.click();
  URL.revokeObjectURL(a.href);
}

function importGraph(file) {
  const fr = new FileReader();
  fr.onload = () => {
    try {
      const d = JSON.parse(fr.result);
      nodes.clear(); edges.clear();
      (d.nodes || []).forEach(n => nodes.add(n));
      (d.edges || []).forEach(e => edges.add(e));
      network.fit();
      setStatus(`imported ${nodes.length} nodes / ${edges.length} edges`);
    } catch (e) { setStatus(`import failed: ${e}`, true); }
  };
  fr.readAsText(file);
}

document.getElementById("seed-add").onclick = addSeed;
document.getElementById("seed-value").addEventListener("keydown", e => { if (e.key === "Enter") addSeed(); });
document.getElementById("btn-fit").onclick = () => network.fit();
document.getElementById("btn-export").onclick = exportGraph;
document.getElementById("btn-import").onclick = () => document.getElementById("import-file").click();
document.getElementById("import-file").onchange = e => e.target.files[0] && importGraph(e.target.files[0]);
document.getElementById("btn-clear").onclick = () => { nodes.clear(); edges.clear(); clearInspector(); setStatus("graph cleared"); };

initGraph();
loadTransforms();
