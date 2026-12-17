"""linkatlas API — FastAPI app: graph CRUD with undo/redo, transform run engine
with SSE progress, exports (JSON/GraphML/GEXF), settings, cache stats.

No licensing, no credits, no gates: every registered transform runs for every
matching entity, forever, locally.
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
import uuid
from html import escape as xesc
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db, models, transforms as T

BASE = Path(__file__).resolve().parent.parent
STATIC = BASE / "static"
SECRET_KEYS = {"shodan_api_key", "virustotal_api_key", "censys_api_key", "otx_api_key"}
# non-secret configuration (safe to expose to the UI)
CONFIG_KEYS = {"default_region"}
CONFIG_DEFAULTS = {"default_region": "US"}

app = FastAPI(title="linkatlas — OSINT link-analysis graph", version="2.0.0")


@app.on_event("startup")
def _startup():
    db.init()
    if not db.list_graphs():
        db.create_graph("Untitled Graph")


# ------------------------------------------------------------------ models

class GraphIn(BaseModel):
    name: str = "Untitled Graph"


class EntityIn(BaseModel):
    type: str
    value: str
    props: dict | None = None
    note: str = ""
    label: str = ""
    x: float | None = None
    y: float | None = None


class EntityPatch(BaseModel):
    type: str | None = None
    value: str | None = None
    props: dict | None = None
    note: str | None = None
    label: str | None = None
    x: float | None = None
    y: float | None = None


class EdgeIn(BaseModel):
    src: int
    dst: int
    label: str = ""
    props: dict | None = None


class EdgePatch(BaseModel):
    label: str | None = None
    props: dict | None = None


class PositionsIn(BaseModel):
    positions: list[dict]


class RunIn(BaseModel):
    graph_id: int
    transform: str
    entity_ids: list[int]


class SettingsIn(BaseModel):
    settings: dict


class ImportIn(BaseModel):
    data: dict


# ---------------------------------------------------------------- bootstrap

@app.get("/api/health")
def health():
    return {"ok": True, "version": app.version, "transforms": len(T.REGISTRY)}


@app.get("/api/bootstrap")
def bootstrap():
    return {
        "version": app.version,
        "entity_types": models.ENTITY_TYPES,
        "groups": models.GROUPS,
        "categories": T.CATEGORIES,
        "transforms": T.registry(),
        "settings_set": sorted(k for k in SECRET_KEYS if db.kv_get(k)),
        "cache": db.cache_stats(),
    }


# ------------------------------------------------------------------- graphs

@app.get("/api/graphs")
def graphs():
    return {"graphs": db.list_graphs()}


@app.post("/api/graphs")
def graph_create(body: GraphIn):
    return {"graph": db.create_graph(body.name.strip() or "Untitled Graph")}


@app.get("/api/graphs/{gid}")
def graph_get(gid: int):
    st = db.full_state(gid)
    if not st:
        raise HTTPException(404, "no such graph")
    return st


@app.patch("/api/graphs/{gid}")
def graph_rename(gid: int, body: GraphIn):
    if not db.get_graph(gid):
        raise HTTPException(404, "no such graph")
    db.rename_graph(gid, body.name.strip() or "Untitled Graph")
    return {"ok": True}


@app.delete("/api/graphs/{gid}")
def graph_delete(gid: int):
    if not db.get_graph(gid):
        raise HTTPException(404, "no such graph")
    db.delete_graph(gid)
    return {"ok": True}


@app.post("/api/graphs/{gid}/undo")
def graph_undo(gid: int):
    return {"ok": db.undo(gid)}


@app.post("/api/graphs/{gid}/redo")
def graph_redo(gid: int):
    return {"ok": db.redo(gid)}


# ---------------------------------------------------------------- entities

@app.post("/api/graphs/{gid}/entities")
def entity_add(gid: int, body: EntityIn):
    if not body.type or body.type not in models.BY_ID:
        raise HTTPException(400, f"unknown entity type {body.type!r}")
    e = db.add_entity(gid, body.type, body.value, props=body.props, note=body.note,
                      label=body.label, x=body.x, y=body.y)
    if e is None:
        raise HTTPException(400, "empty value")
    return {"entity": e}


@app.patch("/api/graphs/{gid}/entities/{eid}")
def entity_patch(gid: int, eid: int, body: EntityPatch):
    fields = {k: v for k, v in body.model_dump().items() if v is not None}
    e = db.update_entity(gid, eid, **fields)
    if e is None:
        raise HTTPException(404, "no such entity")
    return {"entity": e}


@app.delete("/api/graphs/{gid}/entities/{eid}")
def entity_del(gid: int, eid: int):
    if not db.delete_entity(gid, eid):
        raise HTTPException(404, "no such entity")
    return {"ok": True}


@app.post("/api/graphs/{gid}/positions")
def positions_set(gid: int, body: PositionsIn):
    db.set_positions(gid, body.positions)
    return {"ok": True}


@app.post("/api/graphs/{gid}/edges")
def edge_add(gid: int, body: EdgeIn):
    e = db.add_edge(gid, body.src, body.dst, label=body.label, props=body.props)
    if e is None:
        raise HTTPException(400, "bad edge")
    return {"edge": e}


@app.patch("/api/graphs/{gid}/edges/{eid}")
def edge_patch(gid: int, eid: int, body: EdgePatch):
    fields = {k: v for k, v in body.model_dump().items() if v is not None}
    e = db.update_edge(gid, eid, **fields)
    if e is None:
        raise HTTPException(404, "no such edge")
    return {"edge": e}


@app.delete("/api/graphs/{gid}/edges/{eid}")
def edge_del(gid: int, eid: int):
    if not db.delete_edge(gid, eid):
        raise HTTPException(404, "no such edge")
    return {"ok": True}


# --------------------------------------------------------------- import/export

def _edges_with_refs(gid: int) -> list[dict]:
    st = db.full_state(gid)
    ents = {e["id"]: e for e in st.get("entities", [])}
    out = []
    for d in st.get("edges", []):
        s, t = ents.get(d["src"]), ents.get(d["dst"])
        if not s or not t:
            continue
        out.append({"src": {"id": s["id"], "type": s["type"], "value": s["value"]},
                    "dst": {"id": t["id"], "type": t["type"], "value": t["value"]},
                    "label": d["label"], "props": json.loads(d["props"] or "{}")})
    return out


@app.get("/api/graphs/{gid}/export")
def graph_export(gid: int, format: str = "json"):
    st = db.full_state(gid)
    if not st:
        raise HTTPException(404, "no such graph")
    name = st["graph"]["name"]
    if format == "json":
        doc = {
            "format": "linkatlas-graph", "version": 1, "name": name,
            "exported": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "entities": [{k: e[k] for k in ("type", "value", "props", "note", "label", "x", "y")}
                         | {"props": json.loads(e["props"] or "{}")} for e in st["entities"]],
            "edges": _edges_with_refs(gid),
        }
        return PlainTextResponse(json.dumps(doc, indent=1),
                                 headers={"Content-Disposition": f'attachment; filename="{xesc(name)}.json"'})
    # graphml / gexf share the node/edge tables
    ents = st["entities"]
    eid_map = {e["id"]: f"n{e['id']}" for e in ents}
    edges = _edges_with_refs(gid)
    if format == "graphml":
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">',
                 ' <key id="d_type" for="node" attr.name="type" attr.type="string"/>',
                 ' <key id="d_note" for="node" attr.name="note" attr.type="string"/>',
                 ' <key id="d_label" for="edge" attr.name="transform" attr.type="string"/>',
                 ' <graph id="g" edged="true">']
        for e in ents:
            meta = models.type_meta(e["type"])
            lines.append(f'  <node id="{eid_map[e["id"]]}">')
            lines.append(f'   <data key="d_type">{xesc(e["type"])}</data>')
            if e["note"]:
                lines.append(f'   <data key="d_note">{xesc(e["note"])}</data>')
            lines.append(f'  </node>')
        for d in edges:
            lines.append(f'  <edge source="{eid_map[d["src"]["id"]]}" '
                         f'target="{eid_map[d["dst"]["id"]]}">')
            if d["label"]:
                lines.append(f'   <data key="d_label">{xesc(d["label"])}</data>')
            lines.append('  </edge>')
        lines += [' </graph>', '</graphml>']
        media = "application/graphml+xml"
    elif format == "gexf":
        lines = ['<?xml version="1.0" encoding="UTF-8"?>',
                 '<gexf xmlns="http://www.gexf.net/1.2draft" '
                 'xmlns:viz="http://www.gexf.net/1.2draft/viz" version="1.2">',
                 ' <graph edged="true" type="directed" timeformat="double">',
                 '  <nodes>']
        for e in ents:
            meta = models.type_meta(e["type"])
            r, g, b = (int(meta["color"][i:i + 2], 16) for i in (1, 3, 5))
            lines.append(
                f'   <node id="{e["id"]}" label="{xesc(e["value"])}">'
                f'<viz:position x="0" y="0" z="0"/>'
                f'<viz:color r="{r}" g="{g}" b="{b}"/>'
                f'<attach type="list"><attribute key="type">{xesc(e["type"])}</attribute></attach>'
                f'</node>')
        lines += ['  </nodes>', '  <edges>']
        for i, d in enumerate(edges):
            lines.append(f'   <edge id="{i}" source="{d["src"]["id"]}" target="{d["dst"]["id"]}"'
                         + (f' label="{xesc(d["label"])}"' if d["label"] else "") + '/>')
        lines += ['  </edges>', ' </graph>', '</gexf>']
        media = "application/gexf+xml"
    else:
        raise HTTPException(400, "format must be json|graphml|gexf")
    fname = f"{name}.{format}"
    return PlainTextResponse("\n".join(lines), media_type=media,
                             headers={"Content-Disposition": f'attachment; filename="{xesc(fname)}"'})


@app.post("/api/graphs/{gid}/import")
def graph_import(gid: int, body: ImportIn):
    data = body.data or {}
    if data.get("format") != "linkatlas-graph":
        raise HTTPException(400, "not a linkatlas-graph export")

    def _fn(c):
        for e in data.get("entities", []):
            t, v = e.get("type", ""), models.normalize(e.get("type", ""), str(e.get("value", "")))
            if t not in models.BY_ID or not v:
                continue
            props = json.dumps(e.get("props") or {}, separators=(",", ":"))
            c.execute("INSERT OR IGNORE INTO entities(graph_id,type,value,props,note,label,x,y,created)"
                      " VALUES(?,?,?,?,?,?,?,?,?)",
                      (gid, t, v, props, e.get("note", ""), e.get("label", ""),
                       e.get("x"), e.get("y"), time.time()))
        # edges reference types/values (export format) — remap
        for d in data.get("edges", []):
            s, t = d.get("src", {}), d.get("dst", {})
            rs = c.execute("SELECT id FROM entities WHERE graph_id=? AND type=? AND value=?",
                           (gid, s.get("type", ""),
                            models.normalize(s.get("type", ""), str(s.get("value", ""))))).fetchone()
            rt = c.execute("SELECT id FROM entities WHERE graph_id=? AND type=? AND value=?",
                           (gid, t.get("type", ""),
                            models.normalize(t.get("type", ""), str(t.get("value", ""))))).fetchone()
            if rs and rt:
                c.execute("INSERT OR IGNORE INTO edges(graph_id,src,dst,label,props,created)"
                          " VALUES(?,?,?,?,?,?)",
                          (gid, rs["id"], rt["id"], d.get("label", ""),
                           json.dumps(d.get("props") or {}), time.time()))

    db.mutate(gid, _fn)
    return {"ok": True, "state": db.full_state(gid)}


# ------------------------------------------------------------- run engine

class Run:
    def __init__(self, run_id: str, graph_id: int, transform_id: str, entity_ids: list[int]):
        self.id = run_id
        self.graph_id = graph_id
        self.transform = transform_id
        self.entity_ids = entity_ids
        self.status = "running"
        self.events: list[dict] = []
        self.lock = threading.Lock()
        self.created = time.time()

    def push(self, ev: dict):
        with self.lock:
            self.events.append(ev)


RUNS: dict[str, Run] = {}
RUNS_LOCK = threading.Lock()
RUNS_KEEP = 64


def _settings() -> dict:
    s = {k: db.kv_get(k) for k in SECRET_KEYS}
    s.update({k: (db.kv_get(k) or CONFIG_DEFAULTS.get(k)) for k in CONFIG_KEYS})
    return s


def _apply_one_result(c, gid: int, seed_id: int, tf_name: str, r: dict) -> dict | None:
    """Insert/dedup a result entity + edge inside an open mutate() connection."""
    t = r.get("type", "")
    v = models.normalize(t, str(r.get("value", "")))
    if t not in models.BY_ID or not v:
        return None
    props = json.dumps(r.get("props") or {}, separators=(",", ":"))
    row = c.execute("SELECT id FROM entities WHERE graph_id=? AND type=? AND value=?",
                    (gid, t, v)).fetchone()
    if row:
        eid = row["id"]
    else:
        cur = c.execute("INSERT INTO entities(graph_id,type,value,props,note,label,created)"
                        " VALUES(?,?,?,?,?,?,?)", (gid, t, v, props, "", "", time.time()))
        eid = cur.lastrowid
    c.execute("INSERT OR IGNORE INTO edges(graph_id,src,dst,label,props,created)"
              " VALUES(?,?,?,?,?,?)", (gid, seed_id, eid, tf_name, "{}", time.time()))
    return {"id": eid, "type": t, "value": v}


def _run_worker(run: Run):
    """Outer guard: a crash here must still close the SSE stream with an error."""
    try:
        _run_worker_inner(run)
    except Exception as e:  # pragma: no cover — safety net
        run.status = "error"
        run.push({"kind": "error", "message": f"{type(e).__name__}: {e}"})


def _run_worker_inner(run: Run):
    meta = T.by_id().get(run.transform)
    if meta is None:
        run.status = "error"
        run.push({"kind": "error", "message": f"unknown transform {run.transform}"})
        return
    fn = meta["fn"]
    tf_name = meta["name"]
    ctx = {"settings": _settings()}
    added_total = 0
    done = 0
    for eid in run.entity_ids:
        ent = db.get_entity(run.graph_id, eid)
        if not ent:
            continue
        done += 1
        run.push({"kind": "entity_start", "entity_id": eid, "entity_value": ent["value"],
                  "transform": run.transform, "index": done, "total": len(run.entity_ids)})
        if "*" not in meta["types_in"] and ent["type"] not in meta["types_in"]:
            run.push({"kind": "entity_done", "entity_id": eid, "entity_value": ent["value"],
                      "transform": run.transform, "added": 0,
                      "error": f"transform does not apply to {ent['type']}"})
            continue
        try:
            out = fn(ent["value"], ctx)
        except Exception as e:  # never kill the run
            out = {"results": [], "error": f"{type(e).__name__}: {e}"}
        created = []
        seed_props = out.get("seed_props") or {}

        def _mut(c, _out=out, _created=created, _sp=seed_props):
            for r in _out.get("results", []):
                got = _apply_one_result(c, run.graph_id, eid, tf_name, r)
                if got:
                    _created.append(got)
            if _sp:
                cur = c.execute("SELECT props FROM entities WHERE id=?", (eid,)).fetchone()
                if cur:
                    props = json.loads(cur["props"] or "{}")
                    props.update({k: str(v) for k, v in _sp.items()})
                    c.execute("UPDATE entities SET props=? WHERE id=?",
                              (json.dumps(props), eid))

        try:
            db.mutate(run.graph_id, _mut)
        except Exception as e:  # persist failed for this seed — keep the run alive
            run.push({"kind": "entity_done", "entity_id": eid, "entity_value": ent["value"],
                      "transform": run.transform, "added": 0,
                      "error": f"persist failed: {type(e).__name__}: {e}"})
            continue
        added_total += len(created)
        run.push({"kind": "entity_done", "entity_id": eid, "entity_value": ent["value"],
                  "transform": run.transform, "added": len(created),
                  "new_entities": created[:50], "summary": out.get("summary", ""),
                  "error": out.get("error")})
    run.status = "done"
    run.push({"kind": "done", "added": added_total, "processed": done,
              "transform": run.transform})


@app.post("/api/runs")
def run_start(body: RunIn):
    if body.transform not in T.by_id():
        raise HTTPException(400, f"unknown transform {body.transform!r}")
    if not body.entity_ids:
        raise HTTPException(400, "no entities selected")
    run_id = uuid.uuid4().hex[:12]
    run = Run(run_id, body.graph_id, body.transform, body.entity_ids)
    with RUNS_LOCK:
        # evict old runs
        if len(RUNS) > RUNS_KEEP:
            for old in sorted(RUNS.values(), key=lambda r: r.created)[:len(RUNS) - RUNS_KEEP]:
                RUNS.pop(old.id, None)
        RUNS[run_id] = run
    th = threading.Thread(target=_run_worker, args=(run,), daemon=True)
    th.start()
    return {"run_id": run_id}


@app.get("/api/runs/{run_id}")
def run_status(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        raise HTTPException(404, "no such run")
    with run.lock:
        return {"run_id": run.id, "status": run.status, "events": run.events[:],
                "transform": run.transform, "graph_id": run.graph_id}


@app.get("/api/runs/{run_id}/events")
async def run_events(run_id: str):
    run = RUNS.get(run_id)
    if not run:
        raise HTTPException(404, "no such run")

    async def gen():
        idx = 0
        while True:
            with run.lock:
                new = run.events[idx:]
                idx = len(run.events)
                status = run.status
            for ev in new:
                yield f"data: {json.dumps(ev)}\n\n"
            if status in ("done", "error"):
                yield f"event: end\ndata: {json.dumps({'status': status})}\n\n"
                break
            await asyncio.sleep(0.12)

    from fastapi.responses import StreamingResponse
    return StreamingResponse(gen(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


# ---------------------------------------------------------------- settings

@app.get("/api/settings")
def settings_get():
    out = {}
    for k in sorted(SECRET_KEYS):
        v = db.kv_get(k)
        out[k] = {"set": bool(v), "masked": (v[:4] + "…" + v[-4:]) if len(v) > 10 else ("set" if v else "")}
    cfg = {k: (db.kv_get(k) or CONFIG_DEFAULTS.get(k, "")) for k in sorted(CONFIG_KEYS)}
    return {"settings": out, "config": cfg, "cache": db.cache_stats()}


@app.put("/api/settings")
def settings_put(body: SettingsIn):
    for k, v in (body.settings or {}).items():
        if k in SECRET_KEYS:
            db.kv_set(k, str(v or "").strip())
        elif k in CONFIG_KEYS:
            v = str(v or "").strip().upper()
            if v:
                db.kv_set(k, v)
    return settings_get()


@app.post("/api/cache/clear")
def cache_clear():
    with db.conn() as c:
        c.execute("DELETE FROM cache")
        c.commit()
    return {"ok": True}


# -------------------------------------------------------------------- static

@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")


app.mount("/static", StaticFiles(directory=STATIC), name="static")