"""SQLite storage for linkatlas: graphs, entities, edges, undo/redo stacks,
key-value settings, and a TTL response cache.

Server is the source of truth: every mutation goes through here, wrapped in
snapshot-based undo history (capped). Connections are per-call (thread-safe
under FastAPI's threadpool); WAL mode keeps readers/writers from colliding.
"""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(__file__).resolve().parent.parent / "linkatlas.db"
HISTORY_CAP = 40

SCHEMA = """
CREATE TABLE IF NOT EXISTS graphs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  created REAL NOT NULL,
  updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS entities(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  graph_id INTEGER NOT NULL REFERENCES graphs(id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  props TEXT NOT NULL DEFAULT '{}',
  note TEXT NOT NULL DEFAULT '',
  label TEXT NOT NULL DEFAULT '',
  x REAL, y REAL,
  created REAL NOT NULL,
  UNIQUE(graph_id, type, value));
CREATE TABLE IF NOT EXISTS edges(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  graph_id INTEGER NOT NULL REFERENCES graphs(id) ON DELETE CASCADE,
  src INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  dst INTEGER NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT '',
  props TEXT NOT NULL DEFAULT '{}',
  created REAL NOT NULL,
  UNIQUE(graph_id, src, dst, label));
CREATE TABLE IF NOT EXISTS undo_stack(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  graph_id INTEGER NOT NULL, seq INTEGER NOT NULL,
  state TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS redo_stack(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  graph_id INTEGER NOT NULL, seq INTEGER NOT NULL,
  state TEXT NOT NULL, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cache(
  k TEXT PRIMARY KEY, v TEXT NOT NULL, ts REAL NOT NULL, ttl REAL NOT NULL);
CREATE INDEX IF NOT EXISTS ix_entities_graph ON entities(graph_id);
CREATE INDEX IF NOT EXISTS ix_edges_graph ON edges(graph_id);
"""


def conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA foreign_keys=ON")
    return c


def init() -> None:
    with conn() as c:
        c.executescript(SCHEMA)


# ------------------------------------------------------------------ graphs

def list_graphs() -> list[dict]:
    with conn() as c:
        rows = c.execute(
            "SELECT g.*, (SELECT COUNT(*) FROM entities e WHERE e.graph_id=g.id) AS n_entities,"
            " (SELECT COUNT(*) FROM edges d WHERE d.graph_id=g.id) AS n_edges,"
            " (SELECT COUNT(*) FROM undo_stack u WHERE u.graph_id=g.id) AS n_undo,"
            " (SELECT COUNT(*) FROM redo_stack r WHERE r.graph_id=g.id) AS n_redo"
            " FROM graphs g ORDER BY g.updated DESC").fetchall()
        return [dict(r) for r in rows]


def create_graph(name: str) -> dict:
    now = time.time()
    with conn() as c:
        cur = c.execute("INSERT INTO graphs(name, created, updated) VALUES(?,?,?)",
                        (name, now, now))
        c.commit()
        return get_graph(cur.lastrowid)


def get_graph(graph_id: int) -> dict | None:
    with conn() as c:
        g = c.execute("SELECT * FROM graphs WHERE id=?", (graph_id,)).fetchone()
        return dict(g) if g else None


def rename_graph(graph_id: int, name: str) -> None:
    with conn() as c:
        c.execute("UPDATE graphs SET name=?, updated=? WHERE id=?",
                  (name, time.time(), graph_id))
        c.commit()


def delete_graph(graph_id: int) -> None:
    with conn() as c:
        c.execute("DELETE FROM graphs WHERE id=?", (graph_id,))
        c.execute("DELETE FROM undo_stack WHERE graph_id=?", (graph_id,))
        c.execute("DELETE FROM redo_stack WHERE graph_id=?", (graph_id,))
        c.commit()


def full_state(graph_id: int) -> dict:
    """Everything the UI needs for one graph."""
    with conn() as c:
        g = c.execute("SELECT * FROM graphs WHERE id=?", (graph_id,)).fetchone()
        if not g:
            return {}
        ents = c.execute(
            "SELECT * FROM entities WHERE graph_id=? ORDER BY id", (graph_id,)).fetchall()
        edg = c.execute(
            "SELECT * FROM edges WHERE graph_id=? ORDER BY id", (graph_id,)).fetchall()
        return {
            "graph": dict(g),
            "entities": [dict(e) for e in ents],
            "edges": [dict(e) for e in edg],
        }


def _snapshot(c: sqlite3.Connection, graph_id: int) -> str:
    ents = c.execute("SELECT id,type,value,props,note,label,x,y FROM entities"
                     " WHERE graph_id=? ORDER BY id", (graph_id,)).fetchall()
    edg = c.execute("SELECT id,src,dst,label,props FROM edges"
                    " WHERE graph_id=? ORDER BY id", (graph_id,)).fetchall()
    return json.dumps({"entities": [dict(e) for e in ents],
                       "edges": [dict(e) for e in edg]}, separators=(",", ":"))


def _push_stack(c: sqlite3.Connection, table: str, graph_id: int, state: str) -> None:
    n = c.execute(f"SELECT COALESCE(MAX(seq),0) FROM {table} WHERE graph_id=?",
                  (graph_id,)).fetchone()[0]
    c.execute(f"INSERT INTO {table}(graph_id,seq,state,ts) VALUES(?,?,?,?)",
              (graph_id, n + 1, state, time.time()))
    c.execute(f"DELETE FROM {table} WHERE graph_id=? AND seq <= "
              f"(SELECT seq FROM {table} WHERE graph_id=? ORDER BY seq DESC LIMIT 1 OFFSET ?)",
              (graph_id, graph_id, HISTORY_CAP - 1))


def _apply_state(c: sqlite3.Connection, graph_id: int, state: str) -> None:
    data = json.loads(state)
    c.execute("DELETE FROM edges WHERE graph_id=?", (graph_id,))
    c.execute("DELETE FROM entities WHERE graph_id=?", (graph_id,))
    idmap = {}
    for e in data.get("entities", []):
        cur = c.execute(
            "INSERT INTO entities(graph_id,type,value,props,note,label,x,y,created)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (graph_id, e["type"], e["value"], e["props"], e["note"], e["label"],
             e["x"], e["y"], time.time()))
        idmap[e["id"]] = cur.lastrowid
    for d in data.get("edges", []):
        c.execute("INSERT OR IGNORE INTO edges(graph_id,src,dst,label,props,created)"
                  " VALUES(?,?,?,?,?,?)",
                  (graph_id, idmap[d["src"]], idmap[d["dst"]], d["label"],
                   d["props"], time.time()))


def mutate(graph_id: int, fn) -> None:
    """Snapshot current state into undo stack, clear redo, run fn(c)."""
    with conn() as c:
        _push_stack(c, "undo_stack", graph_id, _snapshot(c, graph_id))
        c.execute("DELETE FROM redo_stack WHERE graph_id=?", (graph_id,))
        fn(c)
        c.execute("UPDATE graphs SET updated=? WHERE id=?", (time.time(), graph_id))
        c.commit()


def undo(graph_id: int) -> bool:
    with conn() as c:
        row = c.execute("SELECT id,state FROM undo_stack WHERE graph_id=?"
                        " ORDER BY seq DESC LIMIT 1", (graph_id,)).fetchone()
        if not row:
            return False
        _push_stack(c, "redo_stack", graph_id, _snapshot(c, graph_id))
        _apply_state(c, graph_id, row["state"])
        c.execute("DELETE FROM undo_stack WHERE id=?", (row["id"],))
        c.execute("UPDATE graphs SET updated=? WHERE id=?", (time.time(), graph_id))
        c.commit()
        return True


def redo(graph_id: int) -> bool:
    with conn() as c:
        row = c.execute("SELECT id,state FROM redo_stack WHERE graph_id=?"
                        " ORDER BY seq DESC LIMIT 1", (graph_id,)).fetchone()
        if not row:
            return False
        _push_stack(c, "undo_stack", graph_id, _snapshot(c, graph_id))
        _apply_state(c, graph_id, row["state"])
        c.execute("DELETE FROM redo_stack WHERE id=?", (row["id"],))
        c.execute("UPDATE graphs SET updated=? WHERE id=?", (time.time(), graph_id))
        c.commit()
        return True


# ---------------------------------------------------------------- entities

def _row_ent(c: sqlite3.Connection, eid: int, graph_id: int) -> dict | None:
    r = c.execute("SELECT * FROM entities WHERE id=? AND graph_id=?",
                  (eid, graph_id)).fetchone()
    return dict(r) if r else None


def add_entity(graph_id: int, type_: str, value: str, props: dict | None = None,
               note: str = "", label: str = "", x: float | None = None,
               y: float | None = None, commit: bool = True) -> dict | None:
    """Idempotent add — returns existing entity if (type,value) already present."""
    from .models import normalize
    type_, value = type_, normalize(type_, value)
    if not value:
        return None
    p = json.dumps(props or {}, separators=(",", ":"))

    def _fn(c):
        nonlocal out
        row = c.execute("SELECT * FROM entities WHERE graph_id=? AND type=? AND value=?",
                        (graph_id, type_, value)).fetchone()
        if row:
            out = dict(row)
            return
        cur = c.execute(
            "INSERT INTO entities(graph_id,type,value,props,note,label,x,y,created)"
            " VALUES(?,?,?,?,?,?,?,?,?)",
            (graph_id, type_, value, p, note, label, x, y, time.time()))
        out = _row_ent(c, cur.lastrowid, graph_id)

    out = None
    if commit:
        mutate(graph_id, _fn)
    else:  # inside an existing mutate()
        with conn() as c:
            _fn(c)
    return out


def update_entity(graph_id: int, eid: int, **fields) -> dict | None:
    allowed = {"type", "value", "props", "note", "label", "x", "y"}
    sets, args = [], []
    from .models import normalize
    for k, v in fields.items():
        if k not in allowed:
            continue
        if k in ("props",) and isinstance(v, dict):
            v = json.dumps(v, separators=(",", ":"))
        if k == "value":
            etype = fields.get("type")
            if etype is None:
                cur = _row_ent(conn(), eid, graph_id)
                etype = cur["type"] if cur else "document"
            v = normalize(etype, v)
        sets.append(f"{k}=?")
        args.append(v)
    if not sets:
        return _row_ent(conn(), eid, graph_id)
    args += [eid, graph_id]

    def _fn(c):
        c.execute(f"UPDATE entities SET {','.join(sets)} WHERE id=? AND graph_id=?", args)

    mutate(graph_id, _fn)
    return _row_ent(conn(), eid, graph_id)


def set_positions(graph_id: int, positions: list[dict]) -> None:
    """Bulk position save (drag end) — no history, no updated-touch spam."""
    with conn() as c:
        for p in positions:
            c.execute("UPDATE entities SET x=?, y=? WHERE id=? AND graph_id=?",
                      (p.get("x"), p.get("y"), p["id"], graph_id))
        c.commit()


def delete_entity(graph_id: int, eid: int) -> bool:
    def _fn(c):
        c.execute("DELETE FROM edges WHERE graph_id=? AND (src=? OR dst=?)",
                  (graph_id, eid, eid))
        c.execute("DELETE FROM entities WHERE id=? AND graph_id=?", (eid, graph_id))
    before = _row_ent(conn(), eid, graph_id)
    if before is None:
        return False
    mutate(graph_id, _fn)
    return True


def find_entity(graph_id: int, type_: str, value: str) -> dict | None:
    with conn() as c:
        r = c.execute("SELECT * FROM entities WHERE graph_id=? AND type=? AND value=?",
                      (graph_id, type_, value)).fetchone()
        return dict(r) if r else None


def get_entity(graph_id: int, eid: int) -> dict | None:
    return _row_ent(conn(), eid, graph_id)


# ------------------------------------------------------------------- edges

def add_edge(graph_id: int, src: int, dst: int, label: str = "",
             props: dict | None = None) -> dict | None:
    p = json.dumps(props or {}, separators=(",", ":"))
    out = None

    def _fn(c):
        nonlocal out
        row = c.execute("SELECT * FROM edges WHERE graph_id=? AND src=? AND dst=? AND label=?",
                        (graph_id, src, dst, label)).fetchone()
        if row:
            out = dict(row)
            return
        cur = c.execute("INSERT OR IGNORE INTO edges(graph_id,src,dst,label,props,created)"
                        " VALUES(?,?,?,?,?,?)", (graph_id, src, dst, label, p, time.time()))
        if cur.lastrowid:
            out = dict(c.execute("SELECT * FROM edges WHERE id=?", (cur.lastrowid,)).fetchone())

    mutate(graph_id, _fn)
    return out


def update_edge(graph_id: int, eid: int, **fields) -> dict | None:
    sets, args = [], []
    for k, v in fields.items():
        if k not in ("label", "props"):
            continue
        if k == "props" and isinstance(v, dict):
            v = json.dumps(v, separators=(",", ":"))
        sets.append(f"{k}=?")
        args.append(v)
    if not sets:
        return None
    args += [eid, graph_id]

    def _fn(c):
        c.execute(f"UPDATE edges SET {','.join(sets)} WHERE id=? AND graph_id=?", args)

    mutate(graph_id, _fn)
    with conn() as c:
        r = c.execute("SELECT * FROM edges WHERE id=? AND graph_id=?", (eid, graph_id)).fetchone()
        return dict(r) if r else None


def delete_edge(graph_id: int, eid: int) -> bool:
    def _fn(c):
        c.execute("DELETE FROM edges WHERE id=? AND graph_id=?", (eid, graph_id))
    mutate(graph_id, _fn)
    return True


# -------------------------------------------------------------------- kv

def kv_get(key: str, default: str = "") -> str:
    with conn() as c:
        r = c.execute("SELECT v FROM kv WHERE k=?", (key,)).fetchone()
        return r["v"] if r else default


def kv_set(key: str, value: str) -> None:
    with conn() as c:
        c.execute("INSERT OR REPLACE INTO kv(k,v) VALUES(?,?)", (key, value))
        c.commit()


# ------------------------------------------------------------------- cache

def cache_get(key: str) -> str | None:
    with conn() as c:
        r = c.execute("SELECT v,ts,ttl FROM cache WHERE k=?", (key,)).fetchone()
        if not r:
            return None
        if r["ttl"] > 0 and time.time() - r["ts"] > r["ttl"]:
            c.execute("DELETE FROM cache WHERE k=?", (key,))
            c.commit()
            return None
        return r["v"]


def cache_put(key: str, value: str, ttl: float) -> None:
    with conn() as c:
        c.execute("INSERT OR REPLACE INTO cache(k,v,ts,ttl) VALUES(?,?,?,?)",
                  (key, value, time.time(), ttl))
        c.commit()


def cache_stats() -> dict:
    with conn() as c:
        r = c.execute("SELECT COUNT(*) AS n, COALESCE(SUM(ttl),0) AS s FROM cache").fetchone()
        return {"entries": r["n"], "ttl_sum": r["s"]}