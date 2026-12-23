"""SQLite WAL / Read-Only database layer, graph cache, attack chains, and HexBrain-parity queries.

STRICT OFFLINE INVARIANT: This module performs ZERO outbound network requests.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ..config import BoresightSettings, get_settings
from . import cves as cve_mod
from .defences import DEFENCES
from .taxonomy import CLASSES, CLASS_ORDER, MENTIONS, OTHER, SEVERITIES, STATUSES, class_of, guess_weakness, sev_index, status_label

UNCLASSIFIED = "Unclassified"
PROGRAM_SQL = "COALESCE(program_name, program)"
WEAK_SQL = "COALESCE(weakness, NULLIF(weakness_guess, ''))"
FTS_JOIN = (
    "JOIN (SELECT rowid AS fid, bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) AS rank "
    "FROM reports_fts WHERE reports_fts MATCH ?) m ON m.fid = reports.id"
)

FILLER = frozenset(
    "a an and are as at be by for from how in into is it of on or that the their this to was with via using can other".split()
)
_WORD_SPLIT_RE = re.compile(r"[^\w]+", re.UNICODE)


def escape_like(text: str) -> str:
    """Escape SQL LIKE wildcards for use with `ESCAPE '\\'`."""
    clean = (text or "").replace("\x00", "")[:256]
    return "%" + clean.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def fts_query(q: str, in_writeups: bool, any_word: bool = False) -> Optional[str]:
    """Turn free text into a safe quoted FTS5 MATCH expression."""
    cleaned = (q or "").replace("\x00", " ")[:4096]
    words = [w[:64] for w in _WORD_SPLIT_RE.split(cleaned) if len(w) > 1]
    meaningful = [w for w in words if w.lower() not in FILLER]
    if meaningful:
        words = meaningful
    words = words[:10]
    if not words:
        return None
    parts = []
    for i, w in enumerate(words):
        clean = w.replace('"', "").strip("_")
        if not clean:
            continue
        suffix = "*" if (not any_word and i == len(words) - 1) else ""
        parts.append(f'"{clean}"{suffix}')
    if not parts:
        return None
    expr = (" OR " if any_word else " ").join(parts)
    return expr if in_writeups else f"{{title program_name weakness}} : ({expr})"


class Database:
    """Thread-safe SQLite database handle supporting WAL and strict read-only modes."""

    def __init__(
        self,
        db_path: Optional[str | Path] = None,
        *,
        readonly: bool = False,
        settings: Optional[BoresightSettings] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db_path = Path(db_path).expanduser().resolve() if db_path is not None else self.settings.db_path
        self.readonly = bool(readonly)
        self._local = threading.local()
        self._conns: List[sqlite3.Connection] = []
        self._conns_lock = threading.Lock()
        self._write_lock = threading.RLock()
        self._init_lock = threading.Lock()
        self._initialized = False

        # In-memory caches invalidated automatically when DB data_version changes
        self._graph_lock = threading.Lock()
        self._graph_cache: Optional[Tuple[float, str, Dict[str, Any]]] = None
        self._dots_cache: "OrderedDict[str, Dict[str, List[int]]]" = OrderedDict()
        self._program_matrix_cache: Optional[Tuple[str, List[Dict[str, Any]]]] = None
        self._cve_matrix_cache: Optional[Tuple[str, Dict[str, Any]]] = None

        self._ensure_ready()

    def _open_conn(self) -> sqlite3.Connection:
        if self.readonly:
            if not self.db_path.exists():
                raise FileNotFoundError(f"Boresight database not found: {self.db_path}")
            uri = f"file:{self.db_path}?mode=ro"
            conn = sqlite3.connect(uri, uri=True, timeout=15.0, check_same_thread=False)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA foreign_keys = ON;")
        else:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout = 15000;")
            conn.execute("PRAGMA foreign_keys = ON;")
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                conn.execute("PRAGMA synchronous = NORMAL;")
            except sqlite3.OperationalError:
                pass
        with self._conns_lock:
            self._conns.append(conn)
        return conn

    def _ensure_ready(self) -> None:
        if self._initialized:
            return
        with self._init_lock:
            if self._initialized:
                return
            conn = self.conn()
            if not self.readonly:
                row = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name='reports'"
                ).fetchone()
                if row is None and self.settings.schema_path.exists():
                    schema_sql = self.settings.schema_path.read_text(encoding="utf-8")
                    with self._write_lock:
                        conn.executescript(schema_sql)
            self._initialized = True

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = self._open_conn()
            self._local.conn = c
        return c

    def close(self) -> None:
        with self._conns_lock:
            for c in self._conns:
                try:
                    c.close()
                except Exception:
                    pass
            self._conns.clear()
        if hasattr(self._local, "conn"):
            delattr(self._local, "conn")

    def __enter__(self) -> "Database":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def fetchone(self, sql: str, params: Sequence[Any] = ()) -> Optional[sqlite3.Row]:
        return self.conn().execute(sql, tuple(params)).fetchone()

    def fetchall(self, sql: str, params: Sequence[Any] = ()) -> List[sqlite3.Row]:
        return self.conn().execute(sql, tuple(params)).fetchall()

    @contextmanager
    def write_tx(self) -> Iterator[sqlite3.Connection]:
        if self.readonly:
            raise PermissionError("Database is opened in read-only mode")
        with self._write_lock:
            c = self.conn()
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
                c.execute("COMMIT")
            except BaseException:
                try:
                    c.execute("ROLLBACK")
                except Exception:
                    pass
                raise

    def data_version(self) -> str:
        row = self.fetchone(
            "SELECT COALESCE((SELECT v FROM meta WHERE k = 'data_at'), '') AS da, "
            "(SELECT COUNT(*) FROM reports) AS rc, "
            "(SELECT COUNT(*) FROM reports WHERE body IS NOT NULL) AS bc, "
            "(SELECT COUNT(*) FROM cves) AS cc"
        )
        if not row:
            return "0:0:0"
        return f"{row['da']}:{row['rc']}:{row['bc']}:{row['cc']}"

    def _classify_untyped(self) -> None:
        if self.readonly:
            return
        rows = self.fetchall("SELECT id, title FROM reports WHERE weakness IS NULL AND weakness_guess IS NULL")
        if not rows:
            return
        try:
            with self.write_tx() as conn:
                conn.executemany(
                    "UPDATE reports SET weakness_guess = ? WHERE id = ?",
                    [(guess_weakness(r["title"]), r["id"]) for r in rows],
                )
        except sqlite3.OperationalError:
            # DB may be busy with concurrent ingest; retry on next read
            pass

    def invalidate_cache(self) -> None:
        with self._graph_lock:
            self._graph_cache = None
            self._dots_cache.clear()
            self._program_matrix_cache = None
            self._cve_matrix_cache = None

    def get_graph(self) -> Dict[str, Any]:
        version = self.data_version()
        now = time.time()
        with self._graph_lock:
            if self._graph_cache is not None:
                cached_at, cached_ver, cached_graph = self._graph_cache
                if cached_ver == version and (now - cached_at) < 6 * 3600:
                    return cached_graph

        self._classify_untyped()
        rows = self.fetchall(
            f"SELECT id, title, severity, {WEAK_SQL} AS weakness, bounty, votes, {PROGRAM_SQL} AS program, "
            "COALESCE(summary, '') || ' ' || COALESCE(substr(body, 1, 3000), '') AS text "
            "FROM reports ORDER BY votes DESC, id DESC"
        )

        classes: Dict[str, Dict[str, Any]] = {}
        weak_map: Dict[str, Dict[str, Any]] = {}
        dots: Dict[str, List[Tuple[int, int, int]]] = {}
        programs: Dict[str, Dict[str, Any]] = {}
        pairs: Dict[Tuple[str, str], int] = {}
        total_bounty = 0.0

        for r in rows:
            weakness = r["weakness"]
            cdef = class_of(weakness)
            wname = weakness or UNCLASSIFIED
            c = classes.get(cdef.id)
            if c is None:
                c = {"id": cdef.id, "name": cdef.name, "count": 0, "bounty": 0.0, "weaknesses": []}
                classes[cdef.id] = c
            w = weak_map.get(wname)
            if w is None:
                w = {"name": wname, "count": 0, "bounty": 0.0, "sev": ""}
                weak_map[wname] = w
                dots[wname] = []
                c["weaknesses"].append(w)

            bounty = float(r["bounty"] or 0.0)
            votes = int(r["votes"] or 0)
            sidx = sev_index(r["severity"])
            c["count"] += 1
            w["count"] += 1
            c["bounty"] += bounty
            w["bounty"] += bounty
            total_bounty += bounty
            dots[wname].append((votes, int(r["id"]), sidx))

            prog = r["program"]
            if prog:
                p = programs.get(prog)
                if p is None:
                    p = {"count": 0, "bounty": 0.0, "classes": {}, "sev": {}}
                    programs[prog] = p
                p["count"] += 1
                p["bounty"] += bounty
                p["classes"][cdef.id] = p["classes"].get(cdef.id, 0) + 1
                p["sev"][cdef.id] = p["sev"].get(cdef.id, "") + str(sidx)

            if cdef.id != OTHER.id:
                hay = f"{r['title']} {r['text']}"
                for mid, mrx in MENTIONS:
                    if mid == cdef.id or not mrx.search(hay):
                        continue
                    key = (cdef.id, mid) if cdef.id < mid else (mid, cdef.id)
                    pairs[key] = pairs.get(key, 0) + 1

        order_idx = {cid: i for i, cid in enumerate(CLASS_ORDER)}
        class_list = sorted(classes.values(), key=lambda x: order_idx.get(x["id"], 999))
        for c in class_list:
            c["weaknesses"].sort(key=lambda x: x["count"], reverse=True)
            for w in c["weaknesses"]:
                dlist = dots[w["name"]]
                dlist.sort(key=lambda x: (x[0], x[1]), reverse=True)
                w["sev"] = "".join(str(x[2]) for x in dlist)

        links = [
            [a, b, n]
            for (a, b), n in sorted(pairs.items(), key=lambda kv: kv[1], reverse=True)
            if n >= 3
        ][:42]

        logos = {
            r["name"]: r["logo_file"]
            for r in self.fetchall("SELECT name, logo_file FROM programs WHERE logo_file IS NOT NULL")
        }
        top_programs = [
            {
                "name": name,
                "count": p["count"],
                "bounty": p["bounty"],
                "logo": logos.get(name),
                "classes": sorted(p["classes"].items(), key=lambda kv: kv[1], reverse=True)[:6],
                "byClass": sorted(p["sev"].items(), key=lambda kv: len(kv[1]), reverse=True),
            }
            for name, p in sorted(programs.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        ]
        # Convert tuple entries to lists for JSON parity
        for tp in top_programs:
            tp["classes"] = [[k, v] for k, v in tp["classes"]]
            tp["byClass"] = [[k, v] for k, v in tp["byClass"]]

        with_body = int(self.fetchone("SELECT COUNT(*) AS n FROM reports WHERE body IS NOT NULL")["n"])

        year_map: Dict[int, Dict[str, Any]] = {}
        for r in self.fetchall(
            "SELECT year, month, band, COUNT(*) AS n FROM cve_map GROUP BY year, month, band ORDER BY year"
        ):
            yr = int(r["year"])
            if yr not in year_map:
                year_map[yr] = {"year": yr, "months": [[0, 0, 0, 0, 0] for _ in range(13)]}
            mo = int(r["month"])
            bd = int(r["band"])
            if 0 <= mo < 13 and 0 <= bd < 5:
                year_map[yr]["months"][mo][bd] = int(r["n"])
        cve_years = list(year_map.values())

        surfaces: List[Dict[str, Any]] = []
        for r in self.fetchall(
            "SELECT (SELECT r.program_name FROM reports r WHERE lower(r.program) = a.handle "
            "AND r.program_name IS NOT NULL LIMIT 1) AS program, a.total, a.branches "
            "FROM program_assets a ORDER BY a.total DESC"
        ):
            if not r["program"]:
                continue
            try:
                branches = json.loads(r["branches"])[:12]
                surfaces.append({"program": r["program"], "total": int(r["total"]), "branches": branches})
            except Exception:
                continue

        cve_ring = [
            {"id": r["id"], "name": r["name"]}
            for r in self.fetchall(
                "SELECT id, name FROM cves WHERE kev = 1 AND template IS NOT NULL "
                "ORDER BY kev_added DESC, epss DESC LIMIT 26"
            )
        ]

        graph: Dict[str, Any] = {
            "stamp": int(now * 1000),
            "cveYears": cve_years,
            "cveRing": cve_ring,
            "surfaces": surfaces,
            "total": len(rows),
            "withBody": with_body,
            "programs": len(programs),
            "weaknessCount": len(weak_map),
            "totalBounty": total_bounty,
            "classes": class_list,
            "links": links,
            "topPrograms": top_programs,
        }
        with self._graph_lock:
            self._graph_cache = (now, version, graph)
            self._dots_cache.clear()
        return graph

    def get_leaves(self, names: Sequence[str]) -> List[List[Any]]:
        real = [n for n in names if n and n != UNCLASSIFIED][:200]
        parts: List[str] = []
        if real:
            parts.append(f"{WEAK_SQL} IN ({','.join('?' for _ in real)})")
        if UNCLASSIFIED in names:
            parts.append(f"{WEAK_SQL} IS NULL")
        if not parts:
            return []
        rows = self.fetchall(
            f"SELECT id, title, severity, bounty, votes, {PROGRAM_SQL} AS program "
            f"FROM reports WHERE {' OR '.join(parts)} ORDER BY votes DESC, id DESC",
            tuple(real),
        )
        return [
            [
                int(r["id"]),
                r["title"][:94] + "…" if len(r["title"]) > 96 else r["title"],
                sev_index(r["severity"]),
                float(r["bounty"] or 0),
                int(r["votes"] or 0),
                r["program"] or "",
            ]
            for r in rows
        ]

    def get_program_leaves(self, program: str, cls: str) -> List[List[Any]]:
        rows = self.fetchall(
            f"SELECT id, title, severity, bounty, votes, {WEAK_SQL} AS weakness "
            f"FROM reports WHERE {PROGRAM_SQL} = ? ORDER BY votes DESC, id DESC",
            (program,),
        )
        out: List[List[Any]] = []
        for r in rows:
            if class_of(r["weakness"]).id != cls:
                continue
            title = r["title"]
            out.append([
                int(r["id"]),
                title[:94] + "…" if len(title) > 96 else title,
                sev_index(r["severity"]),
                float(r["bounty"] or 0),
                int(r["votes"] or 0),
                program,
            ])
        return out

    def get_program_dots(self, program: str) -> Dict[str, List[int]]:
        g = self.get_graph()
        if not any(p["name"] == program for p in g["topPrograms"]):
            return {}
        with self._graph_lock:
            cached = self._dots_cache.get(program)
            if cached is not None:
                self._dots_cache.move_to_end(program)
                return cached
        rows = self.fetchall(f"SELECT {WEAK_SQL} AS w, {PROGRAM_SQL} AS p FROM reports ORDER BY votes DESC, id DESC")
        seen: Dict[str, int] = {}
        out: Dict[str, List[int]] = {}
        for r in rows:
            w = r["w"] or UNCLASSIFIED
            idx = seen.get(w, 0)
            seen[w] = idx + 1
            if r["p"] == program:
                out.setdefault(w, []).append(idx)
        with self._graph_lock:
            if len(self._dots_cache) >= 200:
                self._dots_cache.popitem(last=False)
            self._dots_cache[program] = out
        return out

    def get_attack_chains(self, limit: int = 60) -> Dict[str, Any]:
        """Cross-class co-occurrence links + fix-regression bypass chains + duplicate clusters."""
        lim = min(max(int(limit or 60), 1), 200)
        g = self.get_graph()
        class_names = {c["id"]: c["name"] for c in g["classes"]}
        class_links = [
            {
                "source": a,
                "source_name": class_names.get(a, a),
                "target": b,
                "target_name": class_names.get(b, b),
                "count": int(n),
            }
            for a, b, n in g["links"]
        ]

        # Fix-regression / bypass chains via report_refs
        ref_rows = self.fetchall(
            f"""
            SELECT x.report_id AS from_id, r1.title AS from_title, {PROGRAM_SQL.replace('program_name', 'r1.program_name').replace(', program', ', r1.program')} AS from_program,
                   r1.severity AS from_severity, COALESCE(r1.weakness, NULLIF(r1.weakness_guess, '')) AS from_weakness,
                   r1.votes AS from_votes, r1.bounty AS from_bounty,
                   x.ref_id AS to_id, r2.title AS to_title, {PROGRAM_SQL.replace('program_name', 'r2.program_name').replace(', program', ', r2.program')} AS to_program,
                   r2.severity AS to_severity, COALESCE(r2.weakness, NULLIF(r2.weakness_guess, '')) AS to_weakness,
                   r2.votes AS to_votes, r2.bounty AS to_bounty
            FROM report_refs x
            JOIN reports r1 ON r1.id = x.report_id
            JOIN reports r2 ON r2.id = x.ref_id
            WHERE x.report_id != x.ref_id
            ORDER BY (r1.votes + r2.votes) DESC, x.report_id DESC
            LIMIT ?
            """,
            (lim,),
        )
        bypass_chains = [
            {
                "from_id": int(r["from_id"]),
                "from_title": r["from_title"],
                "from_program": r["from_program"],
                "from_class": class_of(r["from_weakness"]).id,
                "from_severity": r["from_severity"],
                "from_votes": int(r["from_votes"] or 0),
                "from_bounty": r["from_bounty"],
                "to_id": int(r["to_id"]),
                "to_title": r["to_title"],
                "to_program": r["to_program"],
                "to_class": class_of(r["to_weakness"]).id,
                "to_severity": r["to_severity"],
                "to_votes": int(r["to_votes"] or 0),
                "to_bounty": r["to_bounty"],
                "relation": "bypasses_or_references",
            }
            for r in ref_rows
        ]

        # Duplicate clusters via original_report_id
        dup_rows = self.fetchall(
            """
            SELECT d.id AS dup_id, d.title AS dup_title, COALESCE(d.program_name, d.program) AS program,
                   d.original_report_id AS parent_id, p.title AS parent_title,
                   COALESCE(p.weakness, NULLIF(p.weakness_guess, '')) AS parent_weakness,
                   p.severity AS parent_severity, p.bounty AS parent_bounty
            FROM reports d
            LEFT JOIN reports p ON p.id = d.original_report_id
            WHERE d.original_report_id IS NOT NULL
            ORDER BY COALESCE(p.votes, d.votes) DESC, d.id DESC
            LIMIT ?
            """,
            (lim,),
        )
        clusters: Dict[int, Dict[str, Any]] = {}
        for r in dup_rows:
            pid = int(r["parent_id"])
            c = clusters.get(pid)
            if c is None:
                c = {
                    "original_id": pid,
                    "original_title": r["parent_title"],
                    "program": r["program"],
                    "vuln_class": class_of(r["parent_weakness"]).id if r["parent_weakness"] else None,
                    "severity": r["parent_severity"],
                    "bounty_usd": r["parent_bounty"],
                    "duplicates": [],
                }
                clusters[pid] = c
            c["duplicates"].append({"id": int(r["dup_id"]), "title": r["dup_title"]})

        total_refs = int(self.fetchone("SELECT COUNT(*) AS n FROM report_refs")["n"])
        total_dups = int(
            self.fetchone("SELECT COUNT(*) AS n FROM reports WHERE original_report_id IS NOT NULL")["n"]
        )
        return {
            "class_links": class_links,
            "bypass_chains": bypass_chains,
            "duplicate_clusters": list(clusters.values()),
            "summary": {
                "class_link_count": len(class_links),
                "bypass_ref_edges": total_refs,
                "duplicate_edges": total_dups,
            },
        }

    def defence_counts(self) -> Dict[str, int]:
        rows = self.fetchall("SELECT tag, COUNT(*) AS n FROM report_tags GROUP BY tag")
        return {r["tag"]: int(r["n"]) for r in rows}

    def reports_by_defence(self, tag: str, limit: int = 100) -> List[Dict[str, Any]]:
        lim = min(max(int(limit or 100), 1), 250)
        rows = self.fetchall(
            f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, bounty, votes "
            "FROM reports WHERE id IN (SELECT report_id FROM report_tags WHERE tag = ?) "
            "ORDER BY votes DESC, id DESC LIMIT ?",
            (tag, lim),
        )
        return [dict(r) for r in rows]

    def technique_sources(self) -> List[Dict[str, Any]]:
        rows = self.fetchall(
            "SELECT source, COUNT(*) AS entries, COUNT(DISTINCT topic) AS topics "
            "FROM techniques GROUP BY source ORDER BY entries DESC, source ASC"
        )
        return [
            {"source": r["source"], "entries": int(r["entries"]), "topics": int(r["topics"])}
            for r in rows
        ]

    def technique_topics(self, source: Optional[str] = None) -> List[Dict[str, Any]]:
        if source and source.strip():
            rows = self.fetchall(
                "SELECT topic, class_id, MIN(source) AS source, COUNT(*) AS n "
                "FROM techniques WHERE lower(source) = lower(?) GROUP BY topic ORDER BY topic",
                (source.strip(),),
            )
        else:
            rows = self.fetchall(
                "SELECT topic, class_id, MIN(source) AS source, COUNT(*) AS n "
                "FROM techniques GROUP BY topic ORDER BY topic"
            )
        return [dict(r) for r in rows]

    def techniques_of(self, topic: str, source: Optional[str] = None) -> List[Dict[str, Any]]:
        if source and source.strip():
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, text, url FROM techniques "
                "WHERE topic = ? AND lower(source) = lower(?) ORDER BY id",
                (topic, source.strip()),
            )
        else:
            rows = self.fetchall(
                "SELECT id, source, topic, class_id, path, text, url FROM techniques WHERE topic = ? ORDER BY id",
                (topic,),
            )
        return [dict(r) for r in rows]

    def search_techniques(
        self,
        words: Sequence[str],
        *,
        topic: Optional[str] = None,
        class_id: Optional[str] = None,
        source: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        where: List[str] = []
        args: List[Any] = []
        if source and source.strip():
            where.append("lower(t.source) = lower(?)")
            args.append(source.strip())
        if topic:
            where.append("t.topic = ?")
            args.append(topic)
        elif class_id:
            where.append("t.class_id = ?")
            args.append(class_id)
        if not words:
            w_sql = ("WHERE " + " AND ".join(where)) if where else ""
            rows = self.fetchall(
                f"SELECT id, source, topic, class_id, path, text, url FROM techniques t {w_sql} ORDER BY id LIMIT ?",
                tuple(args + [limit]),
            )
            return [dict(r) for r in rows]
        match_expr = " OR ".join(f'"{w.replace(chr(34), "")}"' for w in words if w.replace('"', ""))
        if not match_expr:
            return []
        w_extra = ("AND " + " AND ".join(where)) if where else ""
        try:
            rows = self.fetchall(
                "SELECT t.id, t.source, t.topic, t.class_id, t.path, t.text, t.url "
                "FROM techniques_fts JOIN techniques t ON t.id = techniques_fts.rowid "
                f"WHERE techniques_fts MATCH ? {w_extra} "
                "ORDER BY bm25(techniques_fts, 3.0, 6.0, 1.0) LIMIT ?",
                tuple([match_expr] + args + [limit]),
            )
            return [dict(r) for r in rows]
        except sqlite3.OperationalError:
            return []

    def list_reports(
        self,
        *,
        q: Optional[str] = None,
        weakness: Optional[str] = None,
        cls: Optional[str] = None,
        program: Optional[str] = None,
        status: Optional[str] = None,
        min_severity: Optional[str] = None,
        min_bounty: Optional[float] = None,
        in_writeups: bool = False,
        sort: Optional[str] = None,
        offset: int = 0,
        limit: int = 30,
    ) -> Dict[str, Any]:
        where: List[str] = []
        args: List[Any] = []

        def _weakness_in(names: Sequence[Optional[str]]) -> None:
            real = [n for n in names if n and n != UNCLASSIFIED]
            parts: List[str] = []
            if real:
                parts.append(f"{WEAK_SQL} IN ({','.join('?' for _ in real)})")
                args.extend(real)
            if any(not n or n == UNCLASSIFIED for n in names):
                parts.append(f"{WEAK_SQL} IS NULL")
            where.append(f"({' OR '.join(parts)})" if parts else "0")

        match = fts_query(q, in_writeups) if q else None
        join = FTS_JOIN if match else ""
        if match:
            args.append(match)
        if weakness:
            _weakness_in(weakness.split("|"))
        if program:
            where.append(f"({PROGRAM_SQL} = ? OR lower(program) = lower(?))")
            args.extend([program, program])
        if status:
            sub = next((x[2] for x in STATUSES if x[0] == status.lower() or x[2] == status.lower()), None)
            if sub:
                where.append("substate = ?")
                args.append(sub)
        if min_severity:
            s_low = min_severity.lower().strip()
            if s_low in SEVERITIES:
                idx = SEVERITIES.index(s_low)
                allowed = SEVERITIES[idx:]
                where.append(f"severity IN ({','.join('?' for _ in allowed)})")
                args.extend(allowed)
        if min_bounty is not None and min_bounty > 0:
            where.append("bounty >= ?")
            args.append(float(min_bounty))
        if cls:
            all_w = [r["w"] for r in self.fetchall(f"SELECT DISTINCT {WEAK_SQL} AS w FROM reports")]
            _weakness_in([n for n in all_w if class_of(n).id == cls.upper()])

        order = (
            "bounty DESC NULLS LAST, votes DESC"
            if sort == "bounty"
            else "id DESC"
            if sort == "new"
            else "rank, votes DESC"
            if (match and not sort) or (match and sort == "relevance")
            else "votes DESC, id DESC"
        )
        w_sql = ("WHERE " + " AND ".join(where)) if where else ""
        lim = min(max(int(limit) if limit is not None else 30, 1), 100)
        off = min(max(int(offset) if offset is not None else 0, 0), 10_000_000)
        try:
            total = int(self.fetchone(f"SELECT COUNT(*) AS n FROM reports {join} {w_sql}", tuple(args))["n"])
            rows = self.fetchall(
                f"SELECT id, title, {PROGRAM_SQL} AS program, severity, {WEAK_SQL} AS weakness, "
                f"bounty, votes, reporter, disclosed_at, substate, cvss_score, cwe_id, (body IS NOT NULL) AS has_writeup "
                f"FROM reports {join} {w_sql} ORDER BY {order} LIMIT ? OFFSET ?",
                tuple(args + [lim, off]),
            )
        except sqlite3.OperationalError:
            return {"total": 0, "rows": []}
        return {"total": total, "rows": [dict(r) for r in rows]}

    def get_program_matrix(self, limit: int = 120) -> Dict[str, Any]:
        """Return top programs with bounty/severity/write-up/subdomain stats for the Program Treemap."""
        lim = min(max(int(limit) if limit is not None else 120, 1), 500)
        version = self.data_version()
        with self._graph_lock:
            cached = self._program_matrix_cache
        if cached is not None and cached[0] == version:
            all_progs = cached[1]
        else:
            self._classify_untyped()
            logos = {
                r["name"]: (r["handle"], r["logo_file"])
                for r in self.fetchall("SELECT name, handle, logo_file FROM programs")
            }
            sub_counts = {
                str(r["handle"]).lower(): int(r["total"] or 0)
                for r in self.fetchall("SELECT handle, total FROM program_assets")
            }
            rows = self.fetchall(
                f"SELECT {PROGRAM_SQL} AS pname, program AS handle, severity, {WEAK_SQL} AS weakness, "
                "bounty, substate, (body IS NOT NULL AND length(body) > 0) AS has_body "
                "FROM reports"
            )
            agg: Dict[str, Dict[str, Any]] = {}
            for r in rows:
                pname = r["pname"]
                if not pname:
                    continue
                entry = agg.get(pname)
                if entry is None:
                    p_handle, p_logo = logos.get(pname, (None, None))
                    h = (r["handle"] or p_handle or "").strip().lower() or None
                    entry = {
                        "name": pname,
                        "handle": h,
                        "reports": 0,
                        "full_writeups": 0,
                        "total_bounty": 0.0,
                        "bounties": [],
                        "max_bounty": 0.0,
                        "valid_n": 0,
                        "known_substate_n": 0,
                        "classes": {},
                        "sev_counts": [0, 0, 0, 0, 0],
                        "logo_file": p_logo,
                    }
                    agg[pname] = entry
                elif not entry["handle"] and r["handle"]:
                    entry["handle"] = str(r["handle"]).strip().lower()

                entry["reports"] += 1
                if r["has_body"]:
                    entry["full_writeups"] += 1
                b = float(r["bounty"] or 0.0)
                if b > 0:
                    entry["total_bounty"] += b
                    entry["bounties"].append(b)
                    if b > entry["max_bounty"]:
                        entry["max_bounty"] = b
                sub = r["substate"]
                if sub:
                    entry["known_substate_n"] += 1
                    if sub == "resolved":
                        entry["valid_n"] += 1
                cid = class_of(r["weakness"]).id
                entry["classes"][cid] = entry["classes"].get(cid, 0) + 1
                sidx = sev_index(r["severity"])
                entry["sev_counts"][sidx] += 1

            all_progs = []
            for pname, e in agg.items():
                b_sorted = sorted(e["bounties"])
                if b_sorted:
                    mid = len(b_sorted) // 2
                    med = (
                        b_sorted[mid]
                        if len(b_sorted) % 2 == 1
                        else (b_sorted[mid - 1] + b_sorted[mid]) / 2.0
                    )
                else:
                    med = 0.0
                valid_rate = (
                    round(100.0 * e["valid_n"] / e["known_substate_n"], 1)
                    if e["known_substate_n"] > 0
                    else 0.0
                )
                cls_sorted = sorted(e["classes"].items(), key=lambda kv: (-kv[1], kv[0]))
                top_cls_id = cls_sorted[0][0] if cls_sorted else OTHER.id
                handle_low = (e["handle"] or "").lower()
                all_progs.append(
                    {
                        "name": pname,
                        "handle": e["handle"],
                        "reports": e["reports"],
                        "full_writeups": e["full_writeups"],
                        "total_bounty": round(e["total_bounty"], 2),
                        "median_bounty": round(med, 2),
                        "max_bounty": round(e["max_bounty"], 2),
                        "valid_rate": valid_rate,
                        "top_class": top_cls_id,
                        "classes": [[k, v] for k, v in cls_sorted[:6]],
                        "sev_counts": e["sev_counts"],
                        "subdomains": sub_counts.get(handle_low, 0),
                        "logo_file": e["logo_file"],
                    }
                )
            all_progs.sort(key=lambda x: (-x["reports"], -x["total_bounty"], x["name"]))
            with self._graph_lock:
                self._program_matrix_cache = (version, all_progs)

        return {
            "total_programs": len(all_progs),
            "limit": lim,
            "severities": list(SEVERITIES),
            "programs": all_progs[:lim],
        }

    def get_cve_matrix(self, limit: int = 6000) -> Dict[str, Any]:
        """Return compact CVE points `[id, year, epss, cvss, kev, has_check, sev_idx, product, name_short]`."""
        lim = min(max(int(limit) if limit is not None else 6000, 1), 20_000)
        version = self.data_version()
        with self._graph_lock:
            cached = self._cve_matrix_cache
        if cached is not None and cached[0] == version:
            base = cached[1]
        else:
            rows = self.fetchall(
                "SELECT c.id, c.name, c.severity, c.vendor, c.product, c.cvss, c.epss, c.kev, "
                "(c.template IS NOT NULL) AS has_check, m.year AS map_year "
                "FROM cves c LEFT JOIN cve_map m ON m.id = c.id "
                "ORDER BY c.kev DESC, (c.template IS NOT NULL) DESC, c.epss DESC NULLS LAST, c.cvss DESC NULLS LAST, c.id DESC"
            )
            pts: List[List[Any]] = []
            kev_n = 0
            chk_n = 0
            yr_min = 9999
            yr_max = 0
            for r in rows:
                cid = str(r["id"])
                yr = int(r["map_year"]) if r["map_year"] else 0
                if yr == 0 and len(cid) >= 8 and cid[:4].upper() == "CVE-":
                    try:
                        yr = int(cid[4:8])
                    except ValueError:
                        yr = 0
                if yr > 0:
                    if yr < yr_min:
                        yr_min = yr
                    if yr > yr_max:
                        yr_max = yr
                epss_val = round(float(r["epss"]), 5) if r["epss"] is not None else 0.0
                cvss_val = round(float(r["cvss"]), 1) if r["cvss"] is not None else None
                kev_flag = 1 if r["kev"] else 0
                chk_flag = 1 if r["has_check"] else 0
                if kev_flag:
                    kev_n += 1
                if chk_flag:
                    chk_n += 1
                sidx = sev_index(r["severity"])
                prod = " / ".join(p for p in (r["vendor"], r["product"]) if p)[:40]
                name = (r["name"] or cid).strip()
                name_short = (name[:70] + "...") if len(name) > 72 else name
                pts.append([cid, yr, epss_val, cvss_val, kev_flag, chk_flag, sidx, prod, name_short])

            base = {
                "total": len(pts),
                "kev_count": kev_n,
                "with_check_count": chk_n,
                "year_min": yr_min if yr_min < 9999 else 2000,
                "year_max": yr_max if yr_max > 0 else 2026,
                "fields": ["id", "year", "epss", "cvss", "kev", "has_check", "sev_idx", "product", "name_short"],
                "severities": list(SEVERITIES),
                "points": pts,
            }
            with self._graph_lock:
                self._cve_matrix_cache = (version, base)

        sliced = base["points"][:lim]
        return {
            "total": base["total"],
            "returned": len(sliced),
            "kev_count": base["kev_count"],
            "with_check_count": base["with_check_count"],
            "year_min": base["year_min"],
            "year_max": base["year_max"],
            "fields": base["fields"],
            "severities": base["severities"],
            "points": sliced,
        }

    def get_report(self, report_id: int) -> Optional[Dict[str, Any]]:
        """Return one report strictly offline from SQLite (zero remote requests)."""
        row = self.fetchone(
            """
            SELECT r.id, r.title, r.program, r.program_name, r.severity, r.weakness, r.weakness_guess,
                   r.cve_ids, r.bounty, r.votes, r.reporter, r.substate, r.asset_type, r.asset,
                   r.disclosed_at, r.submitted_at, r.summary, r.body, r.detail_at, r.detail_status,
                   r.cvss_score, r.cvss_vector, r.cwe_id, r.h1_weakness_id, r.bounty_amount,
                   r.has_bounty, r.original_report_id, r.visibility, r.activities_count,
                   r.attachments_count, r.raw_json_sha256, r.updated_at,
                   (SELECT logo_file FROM programs p WHERE p.name = COALESCE(r.program_name, r.program) LIMIT 1) AS logo
            FROM reports r WHERE r.id = ?
            """,
            (int(report_id),),
        )
        if not row:
            return None
        d = dict(row)
        d["tags"] = [
            r["tag"] for r in self.fetchall("SELECT tag FROM report_tags WHERE report_id = ?", (int(report_id),))
        ]
        d["bypasses_earlier"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT r.id, r.title, COALESCE(r.program_name, r.program) AS program, r.severity "
                "FROM report_refs x JOIN reports r ON r.id = x.ref_id WHERE x.report_id = ?",
                (int(report_id),),
            )
        ]
        d["later_bypassed_by"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT r.id, r.title, COALESCE(r.program_name, r.program) AS program, r.severity "
                "FROM report_refs x JOIN reports r ON r.id = x.report_id WHERE x.ref_id = ?",
                (int(report_id),),
            )
        ]
        d["duplicates"] = [
            dict(r)
            for r in self.fetchall(
                "SELECT id, title, severity, votes FROM reports WHERE original_report_id = ? ORDER BY votes DESC LIMIT 20",
                (int(report_id),),
            )
        ]
        if d.get("original_report_id"):
            orig = self.fetchone(
                "SELECT id, title, severity, bounty, votes FROM reports WHERE id = ?",
                (int(d["original_report_id"]),),
            )
            d["original_report"] = dict(orig) if orig else None
        else:
            d["original_report"] = None
        return d

    def related_reports(self, report: Dict[str, Any], limit: int = 6) -> List[Dict[str, Any]]:
        eff_weak = report.get("weakness") or report.get("weakness_guess") or None
        rows = self.fetchall(
            f"SELECT id, title, {PROGRAM_SQL} AS program, severity, bounty, votes "
            f"FROM reports WHERE {WEAK_SQL} IS ? AND id != ? ORDER BY votes DESC LIMIT ?",
            (eff_weak, int(report["id"]), limit),
        )
        return [dict(r) for r in rows]

    def quick_search(self, q: str, limit: int = 8) -> Dict[str, Any]:
        """Instant unified search across classes, programs, reports, CVEs, bypasses, payloads, custom docs."""
        text = (q or "").strip()[:100]
        if not text:
            return {
                "query": "",
                "classes": [],
                "programs": [],
                "reports": [],
                "cves": [],
                "defences": [],
                "payload_topics": [],
                "custom_docs": [],
            }
        low = text.lower()
        g = self.get_graph()
        classes = [
            {"id": c["id"], "name": c["name"], "count": c["count"]}
            for c in g["classes"]
            if low in c["id"].lower() or low in c["name"].lower()
        ][:limit]
        programs = [
            {"name": p["name"], "count": p["count"], "bounty": p["bounty"], "logo": p["logo"]}
            for p in g["topPrograms"]
            if low in p["name"].lower()
        ][:limit]
        rep_hits = self.list_reports(q=text, limit=limit)["rows"]
        cve_hits = cve_mod.find_cves(self, text, limit=limit)
        def_counts = self.defence_counts()
        defences = [
            {"id": d.id, "name": d.name, "about": d.about, "count": def_counts.get(d.id, 0)}
            for d in DEFENCES
            if low in d.id.lower() or low in d.name.lower() or low in d.about.lower()
        ][:limit]
        payload_topics = [
            t for t in self.technique_topics() if low in t["topic"].lower()
        ][:limit]
        from .custom_docs import search_custom_docs_fts

        docs = [
            {"slug": d["slug"], "title": d["title"], "program": d["program"], "vuln_class": d["vuln_class"]}
            for d in search_custom_docs_fts(self, text, limit=limit)
        ]
        return {
            "query": text,
            "classes": classes,
            "programs": programs,
            "reports": rep_hits,
            "cves": cve_hits,
            "defences": defences,
            "payload_topics": payload_topics,
            "custom_docs": docs,
        }

    def ingest_status(self) -> Dict[str, Any]:
        """Return comprehensive corpus, embedding, trainset, portable pack, and sync ledger status."""
        rep = dict(
            self.fetchone(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(body IS NOT NULL AND length(body) > 0), 0) AS with_body,
                       COALESCE(SUM(summary IS NOT NULL AND length(summary) > 0), 0) AS with_summary,
                       COALESCE(SUM(detail_at IS NULL), 0) AS pending_detail,
                       COALESCE(SUM(detail_status IN (404, 410)), 0) AS not_found_404_410,
                       COALESCE(SUM(cvss_score IS NOT NULL), 0) AS with_cvss,
                       COALESCE(SUM(raw_json_gz IS NOT NULL), 0) AS with_raw_json_gz,
                       COALESCE(SUM(original_report_id IS NOT NULL), 0) AS with_duplicate_parent
                FROM reports
                """
            )
        )
        sec = dict(
            self.fetchone(
                """
                SELECT COUNT(*) AS total,
                       COALESCE(SUM(origin = 'body'), 0) AS from_body,
                       COALESCE(SUM(origin = 'summary'), 0) AS from_summary
                FROM sections
                """
            )
        )
        tech_n = int(self.fetchone("SELECT COUNT(*) AS n FROM techniques")["n"])
        tech_topics = int(self.fetchone("SELECT COUNT(DISTINCT topic) AS n FROM techniques")["n"])
        tech_by_source = self.technique_sources()
        cve_s = cve_mod.cve_stats(self)
        custom_n = int(self.fetchone("SELECT COUNT(*) AS n FROM custom_docs")["n"])
        tags_n = int(self.fetchone("SELECT COUNT(*) AS n FROM report_tags")["n"])
        refs_n = int(self.fetchone("SELECT COUNT(*) AS n FROM report_refs")["n"])
        prog_assets = int(self.fetchone("SELECT COUNT(*) AS n FROM program_assets")["n"])
        prog_logos = int(self.fetchone("SELECT COUNT(*) AS n FROM programs WHERE logo_file IS NOT NULL")["n"])

        emb_meta = [dict(r) for r in self.fetchall("SELECT * FROM embedding_meta ORDER BY is_default DESC, created_at DESC")]
        emb_counts = {
            "reports": int(self.fetchone("SELECT COUNT(DISTINCT report_id) AS n FROM report_embeddings")["n"]),
            "sections": int(self.fetchone("SELECT COUNT(DISTINCT section_id) AS n FROM section_embeddings")["n"]),
            "techniques": int(self.fetchone("SELECT COUNT(DISTINCT technique_id) AS n FROM technique_embeddings")["n"]),
            "cves": int(self.fetchone("SELECT COUNT(DISTINCT cve_id) AS n FROM cve_embeddings")["n"]),
            "custom_docs": int(self.fetchone("SELECT COUNT(DISTINCT doc_id) AS n FROM custom_doc_embeddings")["n"]),
        }
        emb_coverage = {
            "reports_pct": round(100.0 * emb_counts["reports"] / rep["total"], 1) if rep["total"] else 0.0,
            "sections_pct": round(100.0 * emb_counts["sections"] / sec["total"], 1) if sec["total"] else 0.0,
            "techniques_pct": round(100.0 * emb_counts["techniques"] / tech_n, 1) if tech_n else 0.0,
            "cves_pct": round(100.0 * emb_counts["cves"] / cve_s["total"], 1) if cve_s["total"] else 0.0,
            "custom_docs_pct": round(100.0 * emb_counts["custom_docs"] / custom_n, 1) if custom_n else 0.0,
        }

        trainsets = [
            dict(r)
            for r in self.fetchall("SELECT * FROM trainset_builds ORDER BY id DESC LIMIT 5")
        ]
        for t in trainsets:
            try:
                t["counts"] = json.loads(t.get("counts_json") or "{}")
            except Exception:
                t["counts"] = {}

        packs = [
            dict(r)
            for r in self.fetchall("SELECT * FROM portable_packs ORDER BY id DESC LIMIT 5")
        ]
        for p in packs:
            try:
                p["stats"] = json.loads(p.get("stats_json") or "{}")
            except Exception:
                p["stats"] = {}

        runs = [
            dict(r)
            for r in self.fetchall("SELECT * FROM fetch_runs ORDER BY id DESC LIMIT 20")
        ]
        meta_rows = {r["k"]: r["v"] for r in self.fetchall("SELECT k, v FROM meta")}
        db_bytes = self.db_path.stat().st_size if self.db_path.exists() else 0

        return {
            "db_path": str(self.db_path),
            "db_bytes": db_bytes,
            "data_at": meta_rows.get("data_at"),
            "meta": meta_rows,
            "reports": rep,
            "sections": sec,
            "techniques": {"total": tech_n, "topics": tech_topics, "by_source": tech_by_source},
            "techniques_by_source": tech_by_source,
            "cves": cve_s,
            "bypasses": {"tag_links": tags_n, "ref_edges": refs_n},
            "programs": {"with_subdomains": prog_assets, "with_logos": prog_logos},
            "custom_docs": {"total": custom_n},
            "embeddings": {
                "models": emb_meta,
                "counts": emb_counts,
                "coverage": emb_coverage,
            },
            "trainset_builds": trainsets,
            "portable_packs": packs,
            "recent_fetch_runs": runs,
        }


_DEFAULT_DB: Optional[Database] = None
_DEFAULT_DB_LOCK = threading.Lock()


def get_db() -> Database:
    global _DEFAULT_DB
    if _DEFAULT_DB is None:
        with _DEFAULT_DB_LOCK:
            if _DEFAULT_DB is None:
                _DEFAULT_DB = Database(settings=get_settings())
    return _DEFAULT_DB


def set_db(database: Optional[Database]) -> None:
    global _DEFAULT_DB
    with _DEFAULT_DB_LOCK:
        _DEFAULT_DB = database
