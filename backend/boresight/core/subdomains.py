"""LRU-cached gzipped Chaos subdomain reader for program attack surfaces."""

from __future__ import annotations

import gzip
import json
import re
import threading
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from .db import Database

_HANDLE_RE = re.compile(r"^[\w-]+$")
KEEP_NAMES = 1_500_000


@dataclass
class Branch:
    name: str
    suffix: str
    count: int


@dataclass
class Surface:
    handle: str
    total: int
    roots: List[Tuple[str, int]]
    branches: List[Branch]
    updated: Optional[str]


class SubdomainStore:
    def __init__(self, db: "Database") -> None:
        self._db = db
        self._lock = threading.Lock()
        self._lists: "OrderedDict[str, List[str]]" = OrderedDict()

    def _subdomains_dir(self) -> Path:
        cand = self._db.db_path.parent / "subdomains"
        if cand.exists():
            return cand
        return self._db.settings.subdomains_dir or cand

    def file_of(self, handle: str) -> Path:
        return self._subdomains_dir() / f"{handle}.txt.gz"

    def surface_of(self, program_name: str) -> Optional[Surface]:
        if not program_name:
            return None
        row = self._db.fetchone(
            "SELECT a.handle, a.total, a.roots, a.branches, a.source_updated "
            "FROM program_assets a "
            "WHERE a.handle = (SELECT lower(program) FROM reports "
            "WHERE (program_name = ? OR lower(program) = lower(?)) AND program IS NOT NULL LIMIT 1)",
            (program_name, program_name),
        )
        if not row:
            return None
        handle = row["handle"]
        if not handle or not _HANDLE_RE.match(handle):
            return None
        if not self.file_of(handle).exists():
            return None
        roots: List[Tuple[str, int]] = []
        branches: List[Branch] = []
        try:
            roots = [(str(r[0]), int(r[1])) for r in json.loads(row["roots"] or "[]")]
            branches = [
                Branch(name=str(b[0]), suffix=str(b[1]), count=int(b[2]))
                for b in json.loads(row["branches"] or "[]")
            ]
        except Exception:
            pass
        return Surface(
            handle=handle,
            total=int(row["total"]),
            roots=roots,
            branches=branches,
            updated=row["source_updated"],
        )

    def packed(self, handle: str) -> bytes:
        if not _HANDLE_RE.match(handle):
            raise ValueError(f"Invalid handle: {handle!r}")
        return self.file_of(handle).read_bytes()

    def hosts(self, handle: str) -> List[str]:
        with self._lock:
            existing = self._lists.get(handle)
            if existing is not None:
                self._lists.move_to_end(handle)
                return existing
        raw = gzip.decompress(self.packed(handle)).decode("utf-8", errors="replace")
        loaded = [line for line in raw.split("\n") if line]
        with self._lock:
            self._lists[handle] = loaded
            self._lists.move_to_end(handle)
            held = sum(len(v) for v in self._lists.values())
            while held > KEEP_NAMES and len(self._lists) > 1:
                k, v = self._lists.popitem(last=False)
                held -= len(v)
        return loaded

    def pick(self, handle: str, suffix: str = "", q: str = "") -> List[str]:
        all_hosts = self.hosts(handle)
        s = (suffix or "").lower().strip()
        needle = (q or "").lower().strip()
        if not s and not needle:
            return all_hosts
        dot_s = "." + s if s else ""
        return [
            h
            for h in all_hosts
            if (not s or h == s or h.endswith(dot_s)) and (not needle or needle in h)
        ]


def surface_to_dict(s: Surface) -> Dict[str, Any]:
    return {
        "handle": s.handle,
        "total": s.total,
        "roots": [[r, n] for r, n in s.roots],
        "branches": [{"name": b.name, "suffix": b.suffix, "count": b.count} for b in s.branches],
        "updated": s.updated,
    }
