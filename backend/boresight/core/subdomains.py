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
MAX_COMPRESSED_BYTES = 32 * 1024 * 1024      # 32 MiB compressed archive guard
MAX_DECOMPRESSED_BYTES = 128 * 1024 * 1024   # 128 MiB streaming decompression cap (anti-gzip-bomb)
MAX_LINE_BYTES = 8192
_STREAM_CHUNK_BYTES = 65536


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
    def __init__(
        self,
        db: "Database",
        *,
        max_compressed_bytes: int = MAX_COMPRESSED_BYTES,
        max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES,
        max_hosts: int = KEEP_NAMES,
    ) -> None:
        self._db = db
        self._lock = threading.Lock()
        self._lists: "OrderedDict[str, List[str]]" = OrderedDict()
        self._max_compressed_bytes = max(1024, int(max_compressed_bytes))
        self._max_decompressed_bytes = max(1024, int(max_decompressed_bytes))
        self._max_hosts = max(1, int(max_hosts))

    def _subdomains_dir(self) -> Path:
        cand = self._db.db_path.parent / "subdomains"
        if cand.exists():
            return cand
        return self._db.settings.subdomains_dir or cand

    def file_of(self, handle: str) -> Path:
        if not _HANDLE_RE.match(handle or ""):
            raise ValueError(f"Invalid handle: {handle!r}")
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
        path = self.file_of(handle)
        st = path.stat()
        if st.st_size > self._max_compressed_bytes:
            raise ValueError(
                f"Compressed subdomain archive for {handle!r} exceeds limit of {self._max_compressed_bytes} bytes"
            )
        return path.read_bytes()

    def hosts(self, handle: str) -> List[str]:
        if not _HANDLE_RE.match(handle or ""):
            raise ValueError(f"Invalid handle: {handle!r}")
        with self._lock:
            existing = self._lists.get(handle)
            if existing is not None:
                self._lists.move_to_end(handle)
                return existing

        path = self.file_of(handle)
        st = path.stat()
        if st.st_size > self._max_compressed_bytes:
            raise ValueError(
                f"Compressed subdomain archive for {handle!r} exceeds limit of {self._max_compressed_bytes} bytes"
            )

        loaded: List[str] = []
        total_bytes = 0
        carry = b""
        with gzip.open(path, mode="rb") as gz:
            while True:
                chunk = gz.read(_STREAM_CHUNK_BYTES)
                if not chunk:
                    break
                total_bytes += len(chunk)
                if total_bytes > self._max_decompressed_bytes:
                    raise ValueError(
                        f"Decompressed subdomain list for {handle!r} exceeds cap of {self._max_decompressed_bytes} bytes"
                    )
                data = carry + chunk
                parts = data.split(b"\n")
                carry = parts.pop()
                if len(carry) > MAX_LINE_BYTES:
                    raise ValueError(
                        f"Subdomain line length exceeds {MAX_LINE_BYTES} bytes in {handle!r}"
                    )
                for raw_line in parts:
                    line = raw_line.rstrip(b"\r").decode("utf-8", errors="replace")
                    if line:
                        loaded.append(line)
                        if len(loaded) > self._max_hosts:
                            raise ValueError(
                                f"Subdomain host count exceeds cap of {self._max_hosts} in {handle!r}"
                            )
        if carry:
            line = carry.rstrip(b"\r").decode("utf-8", errors="replace")
            if line:
                loaded.append(line)
                if len(loaded) > self._max_hosts:
                    raise ValueError(
                        f"Subdomain host count exceeds cap of {self._max_hosts} in {handle!r}"
                    )

        with self._lock:
            self._lists[handle] = loaded
            self._lists.move_to_end(handle)
            held = sum(len(v) for v in self._lists.values())
            while held > KEEP_NAMES and len(self._lists) > 1:
                _k, v = self._lists.popitem(last=False)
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
