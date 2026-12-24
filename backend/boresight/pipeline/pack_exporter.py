"""360° Portable Knowledge Pack exporter, verifier & importer (`data/portable/`).

Exports a self-contained, zero-lock-in Boresight Knowledge Pack consumable by
Python, Node/TS (`node:sqlite`), C/ASMIE (`examples/19/local_rag.c`), Rust, Go,
WASM, DuckDB, FAISS, LanceDB, or HuggingFace Datasets:

  <pack_dir>/
  ├── manifest.json                   # SHA-256 of EVERY file, schema/model/row stats
  ├── boresight.db                    # Clean VACUUM'd SQLite (journal_mode=DELETE)
  ├── jsonl/
  │   ├── reports.jsonl.gz
  │   ├── sections.jsonl.gz
  │   ├── techniques.jsonl.gz
  │   ├── cves.jsonl.gz
  │   ├── bypasses.jsonl.gz
  │   └── custom_docs.jsonl.gz        # Only when --include-private is set
  └── vectors/
      ├── <scope>.i8.bin              # Contiguous row-major int8[N, dim]
      ├── <scope>.scales.f32.bin      # Contiguous float32[N] scales
      ├── <scope>.norms.f32.bin       # Contiguous float32[N] L2(q) norms
      ├── <scope>.ids.json            # Row index -> primary key mapping
      └── asmie_rag_v1.bin            # Single-file 64B-aligned binary (ARAG v1 + SHA-256)

`asmie_rag_v1.bin` binary layout (Little-Endian, 64B aligned for zero-copy mmap):
  [0..63]                   Header (64 B): `<4sHHIIIIQQQ16s`
                              magic="ARAG", version=1, header_size=64, dim, n_scopes,
                              flags (bit0=Int8+scale+norm, bit1=trailing SHA-256),
                              reserved=0, total_vectors, dir_offset=64, data_offset, model_tag[16]
  [64 .. 64+64*n_scopes)    Scope Directory (64 B each): `<16sQQQQQQ`
                              scope_name[16], count, ids_offset (int64/FNV64),
                              q_offset (64B-aligned int8[count,dim]),
                              scales_offset (64B-aligned f32[count]),
                              norms_offset (64B-aligned f32[count]), reserved=0
  [data_offset .. EOF-32)   64-byte aligned vector payloads per scope
  [EOF-32 .. EOF)           SHA-256 over [0..EOF-32)
"""

from __future__ import annotations

from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import tarfile
import tempfile
import time
import zipfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import numpy as np

ARAG_MAGIC = b"ARAG"
ARAG_VERSION = 1
ARAG_HEADER_SIZE = 64
ARAG_DIR_ENTRY_SIZE = 64
ARAG_FLAG_INT8_NORM = 1 << 0
ARAG_FLAG_HAS_SHA256 = 1 << 1
ARAG_HDR_STRUCT = struct.Struct("<4sHHIIIIQQQ16s")
ARAG_DIR_STRUCT = struct.Struct("<16sQQQQQQ")

assert ARAG_HDR_STRUCT.size == ARAG_HEADER_SIZE
assert ARAG_DIR_STRUCT.size == ARAG_DIR_ENTRY_SIZE

FTS_TABLES: Tuple[str, ...] = (
    "reports_fts",
    "sections_fts",
    "techniques_fts",
    "cves_fts",
    "cve_info_fts",
    "custom_docs_fts",
)

VECTOR_SCOPES_PUBLIC: Tuple[str, ...] = ("reports", "sections", "techniques", "cves")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def _align64(offset: int) -> int:
    rem = offset & 63
    return offset if rem == 0 else (offset + (64 - rem))


def _fnv1a_64(text: str) -> int:
    h = 0xCBF29CE484222325
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def _connect_rw(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA busy_timeout = 30000;")
    return conn


def _resolve_model_meta(conn: sqlite3.Connection, model_id: Optional[str]) -> Optional[Dict[str, Any]]:
    if model_id:
        row = conn.execute(
            "SELECT * FROM embedding_meta WHERE model_id = ?", (model_id,)
        ).fetchone()
    else:
        row = conn.execute(
            "SELECT * FROM embedding_meta ORDER BY is_default DESC, created_at DESC LIMIT 1"
        ).fetchone()
    return dict(row) if row else None


def _write_jsonl_gz(path: Path, rows: Sequence[Dict[str, Any]]) -> Tuple[int, int]:
    path.parent.mkdir(parents=True, exist_ok=True)
    # Deterministic mtime=0 gzip header for reproducible SHA-256 hashes;
    # escape Unicode line-break codepoints so str.splitlines() readers never split a JSONL record.
    with path.open("wb") as raw_f:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_f, compresslevel=6, mtime=0) as gz:
            for r in rows:
                line = (
                    json.dumps(r, ensure_ascii=False)
                    .replace("\u0085", "\\u0085")
                    .replace("\u2028", "\\u2028")
                    .replace("\u2029", "\\u2029")
                )
                gz.write((line + "\n").encode("utf-8"))
    return len(rows), path.stat().st_size


def _export_jsonl_files(
    conn: sqlite3.Connection,
    jsonl_dir: Path,
    exclude_private: bool,
) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}

    # reports.jsonl.gz (omit raw_json_gz binary blob; retain raw_json_sha256)
    rep_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, title, program, program_name, severity, weakness, weakness_guess,
                   cve_ids, bounty, bounty_amount, has_bounty, votes, reporter, substate,
                   asset_type, asset, disclosed_at, submitted_at, summary, body,
                   detail_at, detail_status, cvss_score, cvss_vector, cwe_id,
                   h1_weakness_id, original_report_id, visibility, activities_count,
                   attachments_count, raw_json_sha256, updated_at
            FROM reports ORDER BY id
            """
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "reports.jsonl.gz", rep_rows)
    out["jsonl/reports.jsonl.gz"] = {"records": n, "bytes": sz}

    sec_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, report_id, seq, origin, heading, text FROM sections ORDER BY report_id, seq"
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "sections.jsonl.gz", sec_rows)
    out["jsonl/sections.jsonl.gz"] = {"records": n, "bytes": sz}

    tech_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, source, topic, class_id, path, text, url FROM techniques ORDER BY id"
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "techniques.jsonl.gz", tech_rows)
    out["jsonl/techniques.jsonl.gz"] = {"records": n, "bytes": sz}

    cve_rows = [
        dict(r)
        for r in conn.execute(
            """
            SELECT id, name, severity, description, impact, remediation, vendor, product,
                   cpe, cvss, cwe, tags, verified, protocol, refs, template_path,
                   check_summary, kev, kev_added, kev_ransomware, kev_action, epss, epss_pct
            FROM cves ORDER BY kev DESC, COALESCE(epss, 0.0) DESC, id
            """
        )
    ]
    n, sz = _write_jsonl_gz(jsonl_dir / "cves.jsonl.gz", cve_rows)
    out["jsonl/cves.jsonl.gz"] = {"records": n, "bytes": sz}

    # bypasses.jsonl.gz (aggregated tags + refs per tagged/referencing report)
    tags_map: Dict[int, List[str]] = {}
    for r in conn.execute("SELECT report_id, tag FROM report_tags ORDER BY report_id, tag"):
        tags_map.setdefault(int(r["report_id"]), []).append(str(r["tag"]))
    refs_map: Dict[int, List[int]] = {}
    for r in conn.execute("SELECT report_id, ref_id FROM report_refs ORDER BY report_id, ref_id"):
        refs_map.setdefault(int(r["report_id"]), []).append(int(r["ref_id"]))
    bypass_ids = sorted(set(tags_map.keys()) | set(refs_map.keys()))
    bypass_rows: List[Dict[str, Any]] = []
    if bypass_ids:
        rep_meta = {
            int(r["id"]): dict(r)
            for r in conn.execute(
                "SELECT id, title, program, program_name, weakness, weakness_guess, severity, votes FROM reports"
            )
        }
        for rid in bypass_ids:
            rm = rep_meta.get(rid, {})
            bypass_rows.append(
                {
                    "report_id": rid,
                    "title": rm.get("title"),
                    "program": rm.get("program"),
                    "program_name": rm.get("program_name"),
                    "weakness": rm.get("weakness") or rm.get("weakness_guess"),
                    "severity": rm.get("severity"),
                    "votes": rm.get("votes", 0),
                    "tags": tags_map.get(rid, []),
                    "refs": refs_map.get(rid, []),
                }
            )
    n, sz = _write_jsonl_gz(jsonl_dir / "bypasses.jsonl.gz", bypass_rows)
    out["jsonl/bypasses.jsonl.gz"] = {"records": n, "bytes": sz}

    if not exclude_private:
        cd_rows = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, slug, title, program, vuln_class, severity, tags,
                       source_path, content, content_sha256, created_at, updated_at
                FROM custom_docs ORDER BY id
                """
            )
        ]
        if cd_rows:
            n, sz = _write_jsonl_gz(jsonl_dir / "custom_docs.jsonl.gz", cd_rows)
            out["jsonl/custom_docs.jsonl.gz"] = {"records": n, "bytes": sz}

    return out


def _export_vectors(
    conn: sqlite3.Connection,
    vectors_dir: Path,
    model_meta: Optional[Dict[str, Any]],
    exclude_private: bool,
) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, int]]:
    """Export raw Int8 binary matrices + single-file ASMIE `asmie_rag_v1.bin`."""
    vectors_dir.mkdir(parents=True, exist_ok=True)
    dim = int(model_meta["dim"]) if model_meta else 384
    model_id = str(model_meta["model_id"]) if model_meta else "none"

    scopes = list(VECTOR_SCOPES_PUBLIC)
    if not exclude_private:
        cd_cnt = conn.execute("SELECT COUNT(*) FROM custom_doc_embeddings").fetchone()[0]
        if cd_cnt > 0:
            scopes.append("custom_docs")

    scope_sql = {
        "reports": ("SELECT report_id AS pk, vector, scale, norm FROM report_embeddings WHERE model_id = ? ORDER BY report_id", True),
        "sections": ("SELECT section_id AS pk, vector, scale, norm FROM section_embeddings WHERE model_id = ? ORDER BY section_id", True),
        "techniques": ("SELECT technique_id AS pk, vector, scale, norm FROM technique_embeddings WHERE model_id = ? ORDER BY technique_id", True),
        "cves": ("SELECT cve_id AS pk, vector, scale, norm FROM cve_embeddings WHERE model_id = ? ORDER BY cve_id", False),
        "custom_docs": ("SELECT doc_id AS pk, vector, scale, norm FROM custom_doc_embeddings WHERE model_id = ? ORDER BY doc_id", True),
    }

    vec_counts: Dict[str, int] = {}
    arag_blobs: List[Tuple[str, int, bytes, bytes, bytes, bytes]] = []

    for scope in scopes:
        sql, is_int_pk = scope_sql[scope]
        rows = conn.execute(sql, (model_id,)).fetchall() if model_meta else []
        ids: List[Any] = []
        q_chunks: List[bytes] = []
        scales_list: List[float] = []
        norms_list: List[float] = []
        id_u64s: List[int] = []

        for r in rows:
            blob = bytes(r["vector"])
            if len(blob) != dim:
                raise ValueError(
                    f"Corrupt vector length in {scope}_embeddings: expected {dim}, got {len(blob)}"
                )
            pk = int(r["pk"]) if is_int_pk else str(r["pk"])
            ids.append(pk)
            id_u64s.append(int(pk) & 0xFFFFFFFFFFFFFFFF if is_int_pk else _fnv1a_64(str(pk)))
            q_chunks.append(blob)
            scales_list.append(float(r["scale"]))
            norms_list.append(float(r["norm"]))

        q_bytes = b"".join(q_chunks)
        scales_bytes = np.asarray(scales_list, dtype="<f4").tobytes()
        norms_bytes = np.asarray(norms_list, dtype="<f4").tobytes()
        ids_u64_bytes = np.asarray(id_u64s, dtype="<u8").tobytes()

        (vectors_dir / f"{scope}.i8.bin").write_bytes(q_bytes)
        (vectors_dir / f"{scope}.scales.f32.bin").write_bytes(scales_bytes)
        (vectors_dir / f"{scope}.norms.f32.bin").write_bytes(norms_bytes)
        ids_payload = {
            "scope": scope,
            "model_id": model_id,
            "dim": dim,
            "dtype": "int8",
            "count": len(ids),
            "ids": ids,
        }
        (vectors_dir / f"{scope}.ids.json").write_text(
            json.dumps(ids_payload, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        vec_counts[scope] = len(ids)
        arag_blobs.append((scope, len(ids), ids_u64_bytes, q_bytes, scales_bytes, norms_bytes))

    # Assemble single-file 64B-aligned `vectors/asmie_rag_v1.bin`
    n_scopes = len(arag_blobs)
    dir_offset = ARAG_HEADER_SIZE
    data_offset = _align64(dir_offset + n_scopes * ARAG_DIR_ENTRY_SIZE)
    cursor = data_offset

    dir_entries: List[bytes] = []
    payload_buf = bytearray()
    total_vectors = 0

    for scope, cnt, ids_b, q_b, sc_b, nm_b in arag_blobs:
        total_vectors += cnt

        def _append_aligned(chunk: bytes) -> int:
            nonlocal cursor
            aligned = _align64(cursor)
            if aligned > cursor:
                payload_buf.extend(b"\x00" * (aligned - cursor))
                cursor = aligned
            off = cursor
            payload_buf.extend(chunk)
            cursor += len(chunk)
            return off

        ids_off = _append_aligned(ids_b)
        q_off = _append_aligned(q_b)
        sc_off = _append_aligned(sc_b)
        nm_off = _append_aligned(nm_b)

        sname = scope.encode("ascii")[:15].ljust(16, b"\x00")
        dir_entries.append(ARAG_DIR_STRUCT.pack(sname, cnt, ids_off, q_off, sc_off, nm_off, 0))

    mtag = model_id.encode("ascii", errors="ignore")[:15].ljust(16, b"\x00")
    hdr = ARAG_HDR_STRUCT.pack(
        ARAG_MAGIC,
        ARAG_VERSION,
        ARAG_HEADER_SIZE,
        dim,
        n_scopes,
        ARAG_FLAG_INT8_NORM | ARAG_FLAG_HAS_SHA256,
        0,
        total_vectors,
        dir_offset,
        data_offset,
        mtag,
    )

    body = bytearray(hdr)
    for de in dir_entries:
        body.extend(de)
    if len(body) < data_offset:
        body.extend(b"\x00" * (data_offset - len(body)))
    body.extend(payload_buf)
    trailer_sha = hashlib.sha256(body).digest()
    body.extend(trailer_sha)

    arag_path = vectors_dir / "asmie_rag_v1.bin"
    arag_path.write_bytes(body)

    vec_meta: Dict[str, Dict[str, Any]] = {}
    for scope in scopes:
        vec_meta[scope] = {
            "count": vec_counts[scope],
            "dim": dim,
            "i8_file": f"vectors/{scope}.i8.bin",
            "scales_file": f"vectors/{scope}.scales.f32.bin",
            "norms_file": f"vectors/{scope}.norms.f32.bin",
            "ids_file": f"vectors/{scope}.ids.json",
        }
    return vec_meta, vec_counts


def _run_fts_integrity_checks(conn: sqlite3.Connection) -> Dict[str, str]:
    results: Dict[str, str] = {}
    for fts in FTS_TABLES:
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (fts,)
        ).fetchone()
        if exists:
            conn.execute(f"INSERT INTO {fts}({fts}) VALUES ('integrity-check')")
            results[fts] = "ok"
    return results


def export_pack(
    db_path: Path | str,
    out_dir: Path | str,
    *,
    exclude_private: bool = True,
    model_id: Optional[str] = None,
    pack_id: Optional[str] = None,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Export a 360° self-contained Portable Knowledge Pack with SHA-256 manifest."""
    t0 = time.perf_counter()
    db_p = Path(db_path).resolve()
    if not db_p.is_file():
        raise FileNotFoundError(f"SQLite DB not found: {db_p}")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    eff_pack_id = pack_id or f"boresight-pack-{stamp}"
    out_root = Path(out_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    # If caller passed `data/portable`, place pack in `data/portable/<pack_id>`;
    # if caller passed an explicit leaf name (like `/tmp/my-pack`), write directly there.
    if out_root.name == "portable":
        pack_dir = out_root / eff_pack_id
    else:
        pack_dir = out_root

    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    pack_dir.mkdir(parents=True, exist_ok=True)
    jsonl_dir = pack_dir / "jsonl"
    vectors_dir = pack_dir / "vectors"

    exported_db = pack_dir / "boresight.db"

    # 1. Online backup snapshot from live WAL DB (safe while h1-fetcher writes!)
    src_conn = _connect_rw(db_p)
    try:
        dst_conn = sqlite3.connect(str(exported_db), timeout=30.0)
        try:
            src_conn.backup(dst_conn, pages=256, sleep=0.01)
        finally:
            dst_conn.close()

        # 2. Clean up exported snapshot: optionally strip private tables, DELETE journal + VACUUM
        clean_conn = sqlite3.connect(str(exported_db), timeout=30.0, isolation_level=None)
        clean_conn.row_factory = sqlite3.Row
        try:
            clean_conn.execute("PRAGMA foreign_keys = ON;")
            if exclude_private:
                clean_conn.execute("BEGIN;")
                try:
                    clean_conn.execute("DELETE FROM custom_doc_embeddings;")
                    clean_conn.execute("DELETE FROM custom_docs;")
                    clean_conn.execute("DELETE FROM tool_receipts;")
                    clean_conn.execute("DELETE FROM agent_messages;")
                    clean_conn.execute("DELETE FROM agent_memory;")
                    clean_conn.execute("DELETE FROM agent_sessions;")
                    clean_conn.execute("INSERT INTO custom_docs_fts(custom_docs_fts) VALUES ('rebuild');")
                    clean_conn.execute("COMMIT;")
                except Exception:
                    clean_conn.execute("ROLLBACK;")
                    raise

            # Verify exported DB integrity BEFORE finalizing DELETE + VACUUM
            ic = clean_conn.execute("PRAGMA integrity_check;").fetchone()[0]
            if ic != "ok":
                raise RuntimeError(f"Exported DB integrity_check failed: {ic}")
            fk = clean_conn.execute("PRAGMA foreign_key_check;").fetchall()
            if fk:
                raise RuntimeError(f"Exported DB foreign_key_check failed ({len(fk)} violations)")
            _run_fts_integrity_checks(clean_conn)

            clean_conn.execute("PRAGMA journal_mode = DELETE;")
            clean_conn.execute("VACUUM;")
            clean_conn.execute("ANALYZE;")

            # Collect table counts & embedder metadata from the clean snapshot
            model_meta = _resolve_model_meta(clean_conn, model_id)
            meta_row = clean_conn.execute("SELECT v FROM meta WHERE k = 'data_at'").fetchone()
            db_data_at = meta_row["v"] if meta_row else _utc_now()

            table_counts: Dict[str, int] = {}
            for tbl in (
                "reports",
                "programs",
                "program_assets",
                "sections",
                "report_tags",
                "report_refs",
                "techniques",
                "cves",
                "cve_info",
                "cve_map",
                "custom_docs",
                "report_embeddings",
                "section_embeddings",
                "technique_embeddings",
                "cve_embeddings",
                "custom_doc_embeddings",
            ):
                table_counts[tbl] = int(clean_conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])

            techniques_by_source: Dict[str, int] = {
                str(r[0]): int(r[1])
                for r in clean_conn.execute(
                    "SELECT source, COUNT(*) FROM techniques GROUP BY source ORDER BY COUNT(*) DESC, source"
                )
            }

            # 3. Export JSONL.gz + raw Int8 matrices + ASMIE examples/19 `asmie_rag_v1.bin`
            if progress_cb:
                progress_cb(f"[pack] Exporting JSONL.gz & Int8 binary vector matrices -> {pack_dir}")
            jsonl_info = _export_jsonl_files(clean_conn, jsonl_dir, exclude_private=exclude_private)
            vec_meta, vec_counts = _export_vectors(
                clean_conn, vectors_dir, model_meta, exclude_private=exclude_private
            )
        finally:
            clean_conn.close()

        # Ensure zero WAL/SHM sidecars remain next to boresight.db
        for sidecar in (Path(f"{exported_db}-wal"), Path(f"{exported_db}-shm")):
            if sidecar.exists():
                sidecar.unlink()

        # 4. Compute SHA-256 of EVERY single file inside pack_dir
        files_manifest: Dict[str, Dict[str, Any]] = {}
        for fpath in sorted(pack_dir.rglob("*")):
            if not fpath.is_file() or fpath.name == "manifest.json":
                continue
            rel = fpath.relative_to(pack_dir).as_posix()
            entry: Dict[str, Any] = {
                "sha256": _sha256_file(fpath),
                "bytes": fpath.stat().st_size,
            }
            if rel in jsonl_info:
                entry["records"] = jsonl_info[rel]["records"]
            files_manifest[rel] = entry

        db_sha256 = files_manifest["boresight.db"]["sha256"]
        total_pack_bytes = sum(v["bytes"] for v in files_manifest.values())

        manifest: Dict[str, Any] = {
            "schema": "boresight-portable-pack-v1",
            "format_version": "1.0",
            "pack_id": eff_pack_id,
            "created_at": _utc_now(),
            "db_data_at": db_data_at,
            "exclude_private": bool(exclude_private),
            "embedder": model_meta,
            "table_counts": table_counts,
            "techniques_by_source": techniques_by_source,
            "vector_scopes": vec_meta,
            "vector_counts": vec_counts,
            "asmie_rag_v1": {
                "file": "vectors/asmie_rag_v1.bin",
                "magic": "ARAG",
                "version": ARAG_VERSION,
                "header_bytes": ARAG_HEADER_SIZE,
                "dir_entry_bytes": ARAG_DIR_ENTRY_SIZE,
                "alignment_bytes": 64,
                "quantization": "symmetric_int8_with_f32_scale_and_norm_q (ASMIE examples/19 compatible)",
                "has_trailing_sha256": True,
            },
            "total_bytes": total_pack_bytes,
            "elapsed_sec": round(time.perf_counter() - t0, 3),
            "files": files_manifest,
        }

        manifest_path = pack_dir / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
        manifest_sha256 = _sha256_file(manifest_path)

        # Update `data/portable/latest` symlink when writing inside `data/portable/`
        if out_root.name == "portable":
            latest_link = out_root / "latest"
            if latest_link.is_symlink() or latest_link.exists():
                latest_link.unlink()
            latest_link.symlink_to(pack_dir.name)

        # 5. Record provenance row in source DB's `portable_packs` table
        stats_payload = {
            "table_counts": table_counts,
            "vector_counts": vec_counts,
            "total_bytes": total_pack_bytes,
            "exclude_private": bool(exclude_private),
        }
        with src_conn:
            src_conn.execute(
                """
                INSERT INTO portable_packs (
                    pack_id, format_version, output_dir, db_sha256, manifest_sha256, stats_json
                ) VALUES (?, '1.0', ?, ?, ?, ?)
                ON CONFLICT(pack_id) DO UPDATE SET
                    output_dir = excluded.output_dir,
                    db_sha256 = excluded.db_sha256,
                    manifest_sha256 = excluded.manifest_sha256,
                    stats_json = excluded.stats_json
                """,
                (
                    eff_pack_id,
                    str(pack_dir),
                    db_sha256,
                    manifest_sha256,
                    json.dumps(stats_payload, sort_keys=True),
                ),
            )

        manifest["pack_dir"] = str(pack_dir)
        manifest["db_sha256"] = db_sha256
        manifest["manifest_sha256"] = manifest_sha256
        return manifest
    finally:
        src_conn.close()


def _verify_arag_binary(arag_path: Path, expected_counts: Dict[str, int], expected_dim: int) -> Dict[str, Any]:
    raw = arag_path.read_bytes()
    if len(raw) < ARAG_HEADER_SIZE + 32:
        raise ValueError(f"asmie_rag_v1.bin truncated ({len(raw)} B)")

    magic, ver, hdr_sz, dim, n_scopes, flags, _res, total_vecs, dir_off, data_off, mtag = (
        ARAG_HDR_STRUCT.unpack_from(raw, 0)
    )
    if magic != ARAG_MAGIC or ver != ARAG_VERSION or hdr_sz != ARAG_HEADER_SIZE:
        raise ValueError(f"Invalid ARAG header: magic={magic!r} ver={ver} hdr_sz={hdr_sz}")
    if dim != expected_dim:
        raise ValueError(f"ARAG dim mismatch: {dim} != {expected_dim}")
    if (flags & ARAG_FLAG_HAS_SHA256) != 0:
        got_sha = raw[-32:]
        calc_sha = hashlib.sha256(raw[:-32]).digest()
        if got_sha != calc_sha:
            raise ValueError("ARAG trailing SHA-256 mismatch!")

    scopes_found: Dict[str, int] = {}
    sum_cnt = 0
    end_payload = len(raw) - (32 if (flags & ARAG_FLAG_HAS_SHA256) else 0)
    for i in range(n_scopes):
        off = dir_off + i * ARAG_DIR_ENTRY_SIZE
        sname_b, cnt, ids_off, q_off, sc_off, nm_off, _ = ARAG_DIR_STRUCT.unpack_from(raw, off)
        sname = sname_b.split(b"\x00", 1)[0].decode("ascii")
        for ptr_name, ptr, length in (
            ("ids", ids_off, cnt * 8),
            ("q", q_off, cnt * dim),
            ("scales", sc_off, cnt * 4),
            ("norms", nm_off, cnt * 4),
        ):
            if (ptr & 63) != 0:
                raise ValueError(f"ARAG {sname}.{ptr_name} offset {ptr} not 64B aligned")
            if ptr < data_off or ptr + length > end_payload:
                raise ValueError(f"ARAG {sname}.{ptr_name} span [{ptr}, {ptr+length}) out of bounds")
        scopes_found[sname] = cnt
        sum_cnt += cnt

    if sum_cnt != total_vecs:
        raise ValueError(f"ARAG total_vectors mismatch: header={total_vecs} sum={sum_cnt}")
    for sname, exp_c in expected_counts.items():
        if scopes_found.get(sname) != exp_c:
            raise ValueError(f"ARAG scope {sname} count mismatch: {scopes_found.get(sname)} != {exp_c}")

    return {
        "valid": True,
        "dim": dim,
        "total_vectors": total_vecs,
        "scopes": scopes_found,
        "model_tag": mtag.split(b"\x00", 1)[0].decode("ascii", errors="replace"),
    }


def verify_pack(pack_dir: Path | str) -> Dict[str, Any]:
    """Cryptographically and structurally verify a Portable Knowledge Pack."""
    pdir = Path(pack_dir).resolve()
    manifest_path = pdir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"manifest.json not found in {pdir}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    files_spec: Dict[str, Dict[str, Any]] = manifest.get("files") or {}
    if not files_spec:
        raise ValueError("manifest.json contains no file entries")

    # 1. Verify EVERY listed file exists, size matches, SHA-256 matches
    errors: List[str] = []
    verified_files = 0
    for rel, info in files_spec.items():
        fpath = pdir / rel
        if not fpath.is_file():
            errors.append(f"Missing file: {rel}")
            continue
        actual_bytes = fpath.stat().st_size
        if actual_bytes != int(info["bytes"]):
            errors.append(f"Size mismatch for {rel}: expected {info['bytes']}, got {actual_bytes}")
            continue
        actual_sha = _sha256_file(fpath)
        if actual_sha != info["sha256"]:
            errors.append(f"SHA-256 mismatch for {rel}: expected {info['sha256']}, got {actual_sha}")
            continue
        verified_files += 1

    # 2. Verify SQLite integrity + FK check + all 6 FTS5 integrity checks
    # Copy DB to a temp file for FTS5 integrity-check so we NEVER mutate exported boresight.db mtime/hash
    db_file = pdir / "boresight.db"
    db_checks: Dict[str, Any] = {}
    if db_file.is_file():
        ro_conn = sqlite3.connect(f"file:{db_file}?mode=ro", uri=True)
        try:
            ic = ro_conn.execute("PRAGMA integrity_check;").fetchone()[0]
            fk = ro_conn.execute("PRAGMA foreign_key_check;").fetchall()
            jm = ro_conn.execute("PRAGMA journal_mode;").fetchone()[0]
            db_checks["integrity_check"] = ic
            db_checks["foreign_key_violations"] = len(fk)
            db_checks["journal_mode"] = jm
            if ic != "ok":
                errors.append(f"PRAGMA integrity_check failed: {ic}")
            if fk:
                errors.append(f"PRAGMA foreign_key_check found {len(fk)} violations")
        finally:
            ro_conn.close()

        with tempfile.TemporaryDirectory(prefix="boresight_verify_") as td:
            tmp_db = Path(td) / "check.db"
            shutil.copy2(db_file, tmp_db)
            rw_tmp = sqlite3.connect(str(tmp_db))
            try:
                db_checks["fts5"] = _run_fts_integrity_checks(rw_tmp)
            except Exception as exc:
                errors.append(f"FTS5 integrity-check failed: {exc}")
            finally:
                rw_tmp.close()
    else:
        errors.append("Missing boresight.db")

    # 3. Verify raw Int8 vector matrices match ids.json & dim
    vec_scopes: Dict[str, Dict[str, Any]] = manifest.get("vector_scopes") or {}
    expected_counts: Dict[str, int] = {}
    expected_dim = int((manifest.get("embedder") or {}).get("dim", 384))
    for scope, vinfo in vec_scopes.items():
        dim = int(vinfo["dim"])
        expected_dim = dim
        ids_obj = json.loads((pdir / vinfo["ids_file"]).read_text(encoding="utf-8"))
        cnt = len(ids_obj["ids"])
        expected_counts[scope] = cnt
        if cnt != int(vinfo["count"]) or cnt != int(ids_obj["count"]):
            errors.append(f"Vector ID count mismatch in {scope}: ids={cnt}, manifest={vinfo['count']}")
        i8_sz = (pdir / vinfo["i8_file"]).stat().st_size
        sc_sz = (pdir / vinfo["scales_file"]).stat().st_size
        nm_sz = (pdir / vinfo["norms_file"]).stat().st_size
        if i8_sz != cnt * dim:
            errors.append(f"{scope}.i8.bin size {i8_sz} != {cnt} * {dim}")
        if sc_sz != cnt * 4:
            errors.append(f"{scope}.scales.f32.bin size {sc_sz} != {cnt} * 4")
        if nm_sz != cnt * 4:
            errors.append(f"{scope}.norms.f32.bin size {nm_sz} != {cnt} * 4")

    # 4. Verify single-file ASMIE `vectors/asmie_rag_v1.bin`
    arag_check: Dict[str, Any] = {}
    arag_path = pdir / "vectors" / "asmie_rag_v1.bin"
    if arag_path.is_file():
        try:
            arag_check = _verify_arag_binary(arag_path, expected_counts, expected_dim)
        except Exception as exc:
            errors.append(f"asmie_rag_v1.bin verification failed: {exc}")
    else:
        errors.append("Missing vectors/asmie_rag_v1.bin")

    result = {
        "pack_dir": str(pdir),
        "pack_id": manifest.get("pack_id"),
        "passed": len(errors) == 0,
        "verified_files": verified_files,
        "total_manifest_files": len(files_spec),
        "db_checks": db_checks,
        "vector_counts": expected_counts,
        "asmie_rag_v1": arag_check,
        "errors": errors,
    }
    return result


MAX_IMPORT_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB safety cap on uncompressed pack extraction


def _is_within_dir(base_dir: Path, target: Path) -> bool:
    try:
        target.resolve().relative_to(base_dir.resolve())
        return True
    except ValueError:
        return False


def _validate_archive_member_name(name: str) -> Path:
    if not name or "\x00" in name:
        raise ValueError(f"Unsafe archive entry name: {name!r}")
    norm = name.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise ValueError(f"Absolute path forbidden in pack archive: {name!r}")
    parts = [p for p in norm.split("/") if p not in ("", ".")]
    if any(p == ".." for p in parts):
        raise ValueError(f"Path traversal ('..') forbidden in pack archive: {name!r}")
    return Path(*parts) if parts else Path(".")


def _extract_pack_archive(archive_path: Path, dest_dir: Path) -> Path:
    """Safely extract a `.tar.gz`/`.tgz` or `.zip` Portable Pack with strict zip-slip/tar-slip guards."""
    dest_resolved = dest_dir.resolve()
    name_low = archive_path.name.lower()
    total_extracted = 0

    if name_low.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                # Reject symlinks stored in zip unix external_attr (0o120000)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    raise ValueError(f"Symlinks are forbidden in pack archive: {info.filename!r}")
                rel = _validate_archive_member_name(info.filename)
                if rel == Path("."):
                    continue
                target = (dest_resolved / rel).resolve()
                if not _is_within_dir(dest_resolved, target):
                    raise ValueError(f"Zip-slip target escapes extraction root: {info.filename!r}")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                total_extracted += int(info.file_size)
                if total_extracted > MAX_IMPORT_ARCHIVE_BYTES:
                    raise ValueError("Pack archive exceeds maximum uncompressed size limit.")
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src_f, target.open("wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f, length=1024 * 1024)
    elif name_low.endswith((".tar.gz", ".tgz", ".tar")):
        with tarfile.open(archive_path, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(f"Links/special files are forbidden in pack archive: {member.name!r}")
                rel = _validate_archive_member_name(member.name)
                if rel == Path("."):
                    continue
                target = (dest_resolved / rel).resolve()
                if not _is_within_dir(dest_resolved, target):
                    raise ValueError(f"Tar-slip target escapes extraction root: {member.name!r}")
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                total_extracted += int(member.size)
                if total_extracted > MAX_IMPORT_ARCHIVE_BYTES:
                    raise ValueError("Pack archive exceeds maximum uncompressed size limit.")
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(member)
                if extracted is None:
                    continue
                with extracted, target.open("wb") as dst_f:
                    shutil.copyfileobj(extracted, dst_f, length=1024 * 1024)
    else:
        raise ValueError(f"Unsupported pack archive format: {archive_path.name}")

    if (dest_resolved / "manifest.json").is_file():
        return dest_resolved
    subdirs = [p for p in dest_resolved.iterdir() if p.is_dir() and (p / "manifest.json").is_file()]
    if len(subdirs) == 1:
        return subdirs[0]
    raise FileNotFoundError(f"Extracted archive {archive_path.name} does not contain a valid manifest.json")


def import_pack(
    pack_dir: Path | str,
    target_db_path: Path | str,
    *,
    overwrite: bool = False,
) -> Dict[str, Any]:
    """Verify a Portable Knowledge Pack directory or `.tar.gz`/`.tgz`/`.zip` archive and restore `boresight.db` atomically."""
    src_path = Path(pack_dir).expanduser().resolve()
    if src_path.is_file():
        with tempfile.TemporaryDirectory(prefix="boresight_import_") as td:
            extracted_dir = _extract_pack_archive(src_path, Path(td))
            res = import_pack(extracted_dir, target_db_path, overwrite=overwrite)
            res["source_archive"] = str(src_path)
            return res

    ver = verify_pack(src_path)
    if not ver["passed"]:
        raise RuntimeError(f"Refusing to import invalid pack: {ver['errors']}")

    src_db = src_path / "boresight.db"
    dst_db = Path(target_db_path).resolve()
    if dst_db.exists() and not overwrite:
        raise FileExistsError(f"Target DB already exists (pass overwrite=True): {dst_db}")

    dst_db.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst_db.parent / f".{dst_db.name}.import.{os.getpid()}.tmp"
    shutil.copy2(src_db, tmp_dst)

    # Switch restored DB into WAL runtime mode and verify integrity
    conn = sqlite3.connect(str(tmp_dst), timeout=30.0)
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        ic = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        if ic != "ok":
            raise RuntimeError(f"Restored DB failed integrity_check: {ic}")
    finally:
        conn.close()

    # Clean up stale WAL/SHM on overwrite before atomic replace
    if dst_db.exists():
        for sc in (Path(f"{dst_db}-wal"), Path(f"{dst_db}-shm")):
            if sc.exists():
                sc.unlink()
    os.replace(tmp_dst, dst_db)
    # Remove any WAL/SHM created on tmp path
    for sc in (Path(f"{tmp_dst}-wal"), Path(f"{tmp_dst}-shm")):
        if sc.exists():
            sc.unlink()

    return {
        "imported": True,
        "pack_id": ver["pack_id"],
        "target_db": str(dst_db),
        "verified_files": ver["verified_files"],
        "vector_counts": ver["vector_counts"],
    }
