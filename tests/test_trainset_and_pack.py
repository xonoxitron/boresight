"""Independent audit of 5-track ML Trainsets (`data/trainset/`) and 360° Portable Pack (`data/portable/latest`)."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import struct
import subprocess
from pathlib import Path
from typing import Dict, Set

import numpy as np
import pytest

from conftest import PORTABLE_LATEST, REPO_ROOT, TRAINSET_DIR, VENV_CLI, VENV_PYTHON


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def test_trainset_manifest_sha256_and_all_jsonl_lines() -> None:
    manifest_path = TRAINSET_DIR / "manifest.json"
    assert manifest_path.exists(), "data/trainset/manifest.json missing"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    # Verify every file checksum recorded in manifest.json
    files = manifest.get("files") or {}
    assert len(files) >= 15, f"Expected >= 15 files in trainset manifest, got {len(files)}"
    for rel, entry in files.items():
        fpath = TRAINSET_DIR / rel
        assert fpath.exists(), f"Manifest file missing: {fpath}"
        expected_sha = entry["sha256"] if isinstance(entry, dict) else entry
        actual_sha = _sha256_file(fpath)
        assert actual_sha == expected_sha, f"SHA-256 mismatch for {rel}: {actual_sha} != {expected_sha}"

    # Verify all 5 tracks x 3 splits exist and every line is valid JSON with expected fields
    tracks = ("sft_chat", "tool_use_sft", "embedding_triplets", "cpt_corpus", "dpo_pairs")
    splits = ("train", "val", "test")
    total_lines = 0

    for track in tracks:
        for sp in splits:
            p = TRAINSET_DIR / f"{track}_{sp}.jsonl"
            assert p.exists(), f"Missing trainset split: {p}"
            lines = p.read_text(encoding="utf-8").splitlines()
            assert len(lines) > 0, f"Empty trainset split: {p}"
            for lineno, raw in enumerate(lines, 1):
                rec = json.loads(raw)
                total_lines += 1
                if track == "sft_chat":
                    msgs = rec["messages"]
                    assert isinstance(msgs, list) and len(msgs) >= 2
                    roles = [m["role"] for m in msgs]
                    assert "user" in roles and "assistant" in roles
                    assert all(isinstance(m.get("content"), str) and m["content"].strip() for m in msgs)
                elif track == "tool_use_sft":
                    msgs = rec["messages"]
                    roles = [m["role"] for m in msgs]
                    assert "user" in roles and "tool" in roles and "assistant" in roles
                    # Verify assistant tool-call turns parse as valid JSON objects
                    tool_call_turns = [m for m in msgs if m["role"] == "assistant" and m["content"].lstrip().startswith("{")]
                    assert tool_call_turns, f"Missing JSON tool call in {p}:{lineno}"
                    for tc in tool_call_turns:
                        obj = json.loads(tc["content"])
                        assert "action" in obj and "tool" in obj
                elif track == "embedding_triplets":
                    for k in ("query", "positive", "hard_negative"):
                        min_len = 40 if k == "hard_negative" else 10
                        assert isinstance(rec.get(k), str) and len(rec[k].strip()) >= min_len, f"Weak {k} in {p}:{lineno}"
                    assert rec["positive"] != rec["hard_negative"]
                elif track == "cpt_corpus":
                    assert isinstance(rec.get("text"), str) and len(rec["text"].strip()) >= 50
                elif track == "dpo_pairs":
                    for k in ("prompt", "chosen", "rejected"):
                        assert isinstance(rec.get(k), str) and len(rec[k].strip()) >= 10
                    assert rec["chosen"] != rec["rejected"]

    assert total_lines == manifest["total_records"] and total_lines >= 60000, f"Unexpected trainset size: {total_lines}"
    tbs = manifest.get("source_counts", {}).get("techniques_by_source") or {}
    assert len(tbs) == 11, f"Expected 11 lateral sources in trainset manifest, got {len(tbs)}"


def test_trainset_independent_zero_leakage_audit(live_db_path: Path) -> None:
    """Independently check ZERO cross-split leakage across train/val/test by report ID,
    duplicate parent (`original_report_id`), normalized `(program, title)`, and body prefix hash."""
    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        rep_meta: Dict[int, Dict[str, object]] = {}
        for r in conn.execute(
            "SELECT id, program, program_name, title, original_report_id, body, summary FROM reports"
        ):
            prog = (r["program_name"] or r["program"] or "").strip().lower()
            norm_title = re.sub(r"\s+", " ", (r["title"] or "").strip().lower())
            txt = (r["body"] or r["summary"] or "").strip()
            body_prefix_h = hashlib.sha256(txt[:400].encode("utf-8")).hexdigest()[:16] if len(txt) >= 120 else None
            rep_meta[int(r["id"])] = {
                "prog_title": (prog, norm_title),
                "orig": r["original_report_id"],
                "body_h": body_prefix_h,
            }
    finally:
        conn.close()

    split_report_ids: Dict[str, Set[int]] = {"train": set(), "val": set(), "test": set()}
    tracks = ("sft_chat", "tool_use_sft", "embedding_triplets", "cpt_corpus", "dpo_pairs")

    for track in tracks:
        for sp in ("train", "val", "test"):
            p = TRAINSET_DIR / f"{track}_{sp}.jsonl"
            for raw in p.read_text(encoding="utf-8").splitlines():
                rec = json.loads(raw)
                # Extract report_id from top-level or meta
                rid = rec.get("report_id")
                if rid is None and isinstance(rec.get("meta"), dict):
                    rid = rec["meta"].get("report_id")
                if isinstance(rid, int):
                    split_report_ids[sp].add(rid)
                # Also check cpt_corpus id like "h1:341876"
                cid = rec.get("id")
                if isinstance(cid, str) and cid.startswith("h1:"):
                    try:
                        split_report_ids[sp].add(int(cid.split(":", 1)[1]))
                    except ValueError:
                        pass

    # 1) Zero report ID overlap across splits
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        overlap = split_report_ids[a] & split_report_ids[b]
        assert not overlap, f"Report ID leakage between {a} and {b}: {list(overlap)[:10]}"

    # 2) Zero (program, normalized_title) overlap across splits
    split_pt: Dict[str, Set[tuple]] = {
        sp: {rep_meta[rid]["prog_title"] for rid in rids if rid in rep_meta}
        for sp, rids in split_report_ids.items()
    }
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        overlap = split_pt[a] & split_pt[b]
        assert not overlap, f"(program, title) leakage between {a} and {b}: {list(overlap)[:5]}"

    # 3) Zero original_report_id parent/child split crossing
    id_to_split = {rid: sp for sp, rids in split_report_ids.items() for rid in rids}
    for rid, sp in id_to_split.items():
        orig = rep_meta.get(rid, {}).get("orig")
        if isinstance(orig, int) and orig in id_to_split:
            assert id_to_split[orig] == sp, f"Duplicate pair #{rid}({sp}) -> #{orig}({id_to_split[orig]}) crossed splits!"

    # 4) Zero body-prefix hash overlap across splits
    split_bh: Dict[str, Set[str]] = {
        sp: {str(rep_meta[rid]["body_h"]) for rid in rids if rid in rep_meta and rep_meta[rid]["body_h"]}
        for sp, rids in split_report_ids.items()
    }
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        overlap = split_bh[a] & split_bh[b]
        assert not overlap, f"Body-prefix hash leakage between {a} and {b}: {list(overlap)[:5]}"

    # 5) Zero lateral technique parent-document `(source, base_url)` overlap across splits
    conn = sqlite3.connect(f"file:{live_db_path}?mode=ro", uri=True, timeout=15.0)
    conn.row_factory = sqlite3.Row
    try:
        tech_doc: Dict[int, tuple] = {}
        for r in conn.execute("SELECT id, source, url FROM techniques"):
            base_url = (r["url"] or "").split("#", 1)[0].strip().lower()
            if base_url:
                tech_doc[int(r["id"])] = ((r["source"] or "").strip(), base_url)
    finally:
        conn.close()

    split_tech_docs: Dict[str, Set[tuple]] = {"train": set(), "val": set(), "test": set()}
    for track in tracks:
        for sp in ("train", "val", "test"):
            p = TRAINSET_DIR / f"{track}_{sp}.jsonl"
            for raw in p.read_text(encoding="utf-8").splitlines():
                rec = json.loads(raw)
                tid = rec.get("technique_id")
                if tid is None and isinstance(rec.get("meta"), dict):
                    tid = rec["meta"].get("technique_id")
                if tid is None:
                    cid = rec.get("id")
                    if isinstance(cid, str) and cid.startswith("tech:"):
                        try:
                            tid = int(cid.split(":", 1)[1])
                        except ValueError:
                            pass
                if isinstance(tid, int) and tid in tech_doc:
                    split_tech_docs[sp].add(tech_doc[tid])

    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        overlap = split_tech_docs[a] & split_tech_docs[b]
        assert not overlap, f"Lateral parent-doc leakage between {a} and {b}: {list(overlap)[:5]}"


def test_trainset_dataset_card_and_lora_dry_run() -> None:
    card = TRAINSET_DIR / "dataset_card.md"
    lora_cfg = TRAINSET_DIR / "lora_config.json"
    lora_script = TRAINSET_DIR / "train_lora_to_asml.py"
    assert card.exists() and len(card.read_text(encoding="utf-8")) > 500
    cfg = json.loads(lora_cfg.read_text(encoding="utf-8"))
    assert lora_cfg.exists() and (cfg.get("lora", {}).get("rank") or cfg.get("lora_rank")) == 16
    assert lora_script.exists()

    proc = subprocess.run(
        [str(VENV_PYTHON), str(lora_script), "--dry-run"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"train_lora_to_asml.py --dry-run failed:\n{proc.stdout}\n{proc.stderr}"


def test_portable_pack_verify_cli_and_isolated_db(tmp_path: Path) -> None:
    pack_dir = PORTABLE_LATEST.resolve()
    assert pack_dir.exists(), f"Portable pack missing: {PORTABLE_LATEST}"

    # 1) Official CLI pack verify
    proc = subprocess.run(
        [str(VENV_CLI), "pack", "verify", str(pack_dir)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, f"boresight pack verify failed:\n{proc.stdout}\n{proc.stderr}"

    # 2) Independent SHA-256 check of every file in manifest.json
    manifest = json.loads((pack_dir / "manifest.json").read_text(encoding="utf-8"))
    files = manifest.get("files") or {}
    assert len(files) >= 15
    assert len(manifest.get("techniques_by_source") or {}) == 11
    assert sum((manifest.get("techniques_by_source") or {}).values()) == 10088
    for rel, info in files.items():
        fp = pack_dir / rel
        assert fp.exists(), f"Pack file missing: {rel}"
        expected = info["sha256"] if isinstance(info, dict) else info
        assert _sha256_file(fp) == expected, f"Pack SHA-256 mismatch on {rel}"

    # 3) Copy ONLY standalone boresight.db into isolated /tmp dir (zero surrounding files!)
    iso_dir = tmp_path / "isolated_only_db"
    iso_dir.mkdir()
    iso_db = iso_dir / "boresight.db"
    shutil.copy2(pack_dir / "boresight.db", iso_db)

    from boresight.sdk import BoresightKB

    with BoresightKB(iso_db, readonly=True) as kb:
        assert kb.list_classes()["total_reports"] == 15316
        sem = kb.hybrid_search("SSRF redirect bypass AWS metadata 169.254", scope="reports", limit=5)
        assert sem["effective_mode"] == "hybrid"
        assert len(sem["results"]) > 0
        # Also verify lateral source filtering inside completely isolated standalone DB
        mitre = kb.hybrid_search("credential dumping LSASS", scope="techniques", source="MITRE-ATTACK", limit=5)
        assert len(mitre["results"]) > 0
        assert all(x.get("source") == "MITRE-ATTACK" for x in mitre["results"])
        first_id = sem["results"][0]["id"]
        sim = kb.similar_reports(first_id, limit=5)
        assert sim["found"] is True and len(sim["neighbors"]) > 0
        cves = kb.find_cves(["apache 2.4.49"])
        assert len(cves["results"][0]["cves"]) > 0


def test_asmie_rag_v1_binary_header_checksum_and_sqlite_vector_parity() -> None:
    """Independently unpack vectors/asmie_rag_v1.bin and cross-check vectors/scales/norms vs SQLite."""
    pack_dir = PORTABLE_LATEST.resolve()
    bin_path = pack_dir / "vectors" / "asmie_rag_v1.bin"
    assert bin_path.exists()
    data = bin_path.read_bytes()
    assert len(data) > 64 + 32

    # Verify trailing 32-byte SHA-256 over [0..EOF-32)
    body, trailing_sha = data[:-32], data[-32:]
    assert hashlib.sha256(body).digest() == trailing_sha, "asmie_rag_v1.bin trailing SHA-256 mismatch!"

    hdr_struct = struct.Struct("<4sHHIIIIQQQ16s")
    dir_struct = struct.Struct("<16sQQQQQQ")
    magic, version, hdr_size, dim, n_scopes, flags, reserved, total_vecs, dir_off, data_off, model_tag = (
        hdr_struct.unpack_from(data, 0)
    )
    assert magic == b"ARAG"
    assert version == 1
    assert hdr_size == 64
    assert dim == 384
    assert flags == 3  # Int8+norm (bit0) + trailing SHA-256 (bit1)
    assert dir_off == 64
    assert data_off % 64 == 0
    assert n_scopes >= 4

    conn = sqlite3.connect(f"file:{pack_dir / 'boresight.db'}?mode=ro", uri=True)
    scope_tables = {
        "reports": ("report_embeddings", "report_id"),
        "sections": ("section_embeddings", "section_id"),
        "techniques": ("technique_embeddings", "technique_id"),
        "cves": ("cve_embeddings", "cve_id"),
    }
    try:
        seen_total = 0
        for i in range(n_scopes):
            raw_name, count, ids_off, q_off, scales_off, norms_off, _res = dir_struct.unpack_from(
                data, dir_off + i * 64
            )
            scope = raw_name.split(b"\x00", 1)[0].decode("ascii")
            assert q_off % 64 == 0 and scales_off % 64 == 0 and norms_off % 64 == 0
            seen_total += count

            if scope in scope_tables and count > 0:
                tbl, id_col = scope_tables[scope]
                db_cnt = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
                assert count == db_cnt, f"Scope {scope} count mismatch: bin={count} vs db={db_cnt}"

                # Load companion ids.json and verify first + last vector bytes, scale, norm match SQLite identically!
                ids_doc = json.loads((pack_dir / "vectors" / f"{scope}.ids.json").read_text(encoding="utf-8"))
                ids = ids_doc["ids"] if isinstance(ids_doc, dict) else ids_doc
                assert len(ids) == count
                q_mat = np.frombuffer(data, dtype=np.int8, count=count * dim, offset=q_off).reshape(count, dim)
                scales = np.frombuffer(data, dtype=np.float32, count=count, offset=scales_off)
                norms = np.frombuffer(data, dtype=np.float32, count=count, offset=norms_off)

                for idx in (0, count // 2, count - 1):
                    row = conn.execute(
                        f"SELECT vector, scale, norm FROM {tbl} WHERE {id_col} = ?", (ids[idx],)
                    ).fetchone()
                    assert row is not None, f"Missing {scope} id={ids[idx]} in SQLite"
                    db_vec = np.frombuffer(row[0], dtype=np.int8)
                    assert np.array_equal(q_mat[idx], db_vec), f"Vector bytes mismatch for {scope}[{idx}]"
                    assert pytest.approx(float(scales[idx]), rel=1e-5) == float(row[1])
                    assert pytest.approx(float(norms[idx]), rel=1e-4) == float(row[2])

        assert seen_total == total_vecs == 74840
    finally:
        conn.close()
