"""CLI orchestrator for Boresight's offline embedding, trainset, LoRA & pack pipeline.

Subcommands:
  embed        Incrementally compute 6x1T ONNX INT8 embeddings into SQLite
  trainset     Build all 5 leakage-free ML trainsets + dataset_card + manifest
  lora-guide   Generate PEFT LoRA -> ASMIE `.asml` config & runnable script
  pack         Export 360° Portable Knowledge Pack (DB + JSONL.gz + Int8 bins)
  verify-pack  Cryptographically & structurally verify an exported pack
  import-pack  Verify and restore a pack to a target SQLite DB path
  all          Run embed -> trainset -> pack -> verify-pack end-to-end
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
from typing import Any, Dict, List, Optional, Sequence

from .embed_builder import ALL_SCOPES, DEFAULT_MODEL_NAME, build_embeddings
from .lora_guide import generate_lora_artifacts
from .pack_exporter import export_pack, import_pack, verify_pack
from .trainset_builder import build_trainsets


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _default_data_dir() -> Path:
    env = (os.environ.get("BORESIGHT_DATA_DIR") or "").strip()
    if env:
        return Path(env).expanduser().resolve()
    return (_repo_root() / "data").resolve()


def _default_db() -> str:
    env = (os.environ.get("BORESIGHT_DB") or os.environ.get("HEXBRAIN_DB") or "").strip()
    if env:
        return str(Path(env).expanduser().resolve())
    return str(_default_data_dir() / "boresight.db")


def _default_trainset_dir() -> str:
    env = (os.environ.get("BORESIGHT_TRAINSET_DIR") or "").strip()
    if env:
        return str(Path(env).expanduser().resolve())
    return str(_default_data_dir() / "trainset")


def _default_portable_dir() -> str:
    env = (os.environ.get("BORESIGHT_PORTABLE_DIR") or "").strip()
    if env:
        return str(Path(env).expanduser().resolve())
    return str(_default_data_dir() / "portable")


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="boresight-pipeline",
        description="Boresight 360° offline embedding, ML trainset, LoRA & Portable Knowledge Pack pipeline",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    # --- embed ---
    p_emb = sub.add_parser("embed", help="Incrementally embed corpus scopes via 6x1T INT8 ONNX")
    p_emb.add_argument("--db", default=_default_db())
    p_emb.add_argument("--model", default=DEFAULT_MODEL_NAME, help="all-MiniLM-L6-v2 (default) or bge-small-en-v1.5")
    p_emb.add_argument("--model-dir", default=None)
    p_emb.add_argument("--scopes", default=",".join(ALL_SCOPES), help="Comma-separated scopes")
    p_emb.add_argument("--workers", type=int, default=6)
    p_emb.add_argument("--batch-size", type=int, default=32)
    p_emb.add_argument("--commit-batch-size", type=int, default=640)
    p_emb.add_argument("--max-length", type=int, default=256)
    p_emb.add_argument("--limit", type=int, default=None)
    p_emb.add_argument("--json", action="store_true", dest="as_json")

    # --- trainset ---
    p_ts = sub.add_parser("trainset", help="Build 5-track leakage-free ML trainsets")
    p_ts.add_argument("--db", default=_default_db())
    p_ts.add_argument("--out-dir", default=_default_trainset_dir())
    p_ts.add_argument("--seed", type=int, default=42)
    p_ts.add_argument("--train-ratio", type=float, default=0.85)
    p_ts.add_argument("--val-ratio", type=float, default=0.075)
    p_ts.add_argument("--test-ratio", type=float, default=0.075)
    p_ts.add_argument("--min-chars", type=int, default=200)
    p_ts.add_argument("--json", action="store_true", dest="as_json")

    # --- lora-guide ---
    p_lora = sub.add_parser("lora-guide", help="Generate PEFT -> ASMIE .asml LoRA config & script")
    p_lora.add_argument("--out-dir", default=_default_trainset_dir())
    p_lora.add_argument("--rank", type=int, default=16)
    p_lora.add_argument("--alpha", type=float, default=32.0)
    p_lora.add_argument("--json", action="store_true", dest="as_json")

    # --- pack ---
    p_pk = sub.add_parser("pack", help="Export 360° Portable Knowledge Pack")
    p_pk.add_argument("--db", default=_default_db())
    p_pk.add_argument("--out-dir", default=_default_portable_dir())
    p_pk.add_argument("--exclude-private", action="store_true", default=True)
    p_pk.add_argument("--include-private", action="store_false", dest="exclude_private")
    p_pk.add_argument("--model-id", default=None)
    p_pk.add_argument("--pack-id", default=None)
    p_pk.add_argument("--json", action="store_true", dest="as_json")

    # --- verify-pack ---
    p_vp = sub.add_parser("verify-pack", help="Verify SHA-256, SQLite, FTS5 & Int8 vector binaries")
    p_vp.add_argument("--pack-dir", required=True)
    p_vp.add_argument("--json", action="store_true", dest="as_json")

    # --- import-pack ---
    p_ip = sub.add_parser("import-pack", help="Verify and import a pack into a target DB path")
    p_ip.add_argument("--pack-dir", required=True)
    p_ip.add_argument("--target-db", required=True)
    p_ip.add_argument("--overwrite", action="store_true")
    p_ip.add_argument("--json", action="store_true", dest="as_json")

    # --- all ---
    p_all = sub.add_parser("all", help="Run embed -> trainset -> pack -> verify-pack end-to-end")
    p_all.add_argument("--db", default=_default_db())
    p_all.add_argument("--model", default=DEFAULT_MODEL_NAME)
    p_all.add_argument("--model-dir", default=None)
    p_all.add_argument("--scopes", default=",".join(ALL_SCOPES))
    p_all.add_argument("--workers", type=int, default=6)
    p_all.add_argument("--batch-size", type=int, default=32)
    p_all.add_argument("--max-length", type=int, default=256)
    p_all.add_argument("--trainset-dir", default=_default_trainset_dir())
    p_all.add_argument("--portable-dir", default=_default_portable_dir())
    p_all.add_argument("--exclude-private", action="store_true", default=True)
    p_all.add_argument("--include-private", action="store_false", dest="exclude_private")
    p_all.add_argument("--seed", type=int, default=42)
    p_all.add_argument("--pack-id", default=None)
    p_all.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(argv)

    def _emit(payload: Dict[str, Any]) -> None:
        print(json.dumps(payload, indent=2, ensure_ascii=False))

    if args.cmd == "embed":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        st = build_embeddings(
            args.db,
            model_name=args.model,
            model_dir=args.model_dir,
            scopes=scopes,
            workers=args.workers,
            batch_size=args.batch_size,
            commit_batch_size=args.commit_batch_size,
            max_length=args.max_length,
            limit=args.limit,
            progress_cb=_log,
        )
        _emit(st.to_dict())
        return 0

    if args.cmd == "trainset":
        res = build_trainsets(
            args.db,
            args.out_dir,
            seed=args.seed,
            train_ratio=args.train_ratio,
            val_ratio=args.val_ratio,
            test_ratio=args.test_ratio,
            min_chars=args.min_chars,
            progress_cb=_log,
        )
        _emit(res)
        return 0

    if args.cmd == "lora-guide":
        res = generate_lora_artifacts(args.out_dir, rank=args.rank, alpha=args.alpha)
        _emit(res)
        return 0

    if args.cmd == "pack":
        res = export_pack(
            args.db,
            args.out_dir,
            exclude_private=args.exclude_private,
            model_id=args.model_id,
            pack_id=args.pack_id,
            progress_cb=_log,
        )
        _emit(res)
        return 0

    if args.cmd == "verify-pack":
        res = verify_pack(args.pack_dir)
        _emit(res)
        return 0 if res["passed"] else 1

    if args.cmd == "import-pack":
        res = import_pack(args.pack_dir, args.target_db, overwrite=args.overwrite)
        _emit(res)
        return 0

    if args.cmd == "all":
        scopes = [s.strip() for s in args.scopes.split(",") if s.strip()]
        _log("=== [1/4] Embedding corpus scopes (6x1T ONNX INT8) ===")
        emb_stats = build_embeddings(
            args.db,
            model_name=args.model,
            model_dir=args.model_dir,
            scopes=scopes,
            workers=args.workers,
            batch_size=args.batch_size,
            max_length=args.max_length,
            progress_cb=_log,
        )
        _log("=== [2/4] Building 5-track leakage-free ML trainsets + LoRA guide ===")
        ts_manifest = build_trainsets(
            args.db,
            args.trainset_dir,
            seed=args.seed,
            progress_cb=_log,
        )
        _log("=== [3/4] Exporting 360° Portable Knowledge Pack ===")
        pack_manifest = export_pack(
            args.db,
            args.portable_dir,
            exclude_private=args.exclude_private,
            model_id=emb_stats.model_id,
            pack_id=args.pack_id,
            progress_cb=_log,
        )
        _log("=== [4/4] Verifying Portable Knowledge Pack ===")
        ver = verify_pack(pack_manifest["pack_dir"])
        out = {
            "embed": emb_stats.to_dict(),
            "trainset": {
                "build_id": ts_manifest["build_id"],
                "total_records": ts_manifest["total_records"],
                "counts": ts_manifest["counts"],
                "leakage_audit": ts_manifest["leakage_audit"],
                "manifest_sha256": ts_manifest["manifest_sha256"],
                "elapsed_sec": ts_manifest["elapsed_sec"],
            },
            "pack": {
                "pack_id": pack_manifest["pack_id"],
                "pack_dir": pack_manifest["pack_dir"],
                "total_bytes": pack_manifest["total_bytes"],
                "db_sha256": pack_manifest["db_sha256"],
                "manifest_sha256": pack_manifest["manifest_sha256"],
                "vector_counts": pack_manifest["vector_counts"],
                "elapsed_sec": pack_manifest["elapsed_sec"],
            },
            "verify": ver,
        }
        _emit(out)
        return 0 if ver["passed"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
