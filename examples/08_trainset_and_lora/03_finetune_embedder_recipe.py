#!/usr/bin/env python3
"""08.3 / Fine-Tune a Domain-Adapted Security Embedder & Export ONNX INT8.

Complete recipe for fine-tuning `sentence-transformers/all-MiniLM-L6-v2` (or
`BAAI/bge-small-en-v1.5`) with `MultipleNegativesRankingLoss` over Boresight's
`11,439` hard-negative contrastive triplets (`data/trainset/embedding_triplets_*.jsonl`),
evaluating via `TripletEvaluator`, and exporting a drop-in ONNX INT8 model compatible
with Boresight's `OnnxEmbedder`.

Modes:
  1. `--validate-data` (DEFAULT — runs right now on CPU with ZERO PyTorch/GPU needed!):
     - Audits all 11,439 triplets across train/val/test (schema, lengths, hard-negative
       distinctness, kind/source/class breakdown, zero cross-split leakage)
     - Scores baseline triplet accuracy (`cos(q, pos) > cos(q, hard_neg)`) and cosine
       margin on a stratified test sample using Boresight's offline `all-MiniLM-L6-v2`
       ONNX INT8 embedder!
  2. `--train` (requires GPU + `torch`, `sentence-transformers`, `optimum[onnxruntime]`):
     - Trains bi-encoder with `MultipleNegativesRankingLoss`
     - Evaluates before/after on `embedding_triplets_val.jsonl` & `test.jsonl`
     - Exports `model_int8.onnx` + `tokenizer.json` + `config.json` ready for
       `BORESIGHT_EMBEDDER_DIR=<export_dir>`!

Usage:
  .venv/bin/python examples/08_trainset_and_lora/03_finetune_embedder_recipe.py --validate-data
  python3 examples/08_trainset_and_lora/03_finetune_embedder_recipe.py --train --out-dir ./runs/sec-minilm-v1
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import time
from typing import Any, Dict, List, Tuple

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_TRAINSET_DIR = REPO_ROOT / "data" / "trainset"
DEFAULT_EMBEDDER_DIR = REPO_ROOT / "data" / "models" / "embedders" / "all-MiniLM-L6-v2"


def load_triplets(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def run_validate_data(trainset_dir: Path, eval_sample: int, embedder_dir: Path) -> int:
    t0 = time.perf_counter()
    print("=== Boresight Contrastive Embedder Triplet Validation & Baseline Eval ===")
    print(f"Trainset dir : {trainset_dir}")

    split_data: Dict[str, List[Dict[str, Any]]] = {}
    kind_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    class_counts: Counter[str] = Counter()
    split_sigs: Dict[str, set[str]] = {}
    bad_rows = 0

    for sp in ("train", "val", "test"):
        fpath = trainset_dir / f"embedding_triplets_{sp}.jsonl"
        if not fpath.is_file():
            raise FileNotFoundError(f"Missing triplet file: {fpath}")
        rows = load_triplets(fpath)
        split_data[sp] = rows
        sigs: set[str] = set()
        q_lens: List[int] = []
        p_lens: List[int] = []
        n_lens: List[int] = []
        for r in rows:
            q = str(r.get("query") or "").strip()
            p = str(r.get("positive") or "").strip()
            n = str(r.get("hard_negative") or "").strip()
            if len(q) < 10 or len(p) < 30 or len(n) < 30 or p == n:
                bad_rows += 1
            q_lens.append(len(q))
            p_lens.append(len(p))
            n_lens.append(len(n))
            kind_counts[str(r.get("kind") or "unknown")] += 1
            source_counts[str(r.get("source") or "h1_or_cve")] += 1
            class_counts[str(r.get("class_id") or "OTHER")] += 1
            sigs.add(hashlib.sha256(f"{q}\x00{p}".encode("utf-8")).hexdigest())
        split_sigs[sp] = sigs
        print(
            f"  [{sp:<5}] {len(rows):>6,} triplets | "
            f"mean chars: query={np.mean(q_lens):.0f}, pos={np.mean(p_lens):.0f}, hard_neg={np.mean(n_lens):.0f}"
        )

    overlaps = (
        len(split_sigs["train"] & split_sigs["val"])
        + len(split_sigs["train"] & split_sigs["test"])
        + len(split_sigs["val"] & split_sigs["test"])
    )
    total = sum(len(v) for v in split_data.values())
    print(f"\nSchema & Quality Audit ({total:,} total triplets):")
    print(f"  - Malformed / degenerate rows : {bad_rows}")
    print(f"  - Cross-split (q,pos) leaks   : {overlaps}")
    print("  - Triplet kinds               : " + ", ".join(f"{k}={v:,}" for k, v in kind_counts.most_common()))
    print("  - Top 8 vuln classes          : " + ", ".join(f"{k}={v:,}" for k, v in class_counts.most_common(8)))
    print("  - Top 8 sources               : " + ", ".join(f"{k}={v:,}" for k, v in source_counts.most_common(8)))

    # Baseline zero-shot evaluation on test split using Boresight's offline ONNX INT8 embedder
    if eval_sample > 0 and embedder_dir.is_dir():
        from boresight.engine.embeddings import OnnxEmbedder

        test_rows = split_data["test"]
        step = max(1, len(test_rows) // eval_sample)
        sample = test_rows[::step][:eval_sample]

        emb = OnnxEmbedder(embedder_dir, threads=4)
        t_eval0 = time.perf_counter()
        q_vecs = emb.encode([r["query"] for r in sample], is_query=True)
        p_vecs = emb.encode([r["positive"] for r in sample], is_query=False)
        n_vecs = emb.encode([r["hard_negative"] for r in sample], is_query=False)
        eval_ms = (time.perf_counter() - t_eval0) * 1000.0

        pos_cos = np.sum(q_vecs * p_vecs, axis=1)
        neg_cos = np.sum(q_vecs * n_vecs, axis=1)
        margins = pos_cos - neg_cos
        win_rate = float(np.mean(pos_cos > neg_cos)) * 100.0

        print(f"\nOffline Baseline Evaluation ({emb.model_id} on {len(sample)} stratified test triplets):")
        print(f"  - Encode time ({len(sample) * 3} texts) : {eval_ms:.1f} ms")
        print(f"  - Mean cos(query, positive)      : {float(np.mean(pos_cos)):.4f}")
        print(f"  - Mean cos(query, hard_negative) : {float(np.mean(neg_cos)):.4f}")
        print(f"  - Mean separation margin (Δ)     : {float(np.mean(margins)):+.4f}")
        print(f"  - Baseline Triplet Accuracy      : {win_rate:.1f}% ({int(np.sum(pos_cos > neg_cos))}/{len(sample)})")
        print("  -> Fine-tuning with --train targets >95% triplet accuracy and wider hard-negative margin.")

    elapsed = time.perf_counter() - t0
    ok = bad_rows == 0 and overlaps == 0
    print(f"\n[{'PASS' if ok else 'FAIL'}] Triplet validation finished in {elapsed:.2f}s.")
    return 0 if ok else 1


def run_train_and_export(
    trainset_dir: Path,
    base_model: str,
    out_dir: Path,
    epochs: int,
    batch_size: int,
    lr: float,
    bge_query_prefix: str,
) -> int:
    try:
        import torch  # type: ignore
        from datasets import Dataset  # type: ignore
        from sentence_transformers import (  # type: ignore
            SentenceTransformer,
            SentenceTransformerTrainer,
            SentenceTransformerTrainingArguments,
            losses,
        )
        from sentence_transformers.evaluation import TripletEvaluator  # type: ignore
    except ImportError as exc:
        print(
            f"[ERROR] --train requires torch + sentence-transformers + datasets ({exc}).\n"
            "Install on a GPU host: pip install torch sentence-transformers datasets optimum[onnxruntime]\n"
            "On CPU-only hosts, run with `--validate-data`.",
            file=sys.stderr,
        )
        return 2

    def _prep(rows: List[Dict[str, Any]]) -> Tuple[List[str], List[str], List[str]]:
        qs = [bge_query_prefix + r["query"] for r in rows]
        ps = [r["positive"] for r in rows]
        ns = [r["hard_negative"] for r in rows]
        return qs, ps, ns

    train_rows = load_triplets(trainset_dir / "embedding_triplets_train.jsonl")
    val_rows = load_triplets(trainset_dir / "embedding_triplets_val.jsonl")
    test_rows = load_triplets(trainset_dir / "embedding_triplets_test.jsonl")

    tr_q, tr_p, tr_n = _prep(train_rows)
    va_q, va_p, va_n = _prep(val_rows)
    te_q, te_p, te_n = _prep(test_rows)

    train_ds = Dataset.from_dict({"anchor": tr_q, "positive": tr_p, "negative": tr_n})
    val_eval = TripletEvaluator(anchors=va_q, positives=va_p, negatives=va_n, name="boresight-val")
    test_eval = TripletEvaluator(anchors=te_q, positives=te_p, negatives=te_n, name="boresight-test")

    model = SentenceTransformer(base_model)
    print("[pre-train] Test TripletEvaluator:", test_eval(model))

    loss = losses.MultipleNegativesRankingLoss(model=model)
    ckpt_dir = out_dir / "hf_checkpoint"
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    train_args = SentenceTransformerTrainingArguments(
        output_dir=str(ckpt_dir),
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        learning_rate=lr,
        warmup_ratio=0.1,
        fp16=torch.cuda.is_available(),
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        logging_steps=25,
    )
    trainer = SentenceTransformerTrainer(
        model=model,
        args=train_args,
        train_dataset=train_ds,
        loss=loss,
        evaluator=val_eval,
    )
    trainer.train()
    model.save_pretrained(str(ckpt_dir))
    print("[post-train] Test TripletEvaluator:", test_eval(model))

    # Export drop-in ONNX INT8 model compatible with Boresight's OnnxEmbedder
    onnx_dir = out_dir / "onnx_int8"
    onnx_dir.mkdir(parents=True, exist_ok=True)
    try:
        from optimum.onnxruntime import ORTModelForFeatureExtraction  # type: ignore
        from onnxruntime.quantization import QuantType, quantize_dynamic  # type: ignore
        from transformers import AutoTokenizer  # type: ignore

        ort_model = ORTModelForFeatureExtraction.from_pretrained(str(ckpt_dir), export=True)
        ort_model.save_pretrained(str(onnx_dir))
        AutoTokenizer.from_pretrained(str(ckpt_dir)).save_pretrained(str(onnx_dir))

        fp32_onnx = onnx_dir / "model.onnx"
        int8_onnx = onnx_dir / "model_int8.onnx"
        quantize_dynamic(str(fp32_onnx), str(int8_onnx), weight_type=QuantType.QInt8)
        fp32_onnx.unlink(missing_ok=True)
        print(f"[OK] Exported Boresight-ready ONNX INT8 embedder -> {onnx_dir}")
        print(f"     Re-embed DB with: BORESIGHT_EMBEDDER_DIR={onnx_dir} python3 scripts/boresight_pipeline.py embed")
    except ImportError as exc:
        print(f"[WARN] Skipped ONNX INT8 export (install optimum[onnxruntime] & onnxruntime): {exc}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Sentence-Transformers contrastive embedder recipe for Boresight")
    ap.add_argument("--trainset-dir", type=Path, default=DEFAULT_TRAINSET_DIR)
    ap.add_argument("--validate-data", action="store_true", help="Audit triplets & score offline ONNX baseline (CPU)")
    ap.add_argument("--train", action="store_true", help="Run full MultipleNegativesRankingLoss training (GPU)")
    ap.add_argument("--eval-sample", type=int, default=60, help="Stratified test triplets for offline ONNX baseline")
    ap.add_argument("--embedder-dir", type=Path, default=DEFAULT_EMBEDDER_DIR)
    ap.add_argument("--base-model", default="sentence-transformers/all-MiniLM-L6-v2")
    ap.add_argument("--out-dir", type=Path, default=Path("/tmp/boresight-example-embedder"))
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch-size", type=int, default=64)
    ap.add_argument("--lr", type=float, default=2e-5)
    ap.add_argument(
        "--query-prefix",
        default="",
        help="Optional query instruction prefix (use 'Represent this sentence for searching relevant passages: ' for BGE)",
    )
    args = ap.parse_args()

    if args.train:
        return run_train_and_export(
            args.trainset_dir.expanduser().resolve(),
            args.base_model,
            args.out_dir.expanduser().resolve(),
            args.epochs,
            args.batch_size,
            args.lr,
            args.query_prefix,
        )
    # Default or explicit --validate-data
    return run_validate_data(
        args.trainset_dir.expanduser().resolve(),
        eval_sample=max(0, args.eval_sample),
        embedder_dir=args.embedder_dir.expanduser().resolve(),
    )


if __name__ == "__main__":
    raise SystemExit(main())
