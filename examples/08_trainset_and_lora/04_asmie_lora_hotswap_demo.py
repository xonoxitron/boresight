#!/usr/bin/env python3
"""08.4 / End-to-End ASMIE v0.4.0 `.asml` LoRA Synthesis & Hot-Swap Live Demo.

100% runnable right now on CPU! Demonstrates the entire PEFT -> `.asml` -> bare-metal
hot-swap lifecycle without mutating `data/`:
  1. Synthesizes a real SHA-256-verified `.asml` LoRA adapter into `/tmp/boresight-example-lora/`
     via `data/trainset/train_lora_to_asml.py --synthesize-smoke-asml`
     (which invokes `asmie/tools/convert_to_asmie.py ... --export-lora ... --sha256`)
  2. Loads ASMIE v0.4.0 (`libasmie.{so,dylib,dll}`), `Qwen2.5-Coder-3B-Instruct Q4_0`, and HF Rust `tokenizers`
     (`qwen2.5-coder-3b-instruct.tokenizer.json`) with `threads=6, kv_dtype="i8"`
  3. Loads the `.asml` adapter with cryptographic SHA-256 verification (`AsmieLora(..., expected_sha256=...)`)
  4. Benchmarks zero-malloc `ctx.attach_lora(lora)` / `ctx.detach_lora()` microsecond swap latency
  5. Runs live tokenized generation (`ctx.generate_tokens(ids, stop_token_id=151645)`)
     both WITHOUT and WITH the `.asml` LoRA attached, reporting exact live `tok/s`!

CRITICAL ASMIE RULE: Always encode/decode Qwen2.5 via HF Rust `tokenizers` and call
`ctx.generate_tokens(ids, stop_token_id=151645)`: NEVER `ctx.generate(str)`.

Usage:
  .venv/bin/python examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py
"""

from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "backend"))

from boresight.config import _resolve_asmie_lib

ASMIE_LIB = _resolve_asmie_lib(REPO_ROOT)
ASMIE_PY_DIR = REPO_ROOT / "asmie" / "bindings" / "python"
MODEL_GGUF = REPO_ROOT / "data" / "models" / "llm" / "qwen2.5-coder-3b-instruct-q4_0.gguf"
TOKENIZER_JSON = REPO_ROOT / "data" / "models" / "llm" / "qwen2.5-coder-3b-instruct.tokenizer.json"
LORA_SCRIPT = REPO_ROOT / "data" / "trainset" / "train_lora_to_asml.py"
QWEN_IM_END_ID = 151645


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            b = fh.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def format_chatml(system_msg: str, user_msg: str) -> str:
    return (
        f"<|im_start|>system\n{system_msg}<|im_end|>\n"
        f"<|im_start|>user\n{user_msg}<|im_end|>\n"
        f"<|im_start|>assistant\n"
    )


def main() -> int:
    ap = argparse.ArgumentParser(description="Live ASMIE v0.4.0 .asml LoRA hot-swap demo")
    ap.add_argument("--swap-iters", type=int, default=5000, help="attach/detach benchmark cycles")
    ap.add_argument("--max-tokens", type=int, default=40, help="Max tokens per live generation")
    ap.add_argument("--keep-tmp", action="store_true", help="Keep synthesized .asml in /tmp")
    args = ap.parse_args()

    tmp_dir = Path(tempfile.mkdtemp(prefix="boresight-example-lora-"))
    asml_path = tmp_dir / "smoke_r4_wq_wv.asml"

    print("=== Boresight ASMIE v0.4.0 `.asml` LoRA Hot-Swap Live Demo ===")
    print(f"Temp workspace : {tmp_dir}")

    try:
        # 1. Synthesize real SHA-256 verified .asml LoRA via train_lora_to_asml.py
        print("\n[1/5] Synthesizing SHA-256-attested smoke `.asml` adapter...")
        t_syn0 = time.perf_counter()
        proc = subprocess.run(
            [
                sys.executable,
                str(LORA_SCRIPT),
                "--synthesize-smoke-asml",
                "--out-asml",
                str(asml_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Synthesis failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}")
        for line in proc.stdout.strip().splitlines():
            print(f"      {line}")
        digest = sha256_file(asml_path)
        print(f"      Synthesized in {(time.perf_counter() - t_syn0):.2f}s | bytes={asml_path.stat().st_size:,}")

        # 2. Load ASMIE v0.4.0 + Qwen2.5-Coder-3B-Instruct Q4_0 + HF Rust tokenizer
        print(f"\n[2/5] Loading {ASMIE_LIB.name} + Qwen2.5-Coder-3B-Instruct Q4_0 + HF Rust tokenizer...")
        os.environ["ASMIE_LIB_PATH"] = str(ASMIE_LIB)
        if str(ASMIE_PY_DIR) not in sys.path:
            sys.path.insert(0, str(ASMIE_PY_DIR))
        import asmie  # type: ignore
        from tokenizers import Tokenizer

        t_load0 = time.perf_counter()
        tok = Tokenizer.from_file(str(TOKENIZER_JSON))
        model = asmie.AsmieModel(MODEL_GGUF, use_mmap=True, verify_crc=False, lib_path=ASMIE_LIB)
        ctx = asmie.AsmieContext(
            model,
            threads=6,
            kv_dtype="i8",
            max_seq_len=4096,
            max_batch_tokens=64,
            kv_sink_len=4,
        )
        load_s = time.perf_counter() - t_load0
        print(
            f"      Loaded in {load_s:.2f}s | backend={ctx.backend_name} | "
            f"layers={model.config.n_layers} hidden={model.config.hidden_size} threads=6 kv_dtype=i8"
        )

        # 3. Load .asml LoRA with cryptographic expected_sha256 attestation
        print("\n[3/5] Loading `.asml` adapter with SHA-256 attestation check...")
        t_lora0 = time.perf_counter()
        lora = asmie.AsmieLora(asml_path, expected_sha256=digest, lib_path=ASMIE_LIB)
        lora_ms = (time.perf_counter() - t_lora0) * 1000.0
        print(
            f"      AsmieLora loaded in {lora_ms:.2f} ms | rank={lora.rank} | "
            f"layers={lora.n_layers} | sha256={lora.sha256_hex[:24]}... (VERIFIED)"
        )

        # 4. Benchmark zero-malloc attach_lora / detach_lora swap latency
        print(f"\n[4/5] Benchmarking zero-malloc hot-swap ({args.swap_iters:,} attach+detach cycles)...")
        # Warmup
        for _ in range(100):
            ctx.attach_lora(lora)
            ctx.detach_lora()

        t_att0 = time.perf_counter_ns()
        for _ in range(args.swap_iters):
            ctx.attach_lora(lora)
            ctx.detach_lora()
        total_ns = time.perf_counter_ns() - t_att0
        cycle_us = (total_ns / args.swap_iters) / 1000.0
        op_us = cycle_us / 2.0
        print(
            f"      Full attach+detach cycle : {cycle_us:.3f} us/cycle "
            f"(~{op_us:.3f} us/op | {1e6 / cycle_us:,.0f} swaps/sec)"
        )

        # 5. Live generation BEFORE and AFTER hot-attaching LoRA (HF Rust tokenizer -> generate_tokens)
        prompt = format_chatml(
            "You are Boresight, a concise local security analyst. Answer in 2 short bullet points.",
            "How do attackers bypass naive SSRF IPv4 blocklists targeting AWS IMDSv1?",
        )
        t_tok0 = time.perf_counter()
        prompt_ids = list(tok.encode(prompt, add_special_tokens=False).ids)
        tok_ms = (time.perf_counter() - t_tok0) * 1000.0
        print(f"\n[5/5] Live Bare-Metal Generation (HF Rust encode: {len(prompt_ids)} tokens in {tok_ms:.2f} ms):")

        def _run_gen(label: str) -> None:
            ctx.reset_kv()
            p0 = ctx.perf()
            t0 = time.perf_counter()
            gen_ids = ctx.generate_tokens(
                prompt_ids,
                max_tokens=args.max_tokens,
                temperature=0.0,
                seed=42,
                stop_token_id=QWEN_IM_END_ID,
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0
            p1 = ctx.perf()
            d_eval_tok = max(1, p1.eval_tokens - p0.eval_tokens)
            d_eval_s = max(1e-6, (p1.eval_time_ns - p0.eval_time_ns) / 1e9)
            tps = d_eval_tok / d_eval_s if (p1.eval_time_ns > p0.eval_time_ns) else (len(gen_ids) / (wall_ms / 1000.0))
            text = tok.decode(gen_ids, skip_special_tokens=True).strip()
            print(f"\n  [{label}] {len(gen_ids)} tok in {wall_ms:.0f} ms ({tps:.1f} tok/s):")
            for line in text.splitlines():
                print(f"    {line}")

        ctx.detach_lora()
        _run_gen("Base Model (LoRA detached)")

        ctx.attach_lora(lora)
        _run_gen(f"Hot-Swapped `.asml` (rank={lora.rank}, attached)")
        ctx.detach_lora()

        lora.close()
        ctx.close()
        model.close()
    finally:
        if not args.keep_tmp and tmp_dir.exists():
            shutil.rmtree(tmp_dir)
            print(f"\n[CLEAN] Removed temporary workspace {tmp_dir} (data/ untouched).")
        elif args.keep_tmp:
            print(f"\n[KEEP] Preserved synthesized adapter at {asml_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
