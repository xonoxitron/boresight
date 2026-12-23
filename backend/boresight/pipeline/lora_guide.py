"""PEFT LoRA -> ASMIE v0.4.0 `.asml` hot-swappable adapter tooling & recipe generator.

Generates:
  - `data/trainset/lora_config.json`: exact geometry & hyperparameters for
    `Qwen2.5-Coder-3B-Instruct` matching ASMIE `.asml` v1 (`include/asmie/asmie_frontier.h`)
  - `data/trainset/train_lora_to_asml.py`: reproducible standalone script for
    PEFT LoRA fine-tuning on `sft_chat` + `tool_use_sft`, direct conversion to
    `.asml` via `asmie/tools/convert_to_asmie.py --export-lora --sha256`,
    and `--dry-run` / `--synthesize-smoke-asml` verification on CPU.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Tuple


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[3]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _calc_asml_payload_bytes(
    n_layers: int,
    rank: int,
    hidden_size: int,
    kv_dim: int,
    ffn_dim: int,
    targets: Tuple[str, ...],
) -> int:
    dims = {
        "wq": (hidden_size, hidden_size),
        "wk": (hidden_size, kv_dim),
        "wv": (hidden_size, kv_dim),
        "wo": (hidden_size, hidden_size),
        "w_gate": (hidden_size, ffn_dim),
        "w_up": (hidden_size, ffn_dim),
        "w_down": (ffn_dim, hidden_size),
    }
    per_layer_elems = 0
    for t in targets:
        in_d, out_d = dims[t]
        per_layer_elems += rank * in_d + out_d * rank
    return n_layers * per_layer_elems * 4  # FP32 LE


_TRAIN_SCRIPT = '''#!/usr/bin/env python3
"""Reproducible Boresight Security PEFT LoRA -> ASMIE v0.4.0 `.asml` Pipeline.

Modes:
  1. Validate trainsets, base GGUF & converter without GPU:
       /usr/bin/python3.12 data/trainset/train_lora_to_asml.py --dry-run

  2. Synthesize & verify a real SHA-256-attested smoke `.asml` adapter on CPU
     (exercises ASMIE v0.4.0 `AsmieLora` + `ctx.attach_lora` hot-swap end-to-end):
       /usr/bin/python3.12 data/trainset/train_lora_to_asml.py --synthesize-smoke-asml

  3. Convert an existing PEFT `adapter_model.safetensors` into `.asml`:
       /usr/bin/python3.12 data/trainset/train_lora_to_asml.py \\
         --convert-peft ./runs/boresight-lora/adapter_model.safetensors \\
         --out-asml data/models/lora/boresight-sec-r16.asml

  4. Full PEFT LoRA training (requires GPU + torch + peft + trl/transformers):
       python3 data/trainset/train_lora_to_asml.py --train \\
         --hf-base-model Qwen/Qwen2.5-Coder-3B-Instruct \\
         --peft-out ./runs/boresight-lora \\
         --out-asml data/models/lora/boresight-sec-r16.asml
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

SCRIPT_DIR = Path(__file__).resolve().parent
CONFIG_PATH = SCRIPT_DIR / "lora_config.json"


def load_cfg() -> dict:
    return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def render_chatml(messages: list[dict]) -> str:
    parts = []
    for m in messages:
        role = m.get("role", "user")
        content = m.get("content", "")
        parts.append(f"<|im_start|>{role}\\n{content}<|im_end|>\\n")
    return "".join(parts)


def convert_to_asml(
    repo_root: Path,
    base_gguf: Path,
    out_asml: Path,
    *,
    rank: int,
    alpha: float,
    targets: str,
    peft_safetensors: Path | None = None,
) -> str:
    converter = repo_root / "asmie" / "tools" / "convert_to_asmie.py"
    if not converter.is_file():
        raise FileNotFoundError(f"ASMIE converter not found: {converter}")
    if not base_gguf.is_file():
        raise FileNotFoundError(f"Base GGUF not found: {base_gguf}")
    out_asml.parent.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        str(converter),
        str(base_gguf),
        "--export-lora",
        str(out_asml),
        "--lora-rank",
        str(rank),
        "--lora-alpha",
        str(alpha),
        "--lora-targets",
        targets,
        "--sha256",
    ]
    if peft_safetensors is not None:
        cmd.extend(["--lora-safetensors", str(peft_safetensors)])

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"convert_to_asmie.py failed (rc={proc.returncode}):\\n{proc.stdout}\\n{proc.stderr}"
        )
    digest = sha256_file(out_asml)
    print(f"[OK] Exported ASMIE .asml adapter -> {out_asml} ({out_asml.stat().st_size / 1e6:.2f} MB)")
    print(f"     File SHA-256 : {digest}")
    print(f"     Hot-swap env : BORESIGHT_LORA_PATH={out_asml}")
    return digest


def run_dry_run(cfg: dict) -> int:
    repo_root = Path(cfg["repo_root"])
    base_gguf = repo_root / cfg["base_gguf_rel"]
    converter = repo_root / "asmie" / "tools" / "convert_to_asmie.py"
    print("=== Boresight LoRA -> ASMIE .asml Dry-Run Check ===")
    print(f"  Base GGUF   : {base_gguf} ({'OK' if base_gguf.is_file() else 'MISSING'})")
    print(f"  Converter   : {converter} ({'OK' if converter.is_file() else 'MISSING'})")
    print(f"  Geometry    : L={cfg['model_geometry']['n_layers']} H={cfg['model_geometry']['hidden_size']} "
          f"KV={cfg['model_geometry']['kv_dim']} FFN={cfg['model_geometry']['ffn_dim']}")
    print(f"  LoRA Spec   : rank={cfg['lora']['rank']} alpha={cfg['lora']['alpha']} "
          f"targets={cfg['lora']['asmie_targets']} est_asml={cfg['lora']['estimated_asml_bytes']/1e6:.2f} MB")
    ok = base_gguf.is_file() and converter.is_file()
    for rel in cfg["datasets"]["train_files"]:
        p = SCRIPT_DIR / rel
        if p.is_file():
            with p.open("r", encoding="utf-8") as f:
                lines = sum(1 for _ in f)
            print(f"  Dataset     : {rel} ({lines} examples)")
        else:
            print(f"  Dataset     : {rel} (MISSING)")
            ok = False
    return 0 if ok else 1


def run_smoke_asml(cfg: dict, out_asml: Path) -> int:
    repo_root = Path(cfg["repo_root"])
    base_gguf = repo_root / cfg["base_gguf_rel"]
    # Use compact rank=4 wq,wv smoke adapter (~1.3 MB) so verification is instant
    convert_to_asml(
        repo_root,
        base_gguf,
        out_asml,
        rank=4,
        alpha=8.0,
        targets="wq,wv",
        peft_safetensors=None,
    )
    lib_path = repo_root / "asmie" / "build" / "libasmie.so"
    py_bindings = repo_root / "asmie" / "bindings" / "python"
    if lib_path.is_file() and py_bindings.is_dir():
        sys.path.insert(0, str(py_bindings))
        import asmie  # type: ignore

        with asmie.AsmieLora(out_asml, lib_path=lib_path) as lora:
            print(f"[VERIFY] ASMIE loaded .asml cleanly: rank={lora.rank} layers={lora.n_layers} sha256={lora.sha256_hex[:16]}...")
    return 0


def run_train(cfg: dict, hf_base: str, peft_out: Path, out_asml: Path, epochs: int, lr: float) -> int:
    try:
        import torch  # type: ignore
        from datasets import Dataset  # type: ignore
        from peft import LoraConfig, get_peft_model  # type: ignore
        from transformers import AutoModelForCausalLM, AutoTokenizer, TrainingArguments, Trainer, DataCollatorForLanguageModeling  # type: ignore
    except ImportError as exc:
        print(
            f"[ERROR] Full GPU LoRA training requires torch, transformers, datasets, and peft ({exc}).\\n"
            "Run `--dry-run` or `--convert-peft <adapter_model.safetensors>` on CPU-only hosts.",
            file=sys.stderr,
        )
        return 2

    records = []
    for rel in cfg["datasets"]["train_files"]:
        p = SCRIPT_DIR / rel
        with p.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    obj = json.loads(line)
                    records.append({"text": render_chatml(obj["messages"])})

    print(f"[TRAIN] Loaded {len(records)} ChatML training examples for {hf_base}")
    tokenizer = AutoTokenizer.from_pretrained(hf_base)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token

    ds = Dataset.from_list(records)

    def _tok(batch):
        return tokenizer(batch["text"], truncation=True, max_length=2048)

    tok_ds = ds.map(_tok, batched=True, remove_columns=["text"])
    model = AutoModelForCausalLM.from_pretrained(
        hf_base,
        torch_dtype=torch.bfloat16 if torch.cuda.is_available() else torch.float32,
        device_map="auto" if torch.cuda.is_available() else None,
    )
    lcfg = LoraConfig(
        r=int(cfg["lora"]["rank"]),
        lora_alpha=float(cfg["lora"]["alpha"]),
        lora_dropout=0.05,
        bias="none",
        task_type="CAUSAL_LM",
        target_modules=list(cfg["lora"]["peft_target_modules"]),
    )
    model = get_peft_model(model, lcfg)
    model.print_trainable_parameters()

    peft_out.mkdir(parents=True, exist_ok=True)
    args = TrainingArguments(
        output_dir=str(peft_out),
        num_train_epochs=epochs,
        per_device_train_batch_size=2,
        gradient_accumulation_steps=8,
        learning_rate=lr,
        bf16=torch.cuda.is_available(),
        logging_steps=10,
        save_strategy="epoch",
        report_to=[],
    )
    trainer = Trainer(
        model=model,
        args=args,
        train_dataset=tok_ds,
        data_collator=DataCollatorForLanguageModeling(tokenizer=tokenizer, mlm=False),
    )
    trainer.train()
    model.save_pretrained(str(peft_out))

    adapter_st = peft_out / "adapter_model.safetensors"
    repo_root = Path(cfg["repo_root"])
    convert_to_asml(
        repo_root,
        repo_root / cfg["base_gguf_rel"],
        out_asml,
        rank=int(cfg["lora"]["rank"]),
        alpha=float(cfg["lora"]["alpha"]),
        targets="auto",
        peft_safetensors=adapter_st,
    )
    return 0


def main() -> int:
    cfg = load_cfg()
    ap = argparse.ArgumentParser(description="Boresight PEFT LoRA -> ASMIE .asml toolchain")
    ap.add_argument("--dry-run", action="store_true", help="Verify datasets, base GGUF & converter")
    ap.add_argument("--synthesize-smoke-asml", action="store_true", help="Emit & load a small smoke .asml on CPU")
    ap.add_argument("--convert-peft", default=None, help="Path to PEFT adapter_model.safetensors")
    ap.add_argument("--train", action="store_true", help="Run full PEFT LoRA fine-tuning (GPU recommended)")
    ap.add_argument("--hf-base-model", default=cfg["hf_base_model"])
    ap.add_argument("--peft-out", default="./runs/boresight-lora")
    ap.add_argument("--out-asml", default=cfg["default_out_asml"])
    ap.add_argument("--rank", type=int, default=int(cfg["lora"]["rank"]))
    ap.add_argument("--alpha", type=float, default=float(cfg["lora"]["alpha"]))
    ap.add_argument("--epochs", type=int, default=2)
    ap.add_argument("--lr", type=float, default=2e-4)
    args = ap.parse_args()

    repo_root = Path(cfg["repo_root"])
    out_asml = Path(args.out_asml)
    if not out_asml.is_absolute():
        out_asml = repo_root / out_asml

    if args.dry_run:
        return run_dry_run(cfg)
    if args.synthesize_smoke_asml:
        return run_smoke_asml(cfg, out_asml)
    if args.convert_peft:
        convert_to_asml(
            repo_root,
            repo_root / cfg["base_gguf_rel"],
            out_asml,
            rank=args.rank,
            alpha=args.alpha,
            targets="auto",
            peft_safetensors=Path(args.convert_peft),
        )
        return 0
    if args.train:
        return run_train(cfg, args.hf_base_model, Path(args.peft_out), out_asml, args.epochs, args.lr)

    return run_dry_run(cfg)


if __name__ == "__main__":
    raise SystemExit(main())
'''


def generate_lora_artifacts(
    out_dir: Path | str,
    *,
    base_model_rel: str = "data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf",
    hf_base_model: str = "Qwen/Qwen2.5-Coder-3B-Instruct",
    rank: int = 16,
    alpha: float = 32.0,
    asmie_targets: Tuple[str, ...] = ("wq", "wk", "wv", "wo", "w_gate", "w_up", "w_down"),
) -> Dict[str, Any]:
    """Write `lora_config.json` and executable `train_lora_to_asml.py` into `out_dir`."""
    repo_root = _repo_root()
    out_p = Path(out_dir).resolve()
    out_p.mkdir(parents=True, exist_ok=True)

    # Exact verified geometry of Qwen2.5-Coder-3B-Instruct Q4_0
    n_layers = 36
    hidden_size = 2048
    n_heads = 16
    n_kv_heads = 2
    head_dim = 128
    kv_dim = n_kv_heads * head_dim  # 256
    ffn_dim = 11008

    peft_map = {
        "wq": "q_proj",
        "wk": "k_proj",
        "wv": "v_proj",
        "wo": "o_proj",
        "w_gate": "gate_proj",
        "w_up": "up_proj",
        "w_down": "down_proj",
    }
    peft_targets = [peft_map[t] for t in asmie_targets]
    payload_bytes = _calc_asml_payload_bytes(
        n_layers, rank, hidden_size, kv_dim, ffn_dim, asmie_targets
    )
    # 48B header + payload + 32B trailing SHA-256
    asml_total_bytes = 48 + payload_bytes + 32

    base_path = repo_root / base_model_rel
    cfg: Dict[str, Any] = {
        "schema": "boresight-asml-lora-recipe-v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "repo_root": str(repo_root),
        "hf_base_model": hf_base_model,
        "base_gguf_rel": base_model_rel,
        "base_gguf_sha256": _sha256_file(base_path) if base_path.is_file() else None,
        "default_out_asml": "data/models/lora/boresight-sec-r16.asml",
        "model_geometry": {
            "arch": "qwen2",
            "n_layers": n_layers,
            "hidden_size": hidden_size,
            "n_heads": n_heads,
            "n_kv_heads": n_kv_heads,
            "head_dim": head_dim,
            "kv_dim": kv_dim,
            "ffn_dim": ffn_dim,
            "vocab_size": 151936,
            "chat_template": "chatml",
            "stop_token_id": 151645,
        },
        "lora": {
            "rank": rank,
            "alpha": alpha,
            "scale": alpha / float(rank),
            "asmie_targets": ",".join(asmie_targets),
            "peft_target_modules": peft_targets,
            "asml_header_bytes": 48,
            "asml_payload_bytes": payload_bytes,
            "asml_sha256_trailer_bytes": 32,
            "estimated_asml_bytes": asml_total_bytes,
        },
        "datasets": {
            "train_files": ["sft_chat_train.jsonl", "tool_use_sft_train.jsonl"],
            "val_files": ["sft_chat_val.jsonl", "tool_use_sft_val.jsonl"],
            "test_files": ["sft_chat_test.jsonl", "tool_use_sft_test.jsonl"],
        },
        "convert_command": (
            f"/usr/bin/python3.12 asmie/tools/convert_to_asmie.py {base_model_rel} "
            f"--export-lora data/models/lora/boresight-sec-r{rank}.asml "
            f"--lora-safetensors ./runs/boresight-lora/adapter_model.safetensors "
            f"--lora-rank {rank} --lora-alpha {alpha:g} --lora-targets auto --sha256"
        ),
        "runtime_env": {
            "BORESIGHT_LORA_PATH": f"data/models/lora/boresight-sec-r{rank}.asml",
            "BORESIGHT_LORA_SHA256": "<printed-sha256-digest>",
        },
    }

    cfg_path = out_p / "lora_config.json"
    cfg_path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")

    script_path = out_p / "train_lora_to_asml.py"
    script_path.write_text(_TRAIN_SCRIPT, encoding="utf-8")
    script_path.chmod(0o755)

    return {
        "config_path": str(cfg_path),
        "script_path": str(script_path),
        "estimated_asml_bytes": asml_total_bytes,
    }
