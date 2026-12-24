# Boresight LoRA Fine-Tuning & ASMIE `.asml` Hot-Swap Cookbook (`v0.5.0`)

This cookbook walks end-to-end from Boresight's **5-track, 61,572-record, zero-drift / `0.00%`-leakage ML trainset** to a fine-tuned domain LoRA adapter exported into ASMIE `v0.4.0`'s cryptographic **`.asml`** format and hot-swapped live at **`1.32 us/op`** with zero base-model copies.

---

## 1. Trainset Anatomy & Zero-Leakage Audit

Boresight builds five complementary, report-grouped splits (`train` / `val` / `test`) under `data/trainset/`:

| Track | File Prefix | Records | Purpose |
| :--- | :--- | ---: | :--- |
| **1. SFT Chat** | `sft_chat_{train,val,test}.jsonl` | `17,158` | Grounded offensive/defensive analyst conversations with `#report_id` citations (`4,200/4,200` runtime triage alignment) |
| **2. Tool-Use SFT** | `tool_use_sft_{train,val,test}.jsonl` | `3,081` | Deterministic ReAct tool-calling trajectories (`6,010/6,010` schema-valid calls across all `16/16` tools) |
| **3. Embedding Triplets** | `embedding_triplets_{train,val,test}.jsonl` | `11,441` | De-leaked `(query, positive, hard_negative)` triplets (`0.00%` exact title-in-query leakage) |
| **4. CPT Corpus** | `cpt_corpus_{train,val,test}.jsonl` | `27,472` | Continued pretraining security write-ups, playbooks, and lateral technical prose (`0` taxonomy drift) |
| **5. DPO Pairs** | `dpo_pairs_{train,val,test}.jsonl` | `2,480` | Preference pairs (`2,479/2,480` unique length-matched `1.057x` hard-rejected negatives) |

Always verify `18/18` SHA-256 digests and `0` cross-split report-ID leakage before training:

```bash
BORESIGHT_OFFLINE=1 .venv/bin/python examples/08_trainset_and_lora/01_inspect_and_audit_trainset.py
```

---

## 2. QLoRA Hardware & VRAM Sizing (`Qwen2.5-Coder-3B-Instruct`)

| GPU VRAM | Precision / Method | Recommended Rank (`r`) | Batch x Grad Accum | Max Seq Len | Approx. Time (3 Epochs SFT) |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **8 GB** (RTX 3060 / 4060) | 4-bit NF4 QLoRA + gradient checkpointing | `8` (`q_proj, v_proj`) | `1 x 16` | `2048` | ~2.5 h |
| **12-16 GB** (RTX 4070 / T4 / A10G) | 4-bit NF4 QLoRA + paged AdamW 8-bit | `16` (`q,k,v,o`) | `2 x 8` | `4096` | ~1.4 h |
| **24 GB** (RTX 3090 / 4090 / L4) | bf16 LoRA (no 4-bit quantization loss) | `16` (`q,k,v,o,gate,up,down`) | `4 x 4` | `4096` | ~45 min |
| **48+ GB** (A6000 / A100 / H100) | bf16 LoRA + FlashAttention-2 | `32` (all linear projections) | `8 x 2` | `4096` | ~20 min |

> **Target-module note for ASMIE `.asml` export**: ASMIE `v0.4.0` applies zero-malloc LoRA deltas cleanly to attention projections (`q_proj`, `k_proj`, `v_proj`, `o_proj`). Start with `r=16, lora_alpha=32, target_modules=["q_proj", "k_proj", "v_proj", "o_proj"]` for compact adapters (`~8-18 MiB` `.asml`) and fast CPU hot-swap.

---

## 3. Stage 1: Assistant-Only Completion SFT (`TRL SFTTrainer`)

To avoid wasting capacity memorizing system prompts and `<untrusted_data nonce="...">` wrappers, mask loss strictly to **assistant completion tokens** (`DataCollatorForCompletionOnlyLM` on `<|im_start|>assistant\n` or `assistant_only_loss=True` in recent TRL):

```python
from datasets import load_dataset
from peft import LoraConfig
from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
from trl import DataCollatorForCompletionOnlyLM, SFTConfig, SFTTrainer
import torch

BASE_MODEL = "Qwen/Qwen2.5-Coder-3B-Instruct"

tok = AutoTokenizer.from_pretrained(BASE_MODEL)
tok.pad_token = tok.eos_token

ds = load_dataset(
    "json",
    data_files={
        "train": ["data/trainset/sft_chat_train.jsonl", "data/trainset/tool_use_sft_train.jsonl"],
        "val":   ["data/trainset/sft_chat_val.jsonl",   "data/trainset/tool_use_sft_val.jsonl"],
    },
)

def format_chatml(example):
    return tok.apply_chat_template(example["messages"], tokenize=False, add_generation_prompt=False)

bnb = BitsAndBytesConfig(
    load_in_4bit=True,
    bnb_4bit_quant_type="nf4",
    bnb_4bit_use_double_quant=True,
    bnb_4bit_compute_dtype=torch.bfloat16,
)
model = AutoModelForCausalLM.from_pretrained(BASE_MODEL, quantization_config=bnb, device_map="auto")

lora_cfg = LoraConfig(
    r=16,
    lora_alpha=32,
    lora_dropout=0.05,
    bias="none",
    task_type="CAUSAL_LM",
    target_modules=["q_proj", "k_proj", "v_proj", "o_proj"],
)

# Compute cross-entropy loss ONLY on assistant responses (ignore system & user context tokens)
collator = DataCollatorForCompletionOnlyLM(
    response_template="<|im_start|>assistant\n",
    tokenizer=tok,
)

trainer = SFTTrainer(
    model=model,
    tokenizer=tok,
    train_dataset=ds["train"],
    eval_dataset=ds["val"],
    peft_config=lora_cfg,
    formatting_func=format_chatml,
    data_collator=collator,
    args=SFTConfig(
        output_dir="out/boresight-sft-r16",
        num_train_epochs=2,
        per_device_train_batch_size=2,
        gradient_accumulation_steps=8,
        learning_rate=2e-4,
        lr_scheduler_type="cosine",
        warmup_ratio=0.05,
        bf16=True,
        max_seq_length=4096,
        eval_strategy="steps",
        eval_steps=200,
        save_strategy="steps",
        save_steps=200,
        load_best_model_at_end=True,
        logging_steps=25,
    ),
)
trainer.train()
trainer.save_model("out/boresight-sft-r16/final_peft")
```

You can also auto-generate Axolotl, Unsloth/TRL, and offline HF `datasets` scaffolding via:

```bash
BORESIGHT_OFFLINE=1 .venv/bin/python examples/08_trainset_and_lora/02_prepare_training_configs.py --out-dir /tmp/boresight-train
```

---

## 4. Stage 2 (Optional): DPO Alignment (`dpo_pairs_train.jsonl`)

After SFT converges, run 1 epoch of low-LR DPO (`beta=0.1`, `lr=5e-6`) on `data/trainset/dpo_pairs_train.jsonl` using TRL's `DPOTrainer` starting from `out/boresight-sft-r16/final_peft` to sharpen inline `#report_id` citation discipline and suppress hallucinated remediation claims.

---

## 5. Export PEFT Adapter to Cryptographic ASMIE `.asml`

Convert the trained HuggingFace PEFT adapter (`adapter_config.json` + `adapter_model.safetensors`) directly into ASMIE `v0.4.0`'s binary `.asml` format and capture its SHA-256 digest:

```bash
.venv/bin/python asmie/tools/convert_to_asmie.py \
  --export-lora out/boresight-sft-r16/final_peft \
  --out data/models/lora/boresight-sec-r16.asml \
  --sha256

# Record the SHA-256 hash for deployment pinning
sha256sum data/models/lora/boresight-sec-r16.asml
```

To test the exact `.asml` conversion + hot-swap pipeline on CPU right now without a GPU:

```bash
BORESIGHT_OFFLINE=1 .venv/bin/python examples/08_trainset_and_lora/04_asmie_lora_hotswap_demo.py
```

---

## 6. Held-Out `test` Evaluation Before Production Rollout

Never deploy an adapter without scoring base vs LoRA on held-out `test` splits (`sft_chat_test.jsonl` & `tool_use_sft_test.jsonl`) using HF Rust `tokenizers` + `ctx.generate_tokens(ids, stop_token_id=151645)`:

1. **Tool-Call JSON Validity**: verify 100% RFC 8259 validity and valid canonical `boresight_*` tool names on `tool_use_sft_test.jsonl`.
2. **Citation Grounding**: verify inline `#report_id` and `CVE-*` citations appear in the retrieved prompt context (zero ungrounded IDs).
3. **18-Class ENUM Accuracy**: verify `AsmieGrammar.enum(CLASS_ORDER)` classification stays >= base model on held-out report titles.
4. **Tamper Rejection**: confirm loading with a flipped `--lora-sha256` byte fails closed before serving requests.

---

## 7. Production Deployment with SHA-256 Pinning

```bash
export BORESIGHT_OFFLINE=1
export BORESIGHT_LORA_PATH="data/models/lora/boresight-sec-r16.asml"
export BORESIGHT_LORA_SHA256="<64-hex-sha256-from-step-5>"

.venv/bin/boresight serve --host 127.0.0.1 --port 8787 \
  --lora "$BORESIGHT_LORA_PATH" \
  --lora-sha256 "$BORESIGHT_LORA_SHA256"
```

Verify active adapter metadata via `GET /api/v1/system/health` (`asmie.lora.loaded == true` and matching `sha256`).
