# 09 — Bare-Metal ASMIE v0.4.0 & Offline ONNX Embedder Recipes

> Talk straight to **`asmie/build/libasmie.so`** (`ISO C99` + hand-tuned `x86_64-avx2-fma` assembly), **HF Rust `tokenizers`**, and **offline INT8 ONNX embedders** — zero HTTP servers, zero Python inference frameworks, zero network calls.

---

## Mandatory Qwen2.5 / ASMIE v0.4.0 Operating Rules

Empirically calibrated on `data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf` (36 layers, 2048 hidden, 151,936 vocab):

1. **NEVER call `ctx.generate(str)` or `model.tokenize(str)` on Qwen2.5**:
   ASMIE's built-in C linear-scan BPE takes `~4.7 s` on Qwen2.5's 151K vocabulary.
   **ALWAYS** encode/decode via HF Rust `tokenizers` (`data/models/llm/qwen2.5-coder-3b-instruct.tokenizer.json`, **`~0.6 ms`**) and pass raw IDs to **`ctx.generate_tokens(ids, stop_token_id=151645)`**.
2. **Pin optimal CPU runtime parameters**:
   ```python
   ctx = asmie.AsmieContext(
       model,
       threads=6,           # Empirically optimal physical-core sweet spot on 8-core hosts
       kv_dtype="i8",       # Symmetric Int8 KV cache (~2x RAM reduction, <0.1% perplexity drift)
       max_seq_len=4096,
       max_batch_tokens=64,
       kv_sink_len=4,
   )
   ```
3. **Cache static system prompts with `ASPX` KV snapshots**:
   Evaluate the ChatML `<|im_start|>system\n...<|im_end|>\n` prefix once via `ctx.eval_batch(prefix_ids, 0)`, serialize the KV state with `blob = ctx.prefix_save()`, and restore it in milliseconds via `ctx.prefix_restore(blob)` before every turn.

---

## Runnable Examples in This Folder

| Script | What It Demonstrates |
|---|---|
| [`01_direct_asmie_and_aspx_cache.py`](./01_direct_asmie_and_aspx_cache.py) | Direct `libasmie.so` + `Qwen2.5-Coder-3B-Instruct Q4_0` + HF Rust `tokenizers`; prints CPU ISA (`AVX2`/`FMA`) and measures **Cold Prefill TTFT vs `ASPX` `prefix_save()`/`prefix_restore()` Warm TTFT speedup** and live `tok/s` |
| [`02_constrained_json_and_enum.py`](./02_constrained_json_and_enum.py) | Zero-malloc FSM constrained decoding on real disclosed HackerOne reports from `data/portable/latest/boresight.db`: **RFC 8259 `json_mode=True` / `AsmieGrammar.json()`** structured extraction AND **`AsmieGrammar.enum([...])`** closed-set 18-class taxonomy classification |
| [`03_swap_onnx_embedders.py`](./03_swap_onnx_embedders.py) | Live side-by-side benchmark & semantic accuracy comparison of BOTH provisioned offline INT8 ONNX embedders (`all-MiniLM-L6-v2` vs `bge-small-en-v1.5`, including BGE query-prefix ablation & Int8 quantization error check) |

### Quick Run Commands (from repo root)

```bash
# 1. Direct libasmie.so + ASPX KV prefix cache cold vs warm TTFT benchmark
.venv/bin/python examples/09_bare_metal_asmie/01_direct_asmie_and_aspx_cache.py

# 2. RFC 8259 JSON constrained extraction & 18-class ENUM classification on real H1 reports
.venv/bin/python examples/09_bare_metal_asmie/02_constrained_json_and_enum.py

# 3. Live side-by-side all-MiniLM-L6-v2 vs bge-small-en-v1.5 ONNX INT8 embedder benchmark
.venv/bin/python examples/09_bare_metal_asmie/03_swap_onnx_embedders.py
```

---

## Bare-Metal C / C++ Integration Recipe (`asmie/include/asmie/asmie.h`)

To embed ASMIE v0.4.0 directly in a C or C++ service linking against `asmie/build/libasmie.so`:

```c
#include <stdio.h>
#include <stdint.h>
#include "asmie/asmie.h"

int run_bare_metal_enum(const int32_t *prompt_ids, uint32_t n_prompt) {
    asmie_model_t model = {0};
    if (asmie_model_load_file(&model, "data/models/llm/qwen2.5-coder-3b-instruct-q4_0.gguf",
                              ASMIE_FMT_AUTO, 1 /* use_mmap */) != ASMIE_OK) {
        return 1;
    }

    asmie_ctx_params_t cp = asmie_ctx_default_params();
    cp.n_threads        = 6;
    cp.kv_dtype         = ASMIE_DTYPE_I8;
    cp.max_seq_len      = 4096;
    cp.max_batch_tokens = 64;
    cp.kv_sink_len      = 4;

    asmie_ctx_t *ctx = NULL;
    if (asmie_ctx_create(&ctx, &model, &cp) != ASMIE_OK) {
        asmie_model_free(&model);
        return 1;
    }

    /* Optional: zero-malloc RFC 8259 JSON or closed-set ENUM grammar FSM */
    static const char *const CLASSES[] = { "XSS", "SSRF", "SQLI", "RCE", "TRAV", "AUTH", "ACL", "OTHER" };
    asmie_grammar_t grammar;
    asmie_grammar_init_enum(&grammar, CLASSES, 8);

    asmie_gen_params_t gp = asmie_gen_default_params();
    gp.max_new_tokens       = 16;
    gp.stop_token_id        = 151645; /* Qwen2.5 <|im_end|> */
    gp.sampler.temperature  = 0.0f;
    gp.sampler.grammar      = &grammar;
    gp.sampler.grammar_tok  = &model.tokenizer;

    int32_t out_ids[16] = {0};
    uint32_t n_gen = 0;
    asmie_generate_tokens(ctx, prompt_ids, n_prompt, &gp, out_ids, &n_gen);

    asmie_ctx_destroy(ctx);
    asmie_model_free(&model);
    return 0;
}
```

Compile & link directly against `asmie/build/libasmie.so`:

```bash
gcc -O3 -std=c99 -Iasmie/include my_app.c -Lasmie/build -Wl,-rpath,'$ORIGIN/asmie/build' -lasmie -lm -lpthread -o my_app
```
