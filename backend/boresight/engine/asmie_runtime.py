"""Native 100% local ASMIE v0.4.0 LLM Runtime.

CRITICAL INVARIANTS (empirically verified on Qwen2.5-Coder-3B-Instruct Q4_0):
- NEVER call `ctx.generate(str)` or `model.tokenize(str)` (C linear-scan BPE takes 4.7s on 151K vocab).
- ALWAYS encode/decode with HF Rust `tokenizers` (`0.64 ms`) and call `ctx.generate_tokens(ids, stop_token_id=151645)`.
- Pin `threads=6`, `kv_dtype="i8"`, `max_seq_len=4096`, `max_batch_tokens=64`, `kv_sink_len=4`.
- Cache static system prompts via ASMIE `ASPX` prefix snapshots (`74.6x` TTFT speedup).
- Support `json_mode=True`, `AsmieGrammar.enum`, optional `.asml` LoRA hot-swap, and async SSE streaming.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import queue as std_queue
import re
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, AsyncIterator, Callable, Dict, List, Optional, Sequence

from ..config import BoresightSettings, get_settings

CHATML_IM_START = "<|im_start|>"
CHATML_IM_END = "<|im_end|>"
QWEN_IM_START_ID = 151644
QWEN_IM_END_ID = 151645
_CHATML_SPECIAL_RE = re.compile(r"<\|([^|>\n]{1,48})\|>")


def neutralize_chatml_tokens(text: str) -> str:
    """Prevent untrusted text from smuggling Qwen/ChatML special control tokens."""
    return _CHATML_SPECIAL_RE.sub(r"< |\1| >", text or "")


def format_chatml(messages: Sequence[Dict[str, str]], *, add_generation_prompt: bool = True) -> str:
    """Render OpenAI-style messages into Qwen2.5 ChatML format with control-token neutralization."""
    parts: List[str] = []
    for m in messages:
        role = neutralize_chatml_tokens(str(m.get("role", "user"))).strip() or "user"
        content = neutralize_chatml_tokens(str(m.get("content", "")))
        parts.append(f"{CHATML_IM_START}{role}\n{content}{CHATML_IM_END}\n")
    if add_generation_prompt:
        parts.append(f"{CHATML_IM_START}assistant\n")
    return "".join(parts)


def format_chatml_system_prefix(system_prompt: str) -> str:
    safe = neutralize_chatml_tokens(system_prompt)
    return f"{CHATML_IM_START}system\n{safe}{CHATML_IM_END}\n"


@dataclass
class GenerationResult:
    text: str
    token_ids: List[int]
    prompt_tokens: int
    completion_tokens: int
    latency_ms: int
    prefill_tok_per_sec: float
    decode_tok_per_sec: float
    prefix_cache_hit: bool
    finish_reason: str


class AsmieRuntime:
    """Lazy-loading, thread-safe ASMIE v0.4.0 bare-metal inference engine."""

    def __init__(self, settings: Optional[BoresightSettings] = None) -> None:
        self.settings = settings or get_settings()
        self._load_lock = threading.Lock()
        self._asmie: Any = None
        self._model: Any = None
        self._tokenizer: Any = None
        self._lora: Any = None
        self._ctx_pool: "std_queue.LifoQueue[Any]" = std_queue.LifoQueue()
        self._contexts: List[Any] = []
        self._loaded = False
        self._load_error: Optional[str] = None
        self._load_time_s: float = 0.0
        self._backend_name: Optional[str] = None
        self._active_isa: int = 0

        # ASPX prefix cache: sha256(prefix_text) -> (prefix_token_count, blob_bytes)
        self._prefix_lock = threading.Lock()
        self._prefix_cache: Dict[str, tuple[int, bytes]] = {}
        self._max_prefix_entries = 8

    @property
    def available(self) -> bool:
        return (
            self.settings.asmie_lib_path.exists()
            and self.settings.asmie_py_dir.exists()
            and self.settings.llm_model_path.exists()
            and self.settings.llm_tokenizer_path.exists()
        )

    @property
    def loaded(self) -> bool:
        return self._loaded

    def _import_asmie(self) -> Any:
        if self._asmie is not None:
            return self._asmie
        os.environ["ASMIE_LIB_PATH"] = str(self.settings.asmie_lib_path)
        py_dir = str(self.settings.asmie_py_dir)
        if py_dir not in sys.path:
            sys.path.insert(0, py_dir)
        import asmie  # type: ignore

        asmie.load_library(self.settings.asmie_lib_path)
        self._asmie = asmie
        return asmie

    def ensure_loaded(self) -> None:
        if self._loaded:
            return
        with self._load_lock:
            if self._loaded:
                return
            t0 = time.perf_counter()
            try:
                if not self.settings.asmie_lib_path.exists():
                    raise FileNotFoundError(f"libasmie.so not found at {self.settings.asmie_lib_path}")
                if not self.settings.llm_model_path.exists():
                    raise FileNotFoundError(f"LLM GGUF not found at {self.settings.llm_model_path}")
                if not self.settings.llm_tokenizer_path.exists():
                    raise FileNotFoundError(f"HF tokenizer not found at {self.settings.llm_tokenizer_path}")

                asmie = self._import_asmie()
                from tokenizers import Tokenizer

                tok = Tokenizer.from_file(str(self.settings.llm_tokenizer_path))
                model = asmie.AsmieModel(
                    self.settings.llm_model_path,
                    use_mmap=True,
                    verify_crc=False,
                    lib_path=self.settings.asmie_lib_path,
                )

                lora = None
                if self.settings.lora_path:
                    lora = self._load_lora_handle(
                        asmie, self.settings.lora_path, self.settings.lora_sha256
                    )

                pool_size = max(1, self.settings.ctx_pool_size)
                ctxs = []
                for _ in range(pool_size):
                    ctx = asmie.AsmieContext(
                        model,
                        threads=self.settings.threads,
                        kv_dtype=self.settings.kv_dtype,
                        max_seq_len=self.settings.max_seq_len,
                        max_batch_tokens=self.settings.max_batch_tokens,
                        kv_sink_len=self.settings.kv_sink_len,
                        turboquant_kv=self.settings.turboquant_kv,
                    )
                    if lora is not None:
                        ctx.attach_lora(lora)
                    ctxs.append(ctx)
                    self._ctx_pool.put(ctx)

                self._tokenizer = tok
                self._model = model
                self._lora = lora
                self._contexts = ctxs
                self._backend_name = ctxs[0].backend_name
                self._active_isa = ctxs[0].active_isa
                self._load_time_s = round(time.perf_counter() - t0, 4)
                self._load_error = None
                self._loaded = True
            except Exception as exc:
                self._load_error = str(exc)
                raise

    def _load_lora_handle(
        self,
        asmie: Any,
        lora_path: Path,
        expected_sha256: Optional[str] = None,
    ) -> Any:
        path = Path(lora_path).expanduser().resolve()
        if not path.is_file():
            raise FileNotFoundError(f"Configured LoRA adapter not found: {path}")
        clean_sha: Optional[str] = None
        if expected_sha256 is not None and str(expected_sha256).strip():
            clean_sha = str(expected_sha256).strip().lower()
            if len(clean_sha) != 64 or any(c not in "0123456789abcdef" for c in clean_sha):
                raise ValueError(
                    f"Invalid LoRA SHA-256 digest {expected_sha256!r}: expected 64 lowercase hex characters."
                )
        try:
            return asmie.AsmieLora(
                path,
                expected_sha256=clean_sha,
                lib_path=self.settings.asmie_lib_path,
            )
        except Exception as exc:
            if clean_sha:
                raise ValueError(
                    f"LoRA adapter SHA-256 verification or format check failed for {path.name} "
                    f"(expected sha256={clean_sha[:16]}...): {exc}"
                ) from exc
            raise ValueError(f"Failed to load LoRA adapter {path.name}: {exc}") from exc

    def verify_lora(self, lora_path: str | Path, expected_sha256: Optional[str] = None) -> Dict[str, Any]:
        """Load, verify SHA-256 integrity, and immediately close an `.asml` LoRA adapter."""
        asmie = self._import_asmie()
        lora = self._load_lora_handle(asmie, Path(lora_path), expected_sha256=expected_sha256)
        try:
            return {
                "path": str(Path(lora_path).expanduser().resolve()),
                "rank": int(lora.rank),
                "n_layers": int(lora.n_layers),
                "sha256": str(lora.sha256_hex),
                "verified": True,
            }
        finally:
            lora.close()

    def close(self) -> None:
        with self._load_lock:
            for ctx in self._contexts:
                try:
                    ctx.close()
                except Exception:
                    pass
            self._contexts.clear()
            while not self._ctx_pool.empty():
                try:
                    self._ctx_pool.get_nowait()
                except Exception:
                    break
            if self._lora is not None:
                try:
                    self._lora.close()
                except Exception:
                    pass
                self._lora = None
            if self._model is not None:
                try:
                    self._model.close()
                except Exception:
                    pass
                self._model = None
            self._prefix_cache.clear()
            self._loaded = False

    def encode(self, text: str) -> List[int]:
        self.ensure_loaded()
        return list(self._tokenizer.encode(text, add_special_tokens=False).ids)

    def decode(self, token_ids: Sequence[int]) -> str:
        self.ensure_loaded()
        return str(self._tokenizer.decode(list(token_ids), skip_special_tokens=True))

    def _get_or_build_prefix(self, ctx: Any, prefix_text: str) -> tuple[int, bytes, bool]:
        key = hashlib.sha256(prefix_text.encode("utf-8")).hexdigest()
        with self._prefix_lock:
            cached = self._prefix_cache.get(key)
        if cached is not None:
            return cached[0], cached[1], True

        prefix_ids = self.encode(prefix_text)
        if not prefix_ids:
            return 0, b"", False
        ctx.reset_kv()
        ctx.eval_batch(prefix_ids, 0)
        blob = ctx.prefix_save()
        with self._prefix_lock:
            if len(self._prefix_cache) >= self._max_prefix_entries:
                oldest = next(iter(self._prefix_cache))
                self._prefix_cache.pop(oldest, None)
            self._prefix_cache[key] = (len(prefix_ids), blob)
        return len(prefix_ids), blob, False

    def _trim_to_context(
        self,
        prompt_ids: List[int],
        prefix_len: int,
        max_tokens: int,
    ) -> tuple[List[int], int]:
        """Ensure prefix_len + len(prompt_ids) + max_tokens fits inside max_seq_len."""
        budget = self.settings.max_seq_len - 16
        avail_prompt = max(64, budget - prefix_len - min(max_tokens, budget // 3))
        if len(prompt_ids) > avail_prompt:
            # Preserve tail (latest user turn + assistant header) and head
            head = min(128, avail_prompt // 4)
            tail = avail_prompt - head
            prompt_ids = prompt_ids[:head] + prompt_ids[-tail:]
        eff_max = max(16, min(max_tokens, budget - prefix_len - len(prompt_ids)))
        return prompt_ids, eff_max

    def generate_sync(
        self,
        messages: Sequence[Dict[str, str]],
        *,
        max_tokens: int = 512,
        temperature: float = 0.15,
        top_p: float = 0.9,
        top_k: int = 40,
        repeat_penalty: float = 1.08,
        seed: int = 42,
        json_mode: bool = False,
        enum_choices: Optional[Sequence[str]] = None,
        use_prefix_cache: bool = True,
        on_text_chunk: Optional[Callable[[str], Optional[bool]]] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> GenerationResult:
        """Run synchronous bare-metal ASMIE v0.4.0 generation with HF Rust tokenizer & ASPX cache."""
        self.ensure_loaded()
        asmie = self._asmie

        # Split leading system message for ASPX prefix caching when eligible
        system_prefix_text: Optional[str] = None
        rest_messages = list(messages)
        if (
            use_prefix_cache
            and rest_messages
            and rest_messages[0].get("role") == "system"
            and len(rest_messages[0].get("content", "")) >= 120
        ):
            system_prefix_text = format_chatml_system_prefix(rest_messages[0]["content"])
            rest_messages = rest_messages[1:]

        ctx = self._ctx_pool.get()
        t0 = time.perf_counter()
        prefix_hit = False
        prefix_len = 0
        try:
            if system_prefix_text is not None:
                prefix_len, blob, prefix_hit = self._get_or_build_prefix(ctx, system_prefix_text)
                suffix_text = format_chatml(rest_messages, add_generation_prompt=True)
                prompt_ids = self.encode(suffix_text)
                if prefix_len + len(prompt_ids) >= self.settings.max_seq_len - 32:
                    # Fallback without prefix cache if system prompt alone is huge
                    system_prefix_text = None
                    prefix_len = 0
                    prefix_hit = False
                    ctx.reset_kv()
                    prompt_ids = self.encode(format_chatml(messages, add_generation_prompt=True))
                else:
                    ctx.prefix_restore(blob)
            else:
                ctx.reset_kv()
                prompt_ids = self.encode(format_chatml(messages, add_generation_prompt=True))

            prompt_ids, eff_max = self._trim_to_context(prompt_ids, prefix_len, max_tokens)

            grammar = None
            if enum_choices:
                grammar = asmie.AsmieGrammar.enum(list(enum_choices), lib=ctx._lib)
            elif json_mode:
                grammar = asmie.AsmieGrammar.json(lib=ctx._lib)

            emitted_ids: List[int] = []
            emitted_chars = 0
            finish_reason = "stop"

            def _on_tok(tid: int, _raw_piece: str) -> Optional[bool]:
                nonlocal emitted_chars, finish_reason
                if cancel_event is not None and cancel_event.is_set():
                    finish_reason = "cancelled"
                    return False
                emitted_ids.append(int(tid))
                if on_text_chunk is not None:
                    decoded = self._tokenizer.decode(emitted_ids, skip_special_tokens=True)
                    if not decoded.endswith("\ufffd") and len(decoded) > emitted_chars:
                        delta = decoded[emitted_chars:]
                        emitted_chars = len(decoded)
                        if on_text_chunk(delta) is False:
                            finish_reason = "cancelled"
                            return False
                if grammar is not None and grammar.complete:
                    return False
                return True

            perf_before = ctx.perf()
            gen_ids = ctx.generate_tokens(
                prompt_ids,
                max_tokens=eff_max,
                temperature=float(temperature),
                top_k=int(top_k),
                top_p=float(top_p),
                repeat_penalty=float(repeat_penalty),
                repeat_last_n=64,
                seed=int(seed),
                stop_token_id=QWEN_IM_END_ID,
                grammar=grammar,
                on_token=_on_tok,
            )
            perf_after = ctx.perf()

            final_text = self.decode(gen_ids)
            if on_text_chunk is not None and len(final_text) > emitted_chars:
                on_text_chunk(final_text[emitted_chars:])

            if finish_reason != "cancelled" and len(gen_ids) >= eff_max and (grammar is None or not grammar.complete):
                finish_reason = "length"

            d_prompt_tok = max(0, perf_after.prompt_tokens - perf_before.prompt_tokens)
            d_prompt_ns = max(0, perf_after.prompt_time_ns - perf_before.prompt_time_ns)
            d_eval_tok = max(0, perf_after.eval_tokens - perf_before.eval_tokens)
            d_eval_ns = max(0, perf_after.eval_time_ns - perf_before.eval_time_ns)
            latency_ms = int((time.perf_counter() - t0) * 1000)

            prefill_tps = round(d_prompt_tok / (d_prompt_ns / 1e9), 2) if d_prompt_ns > 0 else 0.0
            decode_tps = (
                round(d_eval_tok / (d_eval_ns / 1e9), 2)
                if d_eval_ns > 0
                else (round(len(gen_ids) / max(0.001, latency_ms / 1000.0), 2) if gen_ids else 0.0)
            )
            return GenerationResult(
                text=final_text,
                token_ids=list(gen_ids),
                prompt_tokens=prefix_len + len(prompt_ids),
                completion_tokens=len(gen_ids),
                latency_ms=latency_ms,
                prefill_tok_per_sec=prefill_tps,
                decode_tok_per_sec=decode_tps,
                prefix_cache_hit=prefix_hit,
                finish_reason=finish_reason,
            )
        finally:
            self._ctx_pool.put(ctx)

    async def generate_async(
        self,
        messages: Sequence[Dict[str, str]],
        **kwargs: Any,
    ) -> GenerationResult:
        loop = asyncio.get_running_loop()
        return await loop.run_in_executor(None, lambda: self.generate_sync(messages, **kwargs))

    async def generate_stream(
        self,
        messages: Sequence[Dict[str, str]],
        *,
        max_tokens: int = 512,
        temperature: float = 0.15,
        top_p: float = 0.9,
        top_k: int = 40,
        repeat_penalty: float = 1.08,
        seed: int = 42,
        json_mode: bool = False,
        use_prefix_cache: bool = True,
    ) -> AsyncIterator[Dict[str, Any]]:
        """Yield `{"type":"token","text":...}` events followed by `{"type":"done","result":GenerationResult}`."""
        loop = asyncio.get_running_loop()
        q: asyncio.Queue[Dict[str, Any]] = asyncio.Queue()
        cancel = threading.Event()

        def _worker() -> None:
            try:
                res = self.generate_sync(
                    messages,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    top_p=top_p,
                    top_k=top_k,
                    repeat_penalty=repeat_penalty,
                    seed=seed,
                    json_mode=json_mode,
                    use_prefix_cache=use_prefix_cache,
                    on_text_chunk=lambda chunk: (loop.call_soon_threadsafe(q.put_nowait, {"type": "token", "text": chunk}), True)[1],
                    cancel_event=cancel,
                )
                loop.call_soon_threadsafe(q.put_nowait, {"type": "done", "result": res})
            except BaseException as exc:
                loop.call_soon_threadsafe(q.put_nowait, {"type": "error", "error": str(exc)})

        fut = loop.run_in_executor(None, _worker)
        try:
            while True:
                item = await q.get()
                yield item
                if item["type"] in ("done", "error"):
                    break
        finally:
            cancel.set()
            try:
                await fut
            except Exception:
                pass

    def generate_json_sync(
        self,
        messages: Sequence[Dict[str, str]],
        *,
        max_tokens: int = 384,
        temperature: float = 0.0,
        use_prefix_cache: bool = True,
    ) -> tuple[Optional[Dict[str, Any]], GenerationResult]:
        res = self.generate_sync(
            messages,
            max_tokens=max_tokens,
            temperature=temperature,
            json_mode=True,
            use_prefix_cache=use_prefix_cache,
        )
        parsed = _extract_json_object(res.text)
        return parsed, res

    def classify_enum_sync(
        self,
        messages: Sequence[Dict[str, str]],
        choices: Sequence[str],
        *,
        max_tokens: int = 32,
        use_prefix_cache: bool = True,
    ) -> tuple[str, GenerationResult]:
        res = self.generate_sync(
            messages,
            max_tokens=max_tokens,
            temperature=0.0,
            enum_choices=choices,
            use_prefix_cache=use_prefix_cache,
        )
        cleaned = res.text.strip()
        return cleaned, res

    def health_info(self) -> Dict[str, Any]:
        cpu: Dict[str, Any] = {}
        try:
            asmie = self._import_asmie()
            ci = asmie.cpu_info()
            cpu = {
                "arch": ci.arch_name,
                "cores": ci.num_cores,
                "vlen_bytes": ci.vlen_bytes,
                "isa_features": list(ci.isa_features),
                "isa_mask": hex(ci.isa_flags),
                "frontier_backend": asmie.frontier_backend_name(),
                "asmie_version": asmie.__version__,
            }
        except Exception as exc:
            cpu = {"error": str(exc)}

        with self._prefix_lock:
            prefix_entries = len(self._prefix_cache)
            prefix_bytes = sum(len(b) for _, b in self._prefix_cache.values())

        model_info: Dict[str, Any] = {
            "id": self.settings.llm_model_id,
            "path": str(self.settings.llm_model_path),
            "exists": self.settings.llm_model_path.exists(),
            "tokenizer_exists": self.settings.llm_tokenizer_path.exists(),
        }
        if self._loaded and self._model is not None:
            cfg = self._model.config
            model_info.update({
                "format": self._model.format_name,
                "weight_dtype": cfg.weight_dtype,
                "n_layers": cfg.n_layers,
                "hidden_size": cfg.hidden_size,
                "vocab_size": cfg.vocab_size,
            })

        lora_info = {
            "configured": bool(self.settings.lora_path),
            "path": str(self.settings.lora_path) if self.settings.lora_path else None,
            "attached": self._lora is not None,
            "rank": self._lora.rank if self._lora is not None else None,
            "sha256": self._lora.sha256_hex if self._lora is not None else None,
        }

        return {
            "available": self.available,
            "loaded": self._loaded,
            "load_time_s": self._load_time_s,
            "load_error": self._load_error,
            "backend_name": self._backend_name,
            "threads": self.settings.threads,
            "kv_dtype": self.settings.kv_dtype,
            "max_seq_len": self.settings.max_seq_len,
            "max_batch_tokens": self.settings.max_batch_tokens,
            "kv_sink_len": self.settings.kv_sink_len,
            "turboquant_kv": self.settings.turboquant_kv,
            "ctx_pool_size": self.settings.ctx_pool_size,
            "aspx_prefix_cache": {"entries": prefix_entries, "bytes": prefix_bytes},
            "cpu": cpu,
            "model": model_info,
            "lora": lora_info,
        }


def _extract_json_object(raw: str) -> Optional[Dict[str, Any]]:
    s = (raw or "").strip()
    if not s:
        return None
    try:
        v = json.loads(s)
        return v if isinstance(v, dict) else None
    except Exception:
        pass
    start = s.find("{")
    end = s.rfind("}")
    if start >= 0 and end > start:
        try:
            v = json.loads(s[start : end + 1])
            return v if isinstance(v, dict) else None
        except Exception:
            return None
    return None


_DEFAULT_RUNTIME: Optional[AsmieRuntime] = None
_DEFAULT_RUNTIME_LOCK = threading.Lock()


def get_runtime() -> AsmieRuntime:
    global _DEFAULT_RUNTIME
    if _DEFAULT_RUNTIME is None:
        with _DEFAULT_RUNTIME_LOCK:
            if _DEFAULT_RUNTIME is None:
                _DEFAULT_RUNTIME = AsmieRuntime(get_settings())
    return _DEFAULT_RUNTIME
