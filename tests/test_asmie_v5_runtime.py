"""Synthetic QA suite for ASMIE v0.5.0 native acceleration wiring in Boresight v0.7.0.

Tests:
  1. Real `libasmie.so.0.5.0` ctypes load, ABI symbols, `accel_backend_name()`,
     `AsmieRadixCache`, `SpecTreeConfig`, `AdaptiveKvConfig`, and `SamplerExt`.
  2. `_chunk_utf8_bytes()` multibyte UTF-8 safety for 60 KiB chunking.
  3. `_AsmieSpecialTokenSplitter` across ChatML / Llama-3 / Gemma-3 / Phi-4
     special tokens, >65 KiB input chunking, and special-token decode stripping.
  4. `_NativeGrammarCacheManager` `.agrm` CRC32 disk cache, readonly skip, and
     bounded LRU eviction for JSON-Schema (32) and ENUM (64).
  5. `AsmieRuntime.generate_sync()` pool recycle isolation (`set_grammar_cache(None)`
     & `set_sampler_ext(None)` guaranteed in `finally:` even on error).
  6. `AsmieRadixCache` integration passing `full_ids[:-1]` (< full length) and
     graceful ring-wrap `AsmieError` skip tracking (`_radix_insert_skips`).
  7. `generate_speculative_tree()` stop-token interception, stop-token stripping,
     and live `spec_drafted` / `spec_accepted` / `spec_accept_rate` telemetry.
  8. `_build_sampler_ext()` DRY / Top-NSigma / XTC / DynaTemp / Mirostat v2 / DoLa
     flags and compat-API forwarding.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Optional, Sequence

import pytest

from conftest import REPO_ROOT


def _ensure_asmie_python() -> Any:
    py_dir = str(REPO_ROOT / "asmie" / "bindings" / "python")
    if py_dir not in sys.path:
        sys.path.insert(0, py_dir)
    import asmie  # type: ignore

    return asmie


@pytest.mark.synthetic
def test_real_libasmie_v050_ctypes_abi_and_radix_cache() -> None:
    """Verify the built ASMIE v0.5.0 shared library exposes every v0.5 acceleration symbol."""
    from boresight.config import _resolve_asmie_lib
    from boresight.engine.asmie_runtime import _has_asmie_v5

    lib_path = _resolve_asmie_lib(REPO_ROOT)
    assert lib_path.exists(), f"Expected built libasmie v0.5.0 at {lib_path}"

    os.environ["ASMIE_LIB_PATH"] = str(lib_path)
    asmie = _ensure_asmie_python()
    lib = asmie.load_library(lib_path)

    assert asmie.__version__ == "0.5.0"
    assert _has_asmie_v5(asmie) is True

    backend = asmie.accel_backend_name(lib=lib)
    assert isinstance(backend, str) and len(backend) > 0

    info = asmie.cpu_info(lib=lib)
    assert info.num_cores >= 1

    # Verify v0.5 constants & structs
    assert asmie.CTX_FLAG_REPACK_WEIGHTS != 0
    assert asmie.CTX_FLAG_FLASH_ATTN_V2 != 0
    assert asmie.SAMPLER_EXT_FLAG_DRY != 0
    assert asmie.SAMPLER_EXT_FLAG_TOP_NSIGMA != 0
    assert asmie.SAMPLER_EXT_FLAG_DOLA != 0

    # Exercise native AsmieRadixCache lifecycle (real C99 memory management)
    with asmie.AsmieRadixCache(max_bytes=16 * 1024 * 1024, lib_path=lib_path) as cache:
        st = cache.stats()
        assert st.active_entries == 0
        assert st.used_bytes == 0
        cache.clear()
        assert cache.stats().active_entries == 0


@pytest.mark.synthetic
def test_chunk_utf8_bytes_preserves_multibyte_boundaries() -> None:
    """Chunking >65 KiB UTF-8 payloads must never split 2/3/4-byte codepoints."""
    from boresight.engine.asmie_runtime import _chunk_utf8_bytes

    unit = "SSRF->IMDS 🔐 日本語 élan "
    text = unit * 4500
    assert len(text.encode("utf-8")) > 120_000

    chunks = _chunk_utf8_bytes(text, max_bytes=61440)
    assert len(chunks) >= 2
    assert all(len(c.encode("utf-8")) <= 61440 for c in chunks)
    assert "".join(chunks) == text


@pytest.mark.synthetic
def test_special_token_splitter_families_chunking_and_decode_stripping() -> None:
    """Verify _AsmieSpecialTokenSplitter handles ChatML/Llama3/Gemma3/Phi4 + >65KiB spans."""
    from boresight.engine.asmie_runtime import _AsmieSpecialTokenSplitter

    seen_chunks: List[int] = []

    class _FakeTokIdx:
        def tokenize(self, chunk: str, *, add_bos: bool = False) -> List[int]:
            b = chunk.encode("utf-8")
            seen_chunks.append(len(b))
            return [100 + (x % 50) for x in b[:8]]

        def detokenize_batch(self, ids: Sequence[int]) -> str:
            return "".join(f"t{i}" for i in ids)

    specials = {
        "<|im_start|>": 151644,
        "<|im_end|>": 151645,
        "<|begin_of_text|>": 128000,
        "<|eot_id|>": 128009,
        "<start_of_turn>": 105,
        "<end_of_turn>": 106,
        "<|system|>": 32006,
        "<|end|>": 32007,
    }
    splitter = _AsmieSpecialTokenSplitter(_FakeTokIdx(), specials)

    # ChatML / Llama3 / Gemma3 / Phi4 special tokens map directly to exact IDs
    chatml = splitter.encode("<|im_start|>system\nHi<|im_end|>\n")
    assert 151644 in chatml and 151645 in chatml
    assert chatml[0] == 151644

    llama3 = splitter.encode("<|begin_of_text|>hello<|eot_id|>")
    assert llama3[0] == 128000 and llama3[-1] == 128009

    gemma3 = splitter.encode("<start_of_turn>user\nhi<end_of_turn>")
    assert gemma3[0] == 105 and gemma3[-1] == 106

    phi4 = splitter.encode("<|system|>rules<|end|>")
    assert phi4[0] == 32006 and phi4[-1] == 32007

    # > 65 KiB text span is split into chunks <= 61440 bytes before tokenize()
    seen_chunks.clear()
    huge_prompt = "<|im_start|>user\n" + ("A" * 130_000) + "<|im_end|>"
    huge_ids = splitter.encode(huge_prompt)
    assert huge_ids[0] == 151644 and huge_ids[-1] == 151645
    assert len(seen_chunks) >= 3
    assert all(sz <= 61440 for sz in seen_chunks)

    # decode(skip_special_tokens=True) strips special token IDs cleanly
    decoded_clean = splitter.decode([151644, 101, 102, 151645], skip_special_tokens=True)
    assert decoded_clean == "t101t102"
    decoded_raw = splitter.decode([151644, 101, 151645], skip_special_tokens=False)
    assert "t151644" in decoded_raw and "t151645" in decoded_raw


@pytest.mark.synthetic
def test_native_grammar_cache_manager_disk_roundtrip_readonly_and_lru(tmp_path: Path) -> None:
    """Verify `.agrm` CRC32 disk cache, readonly guard, and bounded schema/enum LRUs."""
    from boresight.engine.asmie_runtime import _NativeGrammarCacheManager

    saved_paths: List[Path] = []

    class _FakeGrammarCache:
        def __init__(self, label: str) -> None:
            self.label = label
            self.closed = False

        def save_file(self, path: Path) -> None:
            p = Path(path)
            p.write_bytes(f"AGRM:{self.label}".encode("utf-8"))
            saved_paths.append(p)

        def close(self) -> None:
            self.closed = True

    class _FakeAsmieMod:
        GRAMMAR_JSON = 1
        GRAMMAR_ENUM = 2
        GRAMMAR_V5_JSON_SCHEMA = 3

        class AsmieGrammarCache:
            def __init__(self, model: Any, *, mode: int = 1, enum_choices: Optional[List[str]] = None) -> None:
                self.label = f"mode:{mode}:{','.join(enum_choices or [])}"
                self.closed = False

            def save_file(self, path: Path) -> None:
                p = Path(path)
                p.write_bytes(f"AGRM:{self.label}".encode("utf-8"))
                saved_paths.append(p)

            def close(self) -> None:
                self.closed = True

            @staticmethod
            def load_file(model: Any, path: Path) -> _FakeGrammarCache:
                return _FakeGrammarCache(f"loaded:{Path(path).name}")

            @staticmethod
            def from_spec(model: Any, kind: int, spec: str) -> _FakeGrammarCache:
                return _FakeGrammarCache(f"spec:{kind}:{spec[:24]}")

    fake_model = SimpleNamespace(_ptr=1)
    cache_dir = tmp_path / "agrm_cache"

    # Writable manager builds json_object & persists .agrm
    mgr = _NativeGrammarCacheManager(
        asmie_mod=_FakeAsmieMod,
        model=fake_model,
        cache_dir=cache_dir,
        model_sig="qwen_test",
        readonly=False,
    )
    g1 = mgr.get_json(require_object=True)
    assert g1 is not None
    assert mgr.disk_saves == 1
    assert len(saved_paths) == 1

    # Second manager with readonly=True loads persisted .agrm without writing
    mgr_ro = _NativeGrammarCacheManager(
        asmie_mod=_FakeAsmieMod,
        model=fake_model,
        cache_dir=cache_dir,
        model_sig="qwen_test",
        readonly=True,
    )
    g_loaded = mgr_ro.get_json(require_object=True)
    assert g_loaded is not None and g_loaded.label.startswith("loaded:")
    assert mgr_ro.disk_loads == 1 and mgr_ro.disk_saves == 0

    # Schema LRU bounded at 32 -> adding 35 distinct schemas evicts & closes oldest 3
    created_schemas: List[Any] = []
    for i in range(35):
        g = mgr.get_json_schema({"type": "object", "properties": {f"f{i}": {"type": "string"}}})
        assert g is not None
        created_schemas.append(g)
    assert len(mgr._schema_lru) == 32
    assert sum(1 for g in created_schemas if g.closed) == 3

    # Enum LRU bounded at 64 -> adding 67 distinct enums evicts & closes oldest 3
    created_enums: List[Any] = []
    for i in range(67):
        g = mgr.get_enum([f"CLASS_{i}", "OTHER"])
        assert g is not None
        created_enums.append(g)
    assert len(mgr._enum_lru) == 64
    assert sum(1 for g in created_enums if g.closed) == 3

    mgr.close()
    mgr_ro.close()


@pytest.mark.synthetic
def test_runtime_v5_radix_spec_tree_grammar_and_pool_recycle_isolation() -> None:
    """Verify full v0.5 path: RadixCache full_ids[:-1], ring-wrap skip, SpecTree stop-token
    interception, and guaranteed `set_grammar_cache(None)` / `set_sampler_ext(None)` cleanup."""
    from boresight.config import BoresightSettings
    from boresight.engine.asmie_runtime import AsmieRuntime

    cfg = BoresightSettings.from_env()
    rt = AsmieRuntime(settings=cfg)

    class _FakeAsmieError(RuntimeError):
        pass

    class _FakeSamplerExt:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    class _FakeSpecTreeConfig:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    class _FakeGrammar:
        complete = False

        @staticmethod
        def json(lib: Any = None) -> Any:
            return _FakeGrammar()

        @staticmethod
        def enum(choices: List[str], lib: Any = None) -> Any:
            return _FakeGrammar()

    class _FakeAsmieMod:
        __version__ = "0.5.0"
        AsmieError = _FakeAsmieError
        AsmieGrammar = _FakeGrammar
        SamplerExt = _FakeSamplerExt
        SpecTreeConfig = _FakeSpecTreeConfig
        SAMPLER_EXT_FLAG_TOP_NSIGMA = 1 << 0
        SAMPLER_EXT_FLAG_DRY = 1 << 1
        SAMPLER_EXT_FLAG_XTC = 1 << 2
        SAMPLER_EXT_FLAG_DYNATEMP = 1 << 3
        SAMPLER_EXT_FLAG_MIROSTAT_V2 = 1 << 4
        SAMPLER_EXT_FLAG_DOLA = 1 << 5

        @staticmethod
        def cpu_info() -> Any:
            return SimpleNamespace(arch_name="x86_64", num_cores=8, vlen_bytes=32, isa_features=["AVX2"], isa_flags=1)

        @staticmethod
        def frontier_backend_name() -> str:
            return "avx2-fma"

        @staticmethod
        def accel_backend_name() -> str:
            return "x86_64-avx2-fma"

    events: List[str] = []
    radix_restore_lens: List[int] = []
    insert_should_fail = {"flag": False}

    class _FakeRadixCache:
        def __init__(self) -> None:
            self._hits = 0
            self._misses = 0

        def restore(self, ctx: Any, prompt_ids: List[int]) -> int:
            radix_restore_lens.append(len(prompt_ids))
            self._hits += 1
            return min(20, len(prompt_ids))

        def insert(self, ctx: Any, prompt_ids: List[int]) -> None:
            if insert_should_fail["flag"]:
                raise _FakeAsmieError("ring wrapped")

        def stats(self) -> Any:
            return SimpleNamespace(
                active_entries=1,
                used_bytes=4096,
                hits=self._hits,
                misses=self._misses,
                evictions=0,
                tokens_saved=4,
            )

    class _FakeGrammarCache:
        pass

    class _FakeGrammarMgr:
        def get_json(self, *, require_object: bool = True) -> Any:
            return _FakeGrammarCache()

        def get_json_schema(self, schema: Dict[str, Any]) -> Any:
            return _FakeGrammarCache()

        def stats(self) -> Dict[str, Any]:
            return {"disk_loads": 0, "disk_saves": 1, "cache_hits": 2, "cache_misses": 1}

    class _FakeCtx:
        def __init__(self) -> None:
            self.raise_on_gen = False
            self._lib = None

        def reset_kv(self) -> None:
            events.append("reset_kv")

        def eval_batch(self, ids: Sequence[int], pos: int) -> None:
            events.append(f"eval_batch:{len(ids)}@{pos}")

        def perf(self) -> Any:
            return SimpleNamespace(
                prompt_tokens=5,
                prompt_time_ns=2_000_000,
                eval_tokens=2,
                eval_time_ns=4_000_000,
            )

        def set_grammar_cache(self, gc: Any) -> None:
            events.append(f"grammar:{'set' if gc is not None else 'none'}")

        def set_sampler_ext(self, se: Any) -> None:
            events.append(f"sampler_ext:{'set' if se is not None else 'none'}")

        def generate_speculative_tree(
            self,
            prompt_ids: List[int],
            *,
            on_token: Optional[Callable[[int, str], Any]] = None,
            **kwargs: Any,
        ) -> Any:
            if self.raise_on_gen:
                raise RuntimeError("simulated decode failure")
            emitted = [201, 202, 151645, 203]  # 151645 is <|im_end|> stop token
            kept: List[int] = []
            for tok in emitted:
                kept.append(tok)
                if on_token is not None and on_token(tok, "") is False:
                    break
            return kept, SimpleNamespace(total_drafted=8, total_accepted=6)

        def generate_tokens(self, prompt_ids: List[int], **kwargs: Any) -> List[int]:
            if self.raise_on_gen:
                raise RuntimeError("simulated decode failure")
            return [201, 202]

    class _FakeTok:
        def encode(self, text: str, *, add_special_tokens: bool = False) -> Any:
            # Return realistic token count proportional to text length (>= 24 tokens for system prompt)
            n = max(4, len(text) // 2)
            return SimpleNamespace(ids=list(range(10, 10 + n)))

        def decode(self, ids: List[int], skip_special_tokens: bool = True) -> str:
            mapping = {201: '{"ok":', 202: " true}", 151645: "<|im_end|>"}
            return "".join(mapping.get(i, "") for i in ids if not (skip_special_tokens and i == 151645))

    fake_ctx = _FakeCtx()
    rt._loaded = True
    rt._asmie = _FakeAsmieMod
    rt._v5_available = True
    rt._accel_backend = "x86_64-avx2-fma"
    rt._repack_weights_active = True
    rt._flash_attn_v2_active = True
    rt._adaptive_kv_active = True
    rt._tokenizer = _FakeTok()
    rt._active_tokenizer_backend = "asmie_tok_index"
    rt._active_grammar_backend = "asmie_grammar_cache_v5"
    rt._grammar_cache_mgr = _FakeGrammarMgr()
    rt._native_radix_cache = _FakeRadixCache()
    rt._stop_token_ids = {151645, 128009, 106, 32007}
    rt._contexts = [fake_ctx]
    rt._ctx_pool.put(fake_ctx)

    msgs = [
        {"role": "system", "content": "You are Boresight offline security analyst."},
        {"role": "user", "content": "Return JSON status."},
    ]

    # 1) Normal generation with JSON grammar + SpecTree + RadixCache + SamplerExt
    res = rt.generate_sync(
        msgs,
        max_tokens=48,
        json_mode=True,
        use_prefix_cache=True,
        speculative_tree=True,
        sampler_ext={"dry_multiplier": 0.9, "top_nsigma": 1.5},
    )
    assert res.text == '{"ok": true}'
    # Stop token 151645 must have been intercepted & stripped!
    assert 151645 not in res.token_ids
    assert res.spec_drafted == 8 and res.spec_accepted == 6
    assert res.spec_accept_rate == pytest.approx(0.75, abs=1e-4)
    assert res.prefix_cache_hit is True and res.prefix_cache_tokens == 20
    assert "asmie_grammar_cache" in res.grammar_backend
    # Radix restore MUST pass strictly fewer tokens than full prompt (<= len(full_ids) - 1)
    assert radix_restore_lens and radix_restore_lens[0] < res.prompt_tokens
    # Pool recycle MUST clear grammar & sampler_ext back to None
    assert "grammar:set" in events and "grammar:none" in events
    assert "sampler_ext:set" in events and "sampler_ext:none" in events

    # 2) Ring-wrap AsmieError on radix_cache.insert must be skipped gracefully
    insert_should_fail["flag"] = True
    msgs2 = [
        {"role": "system", "content": "You are Boresight offline security analyst with extra context."},
        {"role": "user", "content": "Second prompt to trigger checkpoint insert."},
    ]
    res2 = rt.generate_sync(msgs2, max_tokens=48, use_prefix_cache=True, speculative_tree=True)
    assert res2.text == '{"ok": true}'
    assert rt._radix_insert_skips >= 1

    # 3) Exception during decode MUST still reset grammar & sampler_ext to None in finally!
    events.clear()
    fake_ctx.raise_on_gen = True
    with pytest.raises(RuntimeError, match="simulated decode failure"):
        rt.generate_sync(
            msgs,
            max_tokens=48,
            json_mode=True,
            speculative_tree=True,
            sampler_ext={"dola_early_layer": 4},
        )
    assert "grammar:none" in events
    assert "sampler_ext:none" in events

    # 4) Verify health_info() exposes full ASMIE v0.5.0 Acceleration Matrix
    rt._model = SimpleNamespace(
        format_name="GGUF",
        config=SimpleNamespace(weight_dtype="Q4_0", n_layers=36, hidden_size=2048, vocab_size=151936),
    )
    info = rt.health_info()
    assert info["accel_backend"] == "x86_64-avx2-fma"
    assert info["repack_weights"] is True
    assert info["flash_attn_v2"] is True
    assert info["adaptive_kv"]["enabled"] is True
    assert info["tokenizer_backend"] == "asmie_tok_index"
    assert info["grammar_backend"] == "asmie_grammar_cache_v5"
    assert info["radix_cache"]["backend"] == "asmie_radix_cache_v5"
    assert info["radix_cache"]["hits"] >= 2
    assert info["radix_cache"]["insert_skips"] >= 1
    assert info["spec_tree"]["drafted"] >= 16
    assert info["spec_tree"]["accepted"] >= 12
    assert info["spec_tree"]["acceptance_rate"] == pytest.approx(0.75, abs=1e-4)
    assert "dry" in info["sampler_ext"]["supported"]


@pytest.mark.synthetic
def test_build_sampler_ext_bitmasks_and_validation() -> None:
    """Verify _build_sampler_ext builds exact C99 flags for DRY, Top-NSigma, XTC, DynaTemp, Mirostat v2, DoLa."""
    from boresight.engine.asmie_runtime import _build_sampler_ext

    class _FakeSamplerExt:
        def __init__(self, **kwargs: Any) -> None:
            for k, v in kwargs.items():
                setattr(self, k, v)

    class _FakeMod:
        SamplerExt = _FakeSamplerExt
        SAMPLER_EXT_FLAG_TOP_NSIGMA = 1 << 0
        SAMPLER_EXT_FLAG_DRY = 1 << 1
        SAMPLER_EXT_FLAG_XTC = 1 << 2
        SAMPLER_EXT_FLAG_DYNATEMP = 1 << 3
        SAMPLER_EXT_FLAG_MIROSTAT_V2 = 1 << 4
        SAMPLER_EXT_FLAG_DOLA = 1 << 5

    # Empty/zero config returns None (zero overhead)
    assert _build_sampler_ext(_FakeMod, {}, default_dry_multiplier=0.0) is None
    assert _build_sampler_ext(_FakeMod, {"dry_multiplier": 0.0}, default_dry_multiplier=0.8) is None

    se = _build_sampler_ext(
        _FakeMod,
        {
            "dry_multiplier": 0.85,
            "top_nsigma": 1.2,
            "xtc_probability": 0.3,
            "dynatemp_range": 0.4,
            "mirostat_tau": 5.0,
            "dola_early_layer": 6,
        },
        default_dry_multiplier=0.0,
    )
    assert se is not None
    expected_mask = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3) | (1 << 4) | (1 << 5)
    assert se.flags == expected_mask
    assert se.dry_multiplier == pytest.approx(0.85)
    assert se.top_nsigma == pytest.approx(1.2)
    assert se.dola_early_layer == 6
