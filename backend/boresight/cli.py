"""Boresight CLI (`boresight init|models|serve|mcp-stdio|search|hunt|enrich|ask|triage|add-doc|doctor|pack`)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import APP_NAME, __version__
from .config import BoresightSettings, EMBEDDER_PRESETS, KNOWN_MODEL_SHA256, reset_settings


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _cmd_models(args: argparse.Namespace) -> int:
    from .models import list_models, pull_models, verify_models

    settings = BoresightSettings.from_env()
    action = args.models_action
    profile = args.profile

    if action == "list":
        res = list_models(settings, profile=profile)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        print(f"=== {APP_NAME} Models (profile={profile}, dir={res['models_dir']}) ===")
        for r in res["artifacts"]:
            st = "PRESENT" if r["present"] else "MISSING"
            mb = r["expected_bytes"] / (1024 * 1024)
            print(f"[{st:<7}] {r['id']:<20} {mb:7.1f} MiB  {r['path']}")
        return 0

    if action == "verify":
        res = verify_models(settings, profile=profile, fast=args.fast)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"=== {APP_NAME} Model Verification (profile={profile}) ===")
            for r in res["artifacts"]:
                tag = "PASS" if r["ok"] else "FAIL"
                print(f"[{tag}] {r['id']:<20} {r['path']} ({r['bytes']:,} B)")
            print(f"\nOverall: {'VERIFIED' if res['passed'] else 'FAILED'}")
        return 0 if res["passed"] else 1

    if action == "pull":
        def _progress(label: str, done: int, total: int) -> None:
            if args.json:
                return
            pct = (100.0 * done / total) if total > 0 else 0.0
            sys.stderr.write(f"\r  downloading {label}: {done / (1024*1024):.1f}/{total / (1024*1024):.1f} MiB ({pct:5.1f}%)")
            sys.stderr.flush()

        try:
            res = pull_models(
                settings,
                profile=profile,
                force=args.force,
                dry_run=args.dry_run,
                progress_cb=None if args.json else _progress,
            )
        except Exception as exc:
            if args.json:
                print(json.dumps({"ok": False, "profile": profile, "error": str(exc)}, indent=2))
            else:
                sys.stderr.write(f"\nModel pull failed: {exc}\n")
            return 1
        if not args.json and not args.dry_run:
            sys.stderr.write("\n")
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            mode_lbl = "DRY-RUN PLAN" if args.dry_run else "PROVISIONING"
            print(f"=== {APP_NAME} Model {mode_lbl} (profile={profile}) ===")
            for r in res["artifacts"]:
                print(f"[{r['status'].upper():<19}] {r['id']:<20} -> {r['path']}")
        return 0 if res.get("ok") else 1

    sys.stderr.write(f"Unknown models action: {action}\n")
    return 2


def _cmd_init(args: argparse.Namespace) -> int:
    from .models import pull_models

    settings = BoresightSettings.from_env(db_path=args.db)
    profile = "embedder-only" if args.embedder_only else "full"
    steps: List[Dict[str, Any]] = []
    ok_all = True

    # 1) Check ASMIE lib availability (critical only for full profile)
    asmie_exists = settings.asmie_lib_path.exists()
    steps.append({
        "step": "check_asmie_lib",
        "ok": asmie_exists or args.embedder_only,
        "path": str(settings.asmie_lib_path),
        "hint": None if asmie_exists else "Run `make asmie` to compile libasmie.so (optional with --embedder-only).",
    })

    # 2) Pull verified model artifacts for the chosen profile
    try:
        pull_res = pull_models(
            settings,
            profile=profile,
            force=False,
            dry_run=args.dry_run,
        )
        steps.append({"step": "pull_models", "profile": profile, "ok": bool(pull_res.get("ok")), "detail": pull_res})
        if not pull_res.get("ok"):
            ok_all = False
    except Exception as exc:
        ok_all = False
        steps.append({"step": "pull_models", "profile": profile, "ok": False, "error": str(exc)})

    # 3) Import portable pack OR bootstrap seed corpus if requested
    if args.from_pack:
        if args.dry_run:
            steps.append({
                "step": "import_pack",
                "ok": True,
                "action": "dry_run",
                "source": args.from_pack,
                "target_db": str(settings.db_path),
            })
        else:
            try:
                mod = importlib.import_module("boresight.pipeline.pack_exporter")
                imp_res = mod.import_pack(args.from_pack, settings.db_path, overwrite=args.overwrite)
                steps.append({"step": "import_pack", "ok": True, "detail": imp_res})
            except Exception as exc:
                ok_all = False
                steps.append({"step": "import_pack", "ok": False, "error": str(exc)})
    elif args.seed_limit and args.seed_limit > 0:
        if args.dry_run:
            steps.append({
                "step": "seed_corpus",
                "ok": True,
                "action": "dry_run",
                "seed_limit": args.seed_limit,
                "target_db": str(settings.db_path),
            })
        else:
            try:
                from .ingest.runner import run_sync

                sync_res = run_sync(
                    db_path=settings.db_path,
                    limit_details=args.seed_limit,
                    skip_subdomains=True,
                )
                steps.append({"step": "seed_corpus", "ok": True, "detail": sync_res})
            except Exception as exc:
                ok_all = False
                steps.append({"step": "seed_corpus", "ok": False, "error": str(exc)})
    else:
        steps.append({
            "step": "database_check",
            "ok": settings.db_path.exists() or args.dry_run,
            "db_path": str(settings.db_path),
            "exists": settings.db_path.exists(),
            "hint": None if settings.db_path.exists() else "Pass --from-pack <pack_dir|archive> or --seed-limit 500 (or run `make sync`).",
        })

    # 4) Run doctor verification (non-destructive)
    doc_rc = 0
    if not args.dry_run:
        doc_ns = argparse.Namespace(
            db=str(settings.db_path),
            fast=True,
            json=True,
            embedder_only=args.embedder_only,
        )
        # Capture doctor result programmatically via helper
        doc_report = _run_doctor_checks(settings, fast=True, embedder_only=args.embedder_only)
        doc_rc = 0 if doc_report["ok"] else 1
        steps.append({"step": "doctor", "ok": doc_report["ok"], "report": doc_report})
        if not doc_report["ok"]:
            ok_all = False

    out = {
        "product": APP_NAME,
        "version": __version__,
        "profile": profile,
        "dry_run": args.dry_run,
        "ok": ok_all and doc_rc == 0,
        "steps": steps,
    }
    if args.json:
        print(json.dumps(out, indent=2, default=str))
    else:
        print(f"=== {APP_NAME} v{__version__} Bootstrap (profile={profile}, dry_run={args.dry_run}) ===")
        for s in steps:
            tag = "PASS" if s.get("ok") else "FAIL"
            extra = s.get("hint") or s.get("error") or s.get("action") or ""
            print(f"[{tag}] {s['step']}" + (f": {extra}" if extra else ""))
        print(f"\nOverall: {'READY' if out['ok'] else 'ACTION REQUIRED'}")
    return 0 if out["ok"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    if args.db:
        os.environ["BORESIGHT_DB"] = str(Path(args.db).expanduser().resolve())
    if args.lora:
        os.environ["BORESIGHT_LORA_PATH"] = str(Path(args.lora).expanduser().resolve())
    if args.lora_sha256:
        os.environ["BORESIGHT_LORA_SHA256"] = args.lora_sha256
    if args.threads:
        os.environ["BORESIGHT_THREADS"] = str(args.threads)
    if args.readonly:
        os.environ["BORESIGHT_READONLY"] = "1"
    reset_settings()
    uvicorn.run(
        "boresight.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=args.log_level,
    )
    return 0


def _cmd_mcp_stdio(args: argparse.Namespace) -> int:
    from .api.mcp import run_stdio_loop
    from .sdk import BoresightKB

    with BoresightKB(db_path=args.db, readonly=args.readonly) as kb:
        return run_stdio_loop(kb.tools)


def _cmd_search(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    with BoresightKB(db_path=args.db, readonly=True) as kb:
        res = kb.hybrid_search(
            args.query,
            scope=args.scope,
            source=args.source,
            mode=args.mode,
            rrf_k=args.rrf_k,
            alpha=args.alpha,
            topic=args.topic,
            program=args.program,
            min_severity=args.min_severity,
            status=args.status,
            limit=args.limit,
        )
    fmt = args.format
    if fmt == "json":
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0
    if fmt == "jsonl":
        for item in res["results"]:
            print(json.dumps(item, ensure_ascii=False))
        return 0
    if fmt == "md":
        src_hdr = f", source={args.source}" if args.source else ""
        print(f"# Boresight Search ({res['effective_mode']}{src_hdr}, {res['elapsed_ms']} ms): `{args.query}`\n")
        for i, h in enumerate(res["results"], 1):
            ident = f"#{h.get('report_id', h['id'])}" if h["scope"] in ("reports", "sections") else str(h.get("slug") or h["id"])
            tag = h.get("source") if h["scope"] == "techniques" and h.get("source") else h["scope"]
            print(f"{i}. **[{tag}] {ident}** - {h['title']} (rrf={h['rrf_score']:.4f})")
            if h.get("snippet"):
                print(f"   > {h['snippet'][:220].replace(chr(10), ' ')}\n")
        return 0

    src_hdr = f" | Source: {args.source}" if args.source else ""
    print(f"Mode: {res['effective_mode']} | Scope: {res['scope']}{src_hdr} | {res['elapsed_ms']} ms | {len(res['results'])} hits")
    print("-" * 100)
    for h in res["results"]:
        ident = f"#{h.get('report_id', h['id'])}" if h["scope"] in ("reports", "sections") else str(h.get("slug") or h["id"])
        prog = (h.get("program") or h.get("product") or h.get("source") or "")[:18]
        sev = (h.get("severity") or "-")[:8]
        title = (h.get("title") or "")[:54]
        print(f"{h['scope']:<11} {ident:<14} {sev:<8} {prog:<18} {h['rrf_score']:.4f}  {title}")
    return 0


def _cmd_hunt(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    techs: List[str] = []
    for raw in args.tech or []:
        for part in str(raw).split(","):
            s = part.strip()
            if s:
                techs.append(s)

    settings = BoresightSettings.from_env(db_path=args.db)
    with BoresightKB(db_path=settings.db_path, readonly=True, settings=settings) as kb:
        data = kb.hunt_target(
            args.target,
            focus=args.focus,
            technologies=techs or None,
            limit=args.limit,
        )
        if args.with_llm:
            from .engine.agent import ASK_SYSTEM_PROMPT, fence_untrusted
            from .engine.asmie_runtime import AsmieRuntime

            llm = AsmieRuntime(settings)
            try:
                if llm.available:
                    msgs = [
                        {"role": "system", "content": ASK_SYSTEM_PROMPT},
                        {
                            "role": "user",
                            "content": (
                                f"Produce a concise 5-bullet priority attack checklist for `{args.target}` "
                                "grounded strictly in this local dossier:\n\n"
                                + fence_untrusted(data["dossier_md"][:3200], source="hunt_dossier")
                            ),
                        },
                    ]
                    gen = llm.generate_sync(msgs, max_tokens=280, temperature=0.1)
                    data["llm_briefing"] = gen.text
                    data["dossier_md"] = data["dossier_md"] + "\n## Local ASMIE Briefing\n" + gen.text + "\n"
            finally:
                llm.close()

    output_text = json.dumps(data, indent=2, ensure_ascii=False) if args.format == "json" else data["dossier_md"]
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_text, encoding="utf-8")
        sys.stderr.write(f"Wrote hunt dossier to {out_path}\n")
    else:
        print(output_text, end="" if output_text.endswith("\n") else "\n")
    return 0


def _cmd_enrich(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    if args.file == "-":
        raw_bytes = sys.stdin.buffer.read()
    else:
        fpath = Path(args.file).expanduser().resolve()
        if not fpath.is_file():
            sys.stderr.write(f"File not found: {fpath}\n")
            return 1
        raw_bytes = fpath.read_bytes()

    with BoresightKB(db_path=args.db, readonly=True) as kb:
        try:
            data = kb.enrich_findings(
                raw_bytes,
                fmt=args.format,
                fail_on=args.fail_on,
                epss_threshold_pct=args.epss_threshold,
                limit=args.limit,
            )
        except ValueError as exc:
            sys.stderr.write(f"Enrichment error: {exc}\n")
            return 1

    if args.md_out:
        p = Path(args.md_out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(data["markdown"], encoding="utf-8")
    if args.json_out:
        p = Path(args.json_out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.sarif_out:
        p = Path(args.sarif_out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data["sarif"], indent=2, ensure_ascii=False), encoding="utf-8")

    if args.output_format == "json":
        print(json.dumps(data, indent=2, ensure_ascii=False))
    elif args.output_format == "sarif":
        print(json.dumps(data["sarif"], indent=2, ensure_ascii=False))
    else:
        print(data["markdown"], end="" if data["markdown"].endswith("\n") else "\n")

    # Exit code 2 on strict CI policy violation (per AGENTS.md contract)
    return 0 if data["summary"]["policy_passed"] else 2


def _cmd_ask(args: argparse.Namespace) -> int:
    from .engine.agent import run_ask_stream, run_ask_sync_payload
    from .engine.asmie_runtime import AsmieRuntime
    from .sdk import BoresightKB

    settings = BoresightSettings.from_env(db_path=args.db)
    with BoresightKB(db_path=settings.db_path, settings=settings) as kb:
        llm = AsmieRuntime(settings)
        try:
            if args.format == "json":
                payload = asyncio.run(
                    run_ask_sync_payload(
                        kb.tools,
                        llm,
                        question=args.question,
                        program=args.program,
                        topic=args.topic,
                        scope=args.scope,
                        mode=args.mode,
                        limit=args.limit,
                        max_tokens=args.max_tokens,
                    )
                )
                print(json.dumps(payload, indent=2, ensure_ascii=False))
                return 0

            async def _stream() -> int:
                async for ev in run_ask_stream(
                    kb.tools,
                    llm,
                    question=args.question,
                    program=args.program,
                    topic=args.topic,
                    scope=args.scope,
                    mode=args.mode,
                    limit=args.limit,
                    max_tokens=args.max_tokens,
                ):
                    if ev["event"] == "token":
                        sys.stdout.write(ev["data"]["text"])
                        sys.stdout.flush()
                    elif ev["event"] == "error":
                        sys.stderr.write(f"\n[error] {ev['data']['error']}\n")
                        return 1
                    elif ev["event"] == "done":
                        t = ev["data"]["telemetry"]
                        sys.stdout.write(
                            f"\n\n---\n[boresight · {t['model']} · {t['decode_tok_per_sec']} tok/s · "
                            f"{t['latency_ms']} ms · receipt={ev['data']['receipt_id']}]\n"
                        )
                return 0

            return asyncio.run(_stream())
        finally:
            llm.close()


def _cmd_triage(args: argparse.Namespace) -> int:
    from .engine.agent import run_triage
    from .engine.asmie_runtime import AsmieRuntime
    from .sdk import BoresightKB

    settings = BoresightSettings.from_env(db_path=args.db)
    desc = args.desc
    if args.desc_file:
        desc = Path(args.desc_file).read_text(encoding="utf-8")
    with BoresightKB(db_path=settings.db_path, settings=settings) as kb:
        llm = AsmieRuntime(settings)
        try:
            out = asyncio.run(
                run_triage(
                    kb.tools,
                    llm,
                    title=args.title,
                    description=desc,
                    program=args.program,
                    weakness=args.weakness,
                    severity_claim=args.severity,
                )
            )
        finally:
            llm.close()

    if args.draft:
        draft_md = out.get("finding_draft_md") or ""
        if args.out:
            p = Path(args.out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(draft_md, encoding="utf-8")
            sys.stderr.write(f"Wrote finding draft to {p}\n")
        else:
            print(draft_md, end="" if draft_md.endswith("\n") else "\n")
        return 0

    if args.format == "json":
        text_out = json.dumps(out, indent=2, ensure_ascii=False)
        if args.out:
            p = Path(args.out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text_out, encoding="utf-8")
        else:
            print(text_out)
        return 0

    b = out["estimated_bounty_usd"]
    lines = [
        f"# Pre-Report Triage: {args.title}",
        f"- Predicted Class: {out['predicted_class']} ({out['predicted_class_name']}) | CWE: {out['predicted_cwe'] or 'n/a'}",
        f"- Predicted Severity: {out['predicted_severity']}",
        f"- Duplicate Risk: {out['duplicate_risk']}% | Informative/N/A Risk: {out['informative_risk']}%",
        f"- Estimated Bounty: ${b['min']:,} - ${b['max']:,} (median ${b['median']:,})",
        f"\n## Summary\n{out['verdict_summary']}\n",
        "## Impact Strengthening Steps",
        *[f"- {s}" for s in out["impact_strengthening_steps"]],
    ]
    if out["nearest_neighbors"]:
        lines.append("\n## Nearest Disclosed Reports")
        for n in out["nearest_neighbors"][:5]:
            lines.append(f"- #{n['id']} {n['title']} ({n.get('program') or ''}, {n.get('severity') or 'n/a'})")
    lines.append(f"\nReceipt: {out['receipt']['receipt_id']} ({out['receipt']['receipt_hmac'][:16]}...)")
    rendered = "\n".join(lines) + "\n"
    if args.out:
        p = Path(args.out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


def _cmd_add_doc(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    fpath = Path(args.file).expanduser().resolve()
    if not fpath.is_file():
        sys.stderr.write(f"File not found: {fpath}\n")
        return 1
    content = fpath.read_text(encoding="utf-8")
    slug = args.slug or fpath.stem
    title = args.title
    if not title:
        for line in content.splitlines():
            if line.strip().startswith("#"):
                title = line.strip().lstrip("#").strip()
                break
        if not title:
            title = fpath.stem.replace("-", " ").replace("_", " ").title()
    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    with BoresightKB(db_path=args.db) as kb:
        doc = kb.add_custom_doc(
            slug=slug,
            title=title,
            content=content,
            program=args.program,
            vuln_class=args.vuln_class,
            severity=args.severity,
            tags=tags,
            source_path=str(fpath),
            embed=not args.no_embed,
        )
    print(json.dumps({"ok": True, "slug": doc["slug"], "id": doc["id"], "embedded": doc["embedded"]}, indent=2))
    return 0


def _cmd_pack(args: argparse.Namespace) -> int:
    try:
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
    except ModuleNotFoundError:
        sys.stderr.write("boresight.pipeline.pack_exporter is not installed.\n")
        return 1
    settings = BoresightSettings.from_env(db_path=args.db)
    action = args.pack_action
    extra = list(args.pack_args or [])

    if action == "verify":
        target = extra[0] if extra else str((settings.portable_dir or settings.data_dir / "portable") / "latest")
        res = mod.verify_pack(target)
        print(json.dumps(res, indent=2, default=str))
        return 0 if res.get("passed") else 1

    if action == "export":
        include_private = "--include-private" in extra
        pos = [x for x in extra if not x.startswith("--")]
        out_dir = pos[0] if pos else str(settings.portable_dir or (settings.data_dir / "portable"))
        res = mod.export_pack(settings.db_path, out_dir, exclude_private=not include_private)
        print(json.dumps(res, indent=2, default=str))
        return 0

    if action == "import":
        overwrite = "--overwrite" in extra
        pos = [x for x in extra if not x.startswith("--")]
        if not pos:
            sys.stderr.write("Usage: boresight pack import <pack_dir|archive.tar.gz|archive.zip> [target_db] [--overwrite]\n")
            return 1
        pack_dir = pos[0]
        target_db = pos[1] if len(pos) > 1 else str(settings.db_path)
        res = mod.import_pack(pack_dir, target_db, overwrite=overwrite)
        print(json.dumps(res, indent=2, default=str))
        return 0

    sys.stderr.write(f"Unknown pack action: {action}\n")
    return 1


def _run_doctor_checks(
    settings: BoresightSettings,
    *,
    fast: bool = False,
    embedder_only: bool = False,
) -> Dict[str, Any]:
    from .core.db import Database
    from .engine.asmie_runtime import AsmieRuntime
    from .engine.embeddings import OnnxEmbedder

    checks: List[Dict[str, Any]] = []
    ok_all = True

    def _add(name: str, ok: bool, detail: Any, critical: bool = True) -> None:
        nonlocal ok_all
        if critical and not ok:
            ok_all = False
        checks.append({"check": name, "ok": ok, "critical": critical, "detail": detail})

    # 1. Offline mode
    _add("offline_mode", settings.offline, {"BORESIGHT_OFFLINE": settings.offline}, critical=False)

    # 2. ASMIE shared library & CPU ISA (non-critical in --embedder-only mode)
    asmie_ok = False
    asmie_detail: Dict[str, Any] = {"lib_path": str(settings.asmie_lib_path)}
    try:
        rt = AsmieRuntime(settings)
        info = rt.health_info()
        cpu = info.get("cpu", {})
        asmie_ok = settings.asmie_lib_path.exists() and "error" not in cpu
        asmie_detail.update({"cpu": cpu, "threads": settings.threads, "kv_dtype": settings.kv_dtype})
    except Exception as exc:
        asmie_detail["error"] = str(exc)
    _add("asmie_v0.4.0", asmie_ok, asmie_detail, critical=not embedder_only)

    # 3. LLM GGUF + SHA-256 + HF Rust Tokenizer (non-critical in --embedder-only mode)
    llm_exists = settings.llm_model_path.exists()
    llm_detail: Dict[str, Any] = {
        "path": str(settings.llm_model_path),
        "bytes": settings.llm_model_path.stat().st_size if llm_exists else 0,
    }
    llm_ok = llm_exists
    if llm_exists and not fast:
        expected = KNOWN_MODEL_SHA256.get(settings.llm_model_path.name)
        actual = _sha256_file(settings.llm_model_path)
        llm_detail["sha256"] = actual
        if expected:
            llm_detail["sha256_match"] = (actual == expected)
            llm_ok = actual == expected
    _add("llm_gguf", llm_ok, llm_detail, critical=not embedder_only)

    tok_ok = False
    tok_detail: Dict[str, Any] = {"path": str(settings.llm_tokenizer_path)}
    if settings.llm_tokenizer_path.exists():
        try:
            from tokenizers import Tokenizer

            t = Tokenizer.from_file(str(settings.llm_tokenizer_path))
            ids = t.encode("<|im_start|>system\nhi<|im_end|>", add_special_tokens=False).ids
            tok_ok = len(ids) >= 3 and ids[0] == 151644 and ids[-1] == 151645
            tok_detail["vocab_size"] = t.get_vocab_size()
            tok_detail["chatml_specials_ok"] = tok_ok
        except Exception as exc:
            tok_detail["error"] = str(exc)
    _add("llm_hf_tokenizer", tok_ok, tok_detail, critical=not embedder_only)

    # 4. ONNX INT8 Embedder + SHA-256 + smoke encode
    emb = OnnxEmbedder(settings.embedder_dir, threads=min(4, settings.threads))
    emb_detail: Dict[str, Any] = {"dir": str(settings.embedder_dir), "model_id": emb.model_id}
    emb_ok = emb.available
    if emb.available:
        if not fast:
            preset = EMBEDDER_PRESETS.get(emb.name, {})
            expected = preset.get("sha256")
            actual = _sha256_file(emb.onnx_path)
            emb_detail["sha256"] = actual
            if expected:
                emb_detail["sha256_match"] = (actual == expected)
                emb_ok = actual == expected
        try:
            v = emb.encode(["SSRF metadata bypass"], is_query=True)
            emb_detail["smoke_shape"] = list(v.shape)
            emb_ok = emb_ok and (v.shape == (1, emb.dim))
        except Exception as exc:
            emb_ok = False
            emb_detail["error"] = str(exc)
    _add("onnx_embedder", emb_ok, emb_detail, critical=True)

    # 5. SQLite DB + FTS5 integrity
    db_exists = settings.db_path.exists()
    db_detail: Dict[str, Any] = {"path": str(settings.db_path), "exists": db_exists}
    db_ok = False
    if db_exists:
        try:
            with Database(settings.db_path, readonly=True, settings=settings) as db:
                qc = db.fetchone("PRAGMA quick_check")[0]
                fts_tables = [
                    r["name"]
                    for r in db.fetchall("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%_fts'")
                ]
                status = db.ingest_status()
                db_detail.update({
                    "quick_check": qc,
                    "fts_tables": len(fts_tables),
                    "reports": status["reports"]["total"],
                    "with_body": status["reports"]["with_body"],
                    "sections": status["sections"]["total"],
                    "techniques": status["techniques"]["total"],
                    "cves": status["cves"]["total"],
                    "embeddings": status["embeddings"]["counts"],
                })
                db_ok = qc == "ok" and len(fts_tables) >= 6
        except Exception as exc:
            db_detail["error"] = str(exc)
    _add("sqlite_database", db_ok, db_detail, critical=False if not db_exists else True)

    # 6. SPA bundle
    spa_ok = bool(settings.frontend_dist_dir and (settings.frontend_dist_dir / "index.html").exists())
    _add("frontend_spa", spa_ok, {"dist_dir": str(settings.frontend_dist_dir)}, critical=False)

    return {
        "product": APP_NAME,
        "version": __version__,
        "profile": "embedder-only" if embedder_only else "full",
        "ok": ok_all,
        "checks": checks,
    }


def _cmd_doctor(args: argparse.Namespace) -> int:
    settings = BoresightSettings.from_env(db_path=args.db)
    report = _run_doctor_checks(
        settings,
        fast=args.fast,
        embedder_only=args.embedder_only,
    )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"=== {APP_NAME} v{__version__} Doctor ({report['profile']}) ===")
        for c in report["checks"]:
            tag = "PASS" if c["ok"] else ("FAIL" if c["critical"] else "WARN")
            print(f"[{tag}] {c['check']}: {json.dumps(c['detail'], ensure_ascii=False)}")
        print(f"\nOverall: {'HEALTHY' if report['ok'] else 'ISSUES DETECTED'}")
    return 0 if report["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="boresight", description=f"{APP_NAME}: 100% local offensive-security intelligence engine")
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("models", help="List, verify SHA-256 digests, or download official local models")
    sp.add_argument("models_action", choices=["list", "verify", "pull"])
    sp.add_argument("--profile", default="full", choices=["full", "embedder-only", "bge", "all"])
    sp.add_argument("--force", action="store_true", help="Re-download artifacts even if already present and verified")
    sp.add_argument("--fast", action="store_true", help="Skip full SHA-256 hashing on verify")
    sp.add_argument("--dry-run", action="store_true", help="Print planned downloads without performing network I/O")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_models)

    sp = sub.add_parser("init", help="Guided 1-command bootstrap: models, optional pack import or seed corpus, and doctor")
    sp.add_argument("--db", default=None)
    sp.add_argument("--embedder-only", action="store_true", help="Lightweight 22 MiB MiniLM INT8 profile (no 1.86 GiB LLM GGUF)")
    sp.add_argument("--from-pack", default=None, help="Import a Portable Knowledge Pack directory, .tar.gz, or .zip archive")
    sp.add_argument("--overwrite", action="store_true", help="Overwrite existing database when importing a pack")
    sp.add_argument("--seed-limit", type=int, default=0, help="Optional initial HackerOne write-up sync count")
    sp.add_argument("--dry-run", action="store_true", help="Show bootstrap plan without downloading or mutating files")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_init)

    sp = sub.add_parser("serve", help="Start the local FastAPI server (Command Deck UI + MCP + OpenAI + Ollama + Anthropic + REST v1)")
    sp.add_argument("--host", default=os.environ.get("BORESIGHT_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("BORESIGHT_PORT", "8787")))
    sp.add_argument("--db", default=None)
    sp.add_argument("--readonly", action="store_true", help="Open SQLite DB in read-only mode (also via BORESIGHT_READONLY=1)")
    sp.add_argument("--lora", default=None, help="Optional .asml LoRA adapter path")
    sp.add_argument("--lora-sha256", default=None)
    sp.add_argument("--threads", type=int, default=None)
    sp.add_argument("--reload", action="store_true")
    sp.add_argument("--log-level", default="info")
    sp.set_defaults(func=_cmd_serve)

    sp = sub.add_parser("mcp-stdio", help="Run Boresight MCP server over stdin/stdout (zero TCP ports)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--readonly", action="store_true")
    sp.set_defaults(func=_cmd_mcp_stdio)

    sp = sub.add_parser("search", help="Run hybrid semantic + lexical search against the local KB")
    sp.add_argument("query")
    sp.add_argument("--db", default=None)
    sp.add_argument("--scope", default="all", choices=["all", "reports", "sections", "techniques", "cves", "custom_docs"])
    sp.add_argument("--source", default=None, help="Filter techniques by knowledge source (e.g. MITRE-ATTACK, OWASP-CheatSheets, PayloadsAllTheThings)")
    sp.add_argument("--mode", default="hybrid", choices=["hybrid", "semantic", "lexical"])
    sp.add_argument("--rrf-k", type=int, default=None)
    sp.add_argument("--alpha", type=float, default=None)
    sp.add_argument("--topic", default=None)
    sp.add_argument("--program", default=None)
    sp.add_argument("--min-severity", default=None)
    sp.add_argument("--status", default=None)
    sp.add_argument("--limit", type=int, default=10)
    sp.add_argument("--format", default="table", choices=["table", "json", "jsonl", "md"])
    sp.set_defaults(func=_cmd_search)

    sp = sub.add_parser("hunt", help="Generate a 1-command offline Target Attack Dossier")
    sp.add_argument("target", help='Target program, organization, or product name, e.g. "Shopify"')
    sp.add_argument("--db", default=None)
    sp.add_argument("--focus", default=None, help='Optional feature or bug class focus, e.g. "webhook SSRF"')
    sp.add_argument("--tech", action="append", default=[], help='Detected software version (repeatable or comma-separated), e.g. --tech "nginx 1.24"')
    sp.add_argument("--limit", type=int, default=8)
    sp.add_argument("--with-llm", action="store_true", help="Append a local ASMIE executive briefing to the dossier")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.add_argument("--out", default=None, help="Write output dossier to file")
    sp.set_defaults(func=_cmd_hunt)

    sp = sub.add_parser("enrich", help="Enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, or CycloneDX/SPDX SBOM offline")
    sp.add_argument("file", help="Path to scanner output or SBOM file (use '-' for stdin)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--format", default="auto", choices=["auto", "nuclei", "burp", "sarif", "nmap", "sbom"])
    sp.add_argument("--fail-on", default="none", choices=["none", "kev", "critical", "high", "medium", "low"])
    sp.add_argument("--epss-threshold", type=float, default=50.0)
    sp.add_argument("--limit", type=int, default=3)
    sp.add_argument("--output-format", default="md", choices=["md", "json", "sarif"])
    sp.add_argument("--md-out", default=None)
    sp.add_argument("--json-out", default=None)
    sp.add_argument("--sarif-out", default=None)
    sp.set_defaults(func=_cmd_enrich)

    sp = sub.add_parser("ask", help="Ask the 100% local ASMIE v0.4.0 security analyst")
    sp.add_argument("question")
    sp.add_argument("--db", default=None)
    sp.add_argument("--program", default=None)
    sp.add_argument("--topic", default=None)
    sp.add_argument("--scope", default="all")
    sp.add_argument("--mode", default="hybrid", choices=["hybrid", "semantic", "lexical"])
    sp.add_argument("--limit", type=int, default=6)
    sp.add_argument("--max-tokens", type=int, default=512)
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.set_defaults(func=_cmd_ask)

    sp = sub.add_parser("triage", help="Pre-submission bug bounty finding triage via ASMIE JSON mode")
    sp.add_argument("--title", required=True)
    sp.add_argument("--desc", default="")
    sp.add_argument("--desc-file", default=None)
    sp.add_argument("--db", default=None)
    sp.add_argument("--program", default=None)
    sp.add_argument("--weakness", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--draft", action="store_true", help="Output submission-ready Markdown finding draft")
    sp.add_argument("--out", default=None, help="Write triage verdict or finding draft to file")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.set_defaults(func=_cmd_triage)

    sp = sub.add_parser("add-doc", help="Ingest a private Markdown note into custom_docs + Int8 vectors")
    sp.add_argument("file")
    sp.add_argument("--db", default=None)
    sp.add_argument("--slug", default=None)
    sp.add_argument("--title", default=None)
    sp.add_argument("--program", default=None)
    sp.add_argument("--class", dest="vuln_class", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--tags", default="")
    sp.add_argument("--no-embed", action="store_true")
    sp.set_defaults(func=_cmd_add_doc)

    sp = sub.add_parser("pack", help="Export, verify, or import a 360-degree Portable Knowledge Pack")
    sp.add_argument("pack_action", choices=["export", "verify", "import"])
    sp.add_argument("--db", default=None)
    sp.add_argument("pack_args", nargs=argparse.REMAINDER)
    sp.set_defaults(func=_cmd_pack)

    sp = sub.add_parser("doctor", help="Verify ASMIE v0.4.0, model SHA-256, ONNX embedder, SQLite & FTS5")
    sp.add_argument("--db", default=None)
    sp.add_argument("--fast", action="store_true", help="Skip full 1.86 GiB GGUF SHA-256 hashing")
    sp.add_argument("--embedder-only", action="store_true", help="Pass when ONNX embedder + SQLite/FTS5 are healthy without LLM GGUF")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_doctor)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
