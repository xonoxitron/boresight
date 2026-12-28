"""Boresight CLI (`boresight init|models|serve|mcp-stdio|sync|search|hunt|profile|enrich|diff|ask|triage|export|add-doc|doc|session|receipts|engagement|pack|backup|restore|doctor|completion`)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import json
import os
import re
import shutil
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import APP_NAME, __version__
from .config import BoresightSettings, EMBEDDER_PRESETS, KNOWN_MODEL_SHA256, reset_settings
from .models import PROFILES as MODEL_PROFILES_MAP
from .sdk import VALID_ECOSYSTEM_TARGETS, VALID_TRIAGE_TEMPLATES, _call_supported

_ENRICH_FORMAT_CHOICES: Tuple[str, ...] = (
    "auto",
    "nuclei",
    "burp",
    "sarif",
    "nmap",
    "sbom",
    "ebpf-sentinel",
    "metamorph",
    "bulkhead",
    "caplock",
    "shearwall",
    "trivy",
    "semgrep",
    "checkov",
    "checksec",
)
_FAIL_ON_CHOICES: Tuple[str, ...] = ("none", "kev", "critical", "high", "medium", "low")
_WATCH_EXTENSIONS: Tuple[str, ...] = (".jsonl", ".json", ".xml", ".sarif", ".yaml", ".yml")
_OFFICIAL_RELEASE_PREFIX = "https://github.com/xonoxitron/boresight/releases/"


# ---------------------------------------------------------------------------
# TTY-Width-Aware & NO_COLOR-Respecting ANSI Formatting Helpers
# ---------------------------------------------------------------------------


def _use_color(args: Optional[argparse.Namespace] = None) -> bool:
    if args is not None and getattr(args, "no_color", False):
        return False
    if os.environ.get("NO_COLOR") is not None and os.environ.get("NO_COLOR") != "":
        return False
    if "NO_COLOR" in os.environ and os.environ.get("NO_COLOR") == "":
        # Per no-color.org spec, empty NO_COLOR should not disable color, only non-empty.
        pass
    if os.environ.get("TERM", "").lower() == "dumb":
        return False
    try:
        return bool(sys.stdout.isatty())
    except Exception:
        return False


def _term_width(default: int = 100) -> int:
    try:
        cols = shutil.get_terminal_size((default, 24)).columns
    except Exception:
        cols = default
    return max(60, int(cols or default))


def _ansi(text: str, code: str, *, color: bool) -> str:
    if not color:
        return text
    return f"\033[{code}m{text}\033[0m"


def _sev_ansi(sev: str, *, color: bool) -> str:
    s = (sev or "-").strip()
    low = s.lower()
    if low in ("critical", "p0-kev", "fail", "broken", "new", "escalated"):
        return _ansi(s, "1;31", color=color)
    if low in ("high", "p1-high"):
        return _ansi(s, "31", color=color)
    if low in ("medium", "p2-med", "warn", "persisting"):
        return _ansi(s, "33", color=color)
    if low in ("low", "p3-info"):
        return _ansi(s, "36", color=color)
    if low in ("pass", "ok", "verified", "healthy", "ready", "fixed", "active"):
        return _ansi(s, "32", color=color)
    return s


def _clip(text: str, width: int) -> str:
    s = " ".join((text or "").splitlines()).strip()
    if width <= 0:
        return ""
    if len(s) <= width:
        return s
    if width <= 3:
        return s[:width]
    return s[: width - 3] + "..."


def _render_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    *,
    fixed_widths: Sequence[Optional[int]],
    flex_col: int,
    color: bool = False,
    style_col: Optional[Dict[int, Callable[[str], str]]] = None,
) -> str:
    """Render a terminal-width-aware table that dynamically expands the flex column."""
    width = _term_width(100)
    n_cols = len(headers)
    widths: List[int] = []
    for i in range(n_cols):
        fw = fixed_widths[i]
        if fw is not None:
            widths.append(fw)
        else:
            widths.append(len(headers[i]))

    # Distribute remaining horizontal terminal width into flex_col
    sep_total = 2 * (n_cols - 1)
    used_other = sum(w for idx, w in enumerate(widths) if idx != flex_col) + sep_total
    flex_w = max(24, width - used_other)
    widths[flex_col] = flex_w

    hdr_cells = [
        _ansi(f"{_clip(headers[i], widths[i]):<{widths[i]}}", "1", color=color)
        for i in range(n_cols)
    ]
    lines = ["  ".join(hdr_cells), "-" * min(width, sum(widths) + sep_total)]
    for row in rows:
        cells: List[str] = []
        for i in range(n_cols):
            raw_val = str(row[i] if i < len(row) else "")
            clipped = _clip(raw_val, widths[i])
            padded = f"{clipped:<{widths[i]}}"
            if style_col and i in style_col:
                padded = style_col[i](padded)
            cells.append(padded)
        lines.append("  ".join(cells))
    return "\n".join(lines)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _maybe_pin_engagement(
    kb: Any,
    engagement_slug: Optional[str],
    *,
    kind: str,
    title: str,
    payload: Any = None,
    ref_id: Optional[str] = None,
    content_md: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    if not engagement_slug or not engagement_slug.strip():
        return None
    slug = engagement_slug.strip()
    if kb.get_engagement(slug) is None:
        kb.create_engagement(slug=slug, name=slug)
        sys.stderr.write(f"[engagement] Auto-created engagement '{slug}'\n")
    art = kb.pin_engagement_artifact(
        slug,
        kind=kind,
        title=title,
        payload=payload,
        ref_id=ref_id,
        content_md=content_md,
    )
    sys.stderr.write(f"[engagement] Pinned {kind} artifact #{art.get('id')} to '{slug}'\n")
    return art


def _read_text_or_stdin(path_or_dash: str) -> str:
    if path_or_dash == "-":
        return sys.stdin.read()
    p = Path(path_or_dash).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    return p.read_text(encoding="utf-8")


def _read_bytes_or_stdin(path_or_dash: str) -> bytes:
    if path_or_dash == "-":
        return sys.stdin.buffer.read()
    p = Path(path_or_dash).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"File not found: {p}")
    return p.read_bytes()


# ---------------------------------------------------------------------------
# Portable Pack Pull Wrapper (Strict Verified SHA-256 / SHA256SUMS Only)
# ---------------------------------------------------------------------------


def _derive_official_sha256sums_url(eff_url: str, clean_tag: str, explicit_url: Optional[str]) -> Optional[str]:
    if not explicit_url or not explicit_url.strip():
        if clean_tag == "latest":
            return "https://github.com/xonoxitron/boresight/releases/latest/download/SHA256SUMS"
        return f"https://github.com/xonoxitron/boresight/releases/download/{clean_tag}/SHA256SUMS"
    if eff_url.startswith(_OFFICIAL_RELEASE_PREFIX) and "/" in eff_url:
        base_dir = eff_url.split("?", 1)[0].rsplit("/", 1)[0]
        return f"{base_dir}/SHA256SUMS"
    return None


def _pull_portable_pack_compat(
    settings: BoresightSettings,
    *,
    tag: str = "latest",
    url: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    sha256sums_url: Optional[str] = None,
    expected_manifest_sha256: Optional[str] = None,
    out_dir: Optional[str | Path] = None,
    do_import: bool = False,
    overwrite: bool = False,
    dry_run: bool = False,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, Any]:
    """Pull a Portable Knowledge Pack strictly via `models.pull_portable_pack` with cryptographic verification.

    Supports explicit 64-hex `expected_sha256` OR verified release `SHA256SUMS` lookup.
    Fails closed when neither is supplied (zero unverified download fallback).
    """
    from . import models as models_mod

    clean_tag = (tag or "latest").strip()
    eff_url = (
        url.strip()
        if url and url.strip()
        else (
            "https://github.com/xonoxitron/boresight/releases/latest/download/boresight-pack-latest.tar.gz"
            if clean_tag == "latest"
            else f"https://github.com/xonoxitron/boresight/releases/download/{clean_tag}/boresight-pack-{clean_tag}.tar.gz"
        )
    )
    dest_root = (
        Path(out_dir).expanduser().resolve()
        if out_dir
        else (settings.portable_dir or (settings.data_dir / "portable"))
    )
    archive_name = Path(eff_url.split("?", 1)[0]).name or f"boresight-pack-{clean_tag}.tar.gz"
    archive_path = dest_root / archive_name

    clean_sha = (expected_sha256 or "").strip().lower()
    eff_sums_url = (sha256sums_url or "").strip() or None
    if not clean_sha and not eff_sums_url:
        eff_sums_url = _derive_official_sha256sums_url(eff_url, clean_tag, url)

    res = dict(
        _call_supported(
            models_mod.pull_portable_pack,
            eff_url,
            dest_dir=dest_root,
            expected_sha256=clean_sha,
            sha256sums_url=eff_sums_url,
            expected_bytes=0,
            filename=archive_name,
            dry_run=dry_run,
            force=overwrite,
            progress_cb=progress_cb,
            settings=settings,
        )
    )
    res.setdefault("ok", True)
    res.setdefault("tag", clean_tag)
    res.setdefault("url", eff_url)
    resolved_arc = res.get("archive_path") or res.get("path") or str(archive_path)
    res["archive_path"] = str(resolved_arc)
    res["path"] = str(resolved_arc)
    if eff_sums_url:
        res.setdefault("sha256sums_url", eff_sums_url)
    if do_import and dry_run:
        res["will_import"] = True
        res["target_db"] = str(settings.db_path)
    if do_import and not dry_run and not res.get("imported"):
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
        imp_res = _call_supported(
            mod.import_pack,
            resolved_arc,
            settings.db_path,
            overwrite=overwrite,
            expected_manifest_sha256=expected_manifest_sha256,
            logos_dir=settings.logos_dir,
            subdomains_dir=settings.subdomains_dir,
            restore_assets=True,
        )
        res["import_result"] = imp_res
        res["imported"] = bool(imp_res.get("imported", True))
    return res


# ---------------------------------------------------------------------------
# Subcommand Handlers
# ---------------------------------------------------------------------------


def _cmd_models(args: argparse.Namespace) -> int:
    from .models import list_models, pull_models, verify_models

    settings = BoresightSettings.from_env()
    action = args.models_action
    profile = args.profile
    color = _use_color(args)

    if action == "list":
        res = list_models(settings, profile=profile)
        if args.json:
            print(json.dumps(res, indent=2))
            return 0
        print(f"=== {APP_NAME} Models (profile={profile}, dir={res['models_dir']}) ===")
        rows = [
            [
                "PRESENT" if r["present"] else "MISSING",
                r["id"],
                f"{r['expected_bytes'] / (1024 * 1024):6.1f} MiB",
                r["path"],
            ]
            for r in res["artifacts"]
        ]
        print(
            _render_table(
                ["STATUS", "ARTIFACT", "SIZE", "PATH"],
                rows,
                fixed_widths=[9, 36, 11, None],
                flex_col=3,
                color=color,
                style_col={0: lambda s: _ansi(s, "32" if "PRESENT" in s else "33", color=color)},
            )
        )
        return 0

    if action == "verify":
        res = verify_models(
            settings,
            profile=profile,
            fast=args.fast,
            allow_unpinned=bool(getattr(args, "allow_unpinned", False)),
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"=== {APP_NAME} Model Verification (profile={profile}) ===")
            for r in res["artifacts"]:
                tag = _sev_ansi("PASS" if r["ok"] else "FAIL", color=color)
                print(f"[{tag}] {r['id']:<38} {r['path']} ({r['bytes']:,} B)")
            overall = _sev_ansi("VERIFIED" if res["passed"] else "FAILED", color=color)
            print(f"\nOverall: {overall}")
        return 0 if res["passed"] else 1

    if action == "pull":
        def _progress(label: str, done: int, total: int) -> None:
            if args.json:
                return
            pct = (100.0 * done / total) if total > 0 else 0.0
            sys.stderr.write(
                f"\r  downloading {label}: {done / (1024 * 1024):.1f}/{total / (1024 * 1024):.1f} MiB ({pct:5.1f}%)"
            )
            sys.stderr.flush()

        try:
            res = pull_models(
                settings,
                profile=profile,
                force=args.force,
                dry_run=args.dry_run,
                allow_unpinned=bool(getattr(args, "allow_unpinned", False)),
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
                print(f"[{r['status'].upper():<19}] {r['id']:<38} -> {r['path']}")
        return 0 if res.get("ok") else 1

    sys.stderr.write(f"Unknown models action: {action}\n")
    return 2


def _cmd_init(args: argparse.Namespace) -> int:
    from .models import pull_models

    settings = BoresightSettings.from_env(db_path=args.db)
    profile = "embedder-only" if args.embedder_only else "full"
    steps: List[Dict[str, Any]] = []
    ok_all = True
    color = _use_color(args)

    # 0) Fail closed on unsigned custom --pull-pack BEFORE downloading multi-GiB models
    if getattr(args, "pull_pack", False) and not args.dry_run:
        clean_tag = (args.pack_tag or "latest").strip()
        eff_url = (
            args.pack_url.strip()
            if args.pack_url and args.pack_url.strip()
            else (
                "https://github.com/xonoxitron/boresight/releases/latest/download/boresight-pack-latest.tar.gz"
                if clean_tag == "latest"
                else f"https://github.com/xonoxitron/boresight/releases/download/{clean_tag}/boresight-pack-{clean_tag}.tar.gz"
            )
        )
        clean_sha = (getattr(args, "expected_sha256", None) or "").strip().lower()
        eff_sums_url = (getattr(args, "sha256sums_url", None) or "").strip() or _derive_official_sha256sums_url(
            eff_url, clean_tag, args.pack_url
        )
        if (not clean_sha or not re.fullmatch(r"[0-9a-f]{64}", clean_sha)) and not eff_sums_url:
            err_msg = (
                "pull_portable_pack requires a valid 64-character lowercase hex --expected-sha256 digest "
                "or --sha256sums-url when pulling from a custom non-official pack URL."
            )
            steps.append({"step": "pull_pack", "ok": False, "error": err_msg})
            out = {"ok": False, "profile": profile, "dry_run": False, "steps": steps}
            if args.json:
                print(json.dumps(out, indent=2))
            else:
                sys.stderr.write(f"Init failed: {err_msg}\n")
            return 1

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

    # 3) Pull portable pack, import local pack, OR bootstrap seed corpus if requested
    if getattr(args, "pull_pack", False):
        try:
            p_res = _pull_portable_pack_compat(
                settings,
                tag=args.pack_tag,
                url=args.pack_url,
                expected_sha256=getattr(args, "expected_sha256", None),
                sha256sums_url=getattr(args, "sha256sums_url", None),
                expected_manifest_sha256=args.expected_manifest_sha256,
                do_import=True,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
            )
            steps.append({
                "step": "pull_pack",
                "ok": bool(p_res.get("ok")),
                "action": "dry_run" if args.dry_run else "pulled_and_imported",
                "detail": p_res,
            })
            if not p_res.get("ok"):
                ok_all = False
        except Exception as exc:
            ok_all = False
            steps.append({"step": "pull_pack", "ok": False, "error": str(exc)})
    elif args.from_pack:
        if args.dry_run:
            steps.append({
                "step": "import_pack",
                "ok": True,
                "action": "dry_run",
                "source": args.from_pack,
                "expected_manifest_sha256": args.expected_manifest_sha256,
                "target_db": str(settings.db_path),
            })
        else:
            try:
                mod = importlib.import_module("boresight.pipeline.pack_exporter")
                imp_res = _call_supported(
                    mod.import_pack,
                    args.from_pack,
                    settings.db_path,
                    overwrite=args.overwrite,
                    expected_manifest_sha256=args.expected_manifest_sha256,
                    logos_dir=settings.logos_dir,
                    subdomains_dir=settings.subdomains_dir,
                    restore_assets=True,
                )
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
                "runner": "boresight.ingest.runner.run_phase_a",
                "target_db": str(settings.db_path),
            })
        else:
            try:
                from .ingest.runner import run_phase_a

                sync_res = run_phase_a(settings.db_path, seed_details=args.seed_limit)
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
            "hint": (
                None
                if settings.db_path.exists()
                else "Pass --pull-pack, --from-pack <pack_dir|archive>, or --seed-limit 250 (or run `make sync`)."
            ),
        })

    # 4) Run doctor verification (non-destructive)
    doc_rc = 0
    if not args.dry_run:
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
            tag = _sev_ansi("PASS" if s.get("ok") else "FAIL", color=color)
            extra = s.get("hint") or s.get("error") or s.get("action") or ""
            print(f"[{tag}] {s['step']}" + (f": {extra}" if extra else ""))
        overall = _sev_ansi("READY" if out["ok"] else "ACTION REQUIRED", color=color)
        print(f"\nOverall: {overall}")
    return 0 if out["ok"] else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    ssl_cert = getattr(args, "ssl_certfile", None)
    ssl_key = getattr(args, "ssl_keyfile", None)
    ssl_ca = getattr(args, "ssl_ca_certs", None)
    if bool(ssl_cert) != bool(ssl_key):
        sys.stderr.write("Error: --ssl-certfile and --ssl-keyfile must be provided together.\n")
        return 2

    if args.db:
        os.environ["BORESIGHT_DB"] = str(Path(args.db).expanduser().resolve())
    if getattr(args, "state_db", None):
        os.environ["BORESIGHT_STATE_DB"] = str(Path(args.state_db).expanduser().resolve())
    if args.lora:
        os.environ["BORESIGHT_LORA_PATH"] = str(Path(args.lora).expanduser().resolve())
    if args.lora_sha256:
        os.environ["BORESIGHT_LORA_SHA256"] = args.lora_sha256
    if args.threads:
        os.environ["BORESIGHT_THREADS"] = str(args.threads)
    if args.readonly:
        os.environ["BORESIGHT_READONLY"] = "1"
    if getattr(args, "sandbox", False):
        os.environ["BORESIGHT_ASMIE_SANDBOX"] = "1"
        os.environ["BORESIGHT_SANDBOX"] = "1"
    trusted_proxies = (getattr(args, "trusted_proxies", None) or "").strip()
    if trusted_proxies:
        os.environ["BORESIGHT_TRUSTED_PROXIES"] = trusted_proxies
    reset_settings()

    run_kwargs: Dict[str, Any] = {
        "factory": True,
        "reload": args.reload,
        "log_level": args.log_level,
        "timeout_graceful_shutdown": 20,
    }
    uds_path = (getattr(args, "uds", None) or "").strip()
    if uds_path:
        run_kwargs["uds"] = str(Path(uds_path).expanduser())
    else:
        run_kwargs["host"] = args.host
        run_kwargs["port"] = args.port
    if ssl_cert and ssl_key:
        run_kwargs["ssl_certfile"] = str(Path(ssl_cert).expanduser().resolve())
        run_kwargs["ssl_keyfile"] = str(Path(ssl_key).expanduser().resolve())
    if ssl_ca:
        run_kwargs["ssl_ca_certs"] = str(Path(ssl_ca).expanduser().resolve())
    if trusted_proxies:
        run_kwargs["proxy_headers"] = True
        run_kwargs["forwarded_allow_ips"] = trusted_proxies

    uvicorn.run("boresight.main:create_app", **run_kwargs)
    return 0


def _cmd_mcp_stdio(args: argparse.Namespace) -> int:
    from .api.mcp import run_stdio_loop
    from .sdk import BoresightKB

    if getattr(args, "state_db", None):
        os.environ["BORESIGHT_STATE_DB"] = str(Path(args.state_db).expanduser().resolve())
    if getattr(args, "sandbox", False):
        os.environ["BORESIGHT_ASMIE_SANDBOX"] = "1"
        os.environ["BORESIGHT_SANDBOX"] = "1"
    profile = str(getattr(args, "profile", None) or os.environ.get("BORESIGHT_MCP_PROFILE") or "full").strip().lower()
    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=args.readonly,
    ) as kb:
        return run_stdio_loop(kb.tools, profile=profile)


def _cmd_sync(args: argparse.Namespace) -> int:
    """Opt-in incremental delta threat-intel sync (`boresight sync --delta --online`)."""
    from .ingest.delta_sync import VALID_DELTA_FEEDS, run_delta_sync

    settings = BoresightSettings.from_env(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
    )
    if not getattr(args, "delta", False):
        sys.stderr.write(
            "Error: specify --delta (`boresight sync --delta --online` or `--dry-run`). "
            "For full corpus builds, run `bash scripts/sync_corpus.sh --full`.\n"
        )
        return 2

    feeds_raw = getattr(args, "feeds", None) or ",".join(VALID_DELTA_FEEDS)
    feeds = [f.strip().lower() for f in str(feeds_raw).split(",") if f.strip()]
    try:
        res = run_delta_sync(
            settings.db_path,
            state_db_path=settings.state_db_path,
            online=bool(getattr(args, "online", False)),
            feeds=feeds,
            window_hours=int(getattr(args, "window_hours", 24)),
            source_dir=getattr(args, "source_dir", None),
            dry_run=bool(getattr(args, "dry_run", False)),
            settings=settings,
        )
    except PermissionError as exc:
        sys.stderr.write(f"Offline Guard: {exc}\n")
        return 2
    except ValueError as exc:
        sys.stderr.write(f"Invalid sync argument: {exc}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"Delta sync failed: {exc}\n")
        return 1

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2, ensure_ascii=False, default=str))
    else:
        if res.get("dry_run"):
            print(
                f"[dry-run] Planned delta sync ({', '.join(res['feeds'])}, window={res['window_hours']}h, "
                f"overlay={res['target_overlay_db']}, network_calls=0)"
            )
        else:
            rcpt = res.get("receipt") or {}
            print(
                f"[boresight sync] mode={res['mode']} items={res['items_upserted']} "
                f"(kev={res['kev_upserted']}, epss={res['epss_updated']}, nvd={res['nvd_upserted']}, osv={res['osv_upserted']}) "
                f"sha256={str(res['delta_sha256'])[:16]} receipt={rcpt.get('receipt_id') or 'none'}"
            )
    return 0


def _cmd_search(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    color = _use_color(args)
    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=True,
    ) as kb:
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
            ident = (
                f"#{h.get('report_id', h['id'])}"
                if h["scope"] in ("reports", "sections")
                else str(h.get("slug") or h["id"])
            )
            tag = h.get("source") if h["scope"] == "techniques" and h.get("source") else h["scope"]
            print(f"{i}. **[{tag}] {ident}** - {h['title']} (rrf={h['rrf_score']:.4f})")
            if h.get("snippet"):
                print(f"   > {h['snippet'][:220].replace(chr(10), ' ')}\n")
        return 0

    src_hdr = f" | Source: {args.source}" if args.source else ""
    print(
        f"Mode: {res['effective_mode']} | Scope: {res['scope']}{src_hdr} | "
        f"{res['elapsed_ms']} ms | {len(res['results'])} hits"
    )
    rows: List[List[str]] = []
    for h in res["results"]:
        ident = (
            f"#{h.get('report_id', h['id'])}"
            if h["scope"] in ("reports", "sections")
            else str(h.get("slug") or h["id"])
        )
        prog = str(h.get("program") or h.get("product") or h.get("source") or "-")
        sev = str(h.get("severity") or "-")
        rows.append([str(h["scope"]), ident, sev, prog, f"{h['rrf_score']:.4f}", str(h.get("title") or "")])
    print(
        _render_table(
            ["SCOPE", "ID", "SEV", "PROGRAM/SOURCE", "SCORE", "TITLE"],
            rows,
            fixed_widths=[11, 14, 8, 18, 6, None],
            flex_col=5,
            color=color,
            style_col={2: lambda s: _sev_ansi(s, color=color)},
        )
    )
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
    engagement = getattr(args, "engagement", None)
    readonly = not bool(engagement)
    with BoresightKB(
        db_path=settings.db_path,
        state_db_path=getattr(args, "state_db", None),
        readonly=readonly,
        settings=settings,
    ) as kb:
        data = dict(
            kb.hunt_target(
                args.target,
                focus=args.focus,
                technologies=techs or None,
                limit=args.limit,
            )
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

        if engagement:
            _maybe_pin_engagement(
                kb,
                engagement,
                kind="hunt",
                title=f"Hunt Dossier: {args.target}" + (f" ({args.focus})" if args.focus else ""),
                payload={"target": args.target, "focus": args.focus, "summary": data.get("summary")},
                content_md=data.get("dossier_md"),
            )

    output_text = json.dumps(data, indent=2, ensure_ascii=False) if args.format == "json" else data["dossier_md"]
    if args.out:
        out_path = Path(args.out).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(output_text, encoding="utf-8")
        sys.stderr.write(f"Wrote hunt dossier to {out_path}\n")
    else:
        print(output_text, end="" if output_text.endswith("\n") else "\n")
    return 0


def _watch_enrich_dir(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    watch_dir = Path(args.watch).expanduser().resolve()
    if not watch_dir.is_dir():
        sys.stderr.write(f"Watch directory not found: {watch_dir}\n")
        return 1

    color = _use_color(args)
    engagement = getattr(args, "engagement", None)
    readonly = not bool(engagement)
    seen: Dict[Path, Tuple[int, int]] = {}
    pending_settle: Dict[Path, Tuple[int, int]] = {}
    interval = max(0.2, float(getattr(args, "interval", 2.0) or 2.0))
    run_once = bool(getattr(args, "once", False))
    any_violation = False

    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=readonly,
    ) as kb:
        try:
            while True:
                candidates = sorted(
                    p
                    for p in watch_dir.iterdir()
                    if p.is_file() and p.suffix.lower() in _WATCH_EXTENSIONS
                )
                live_set = set(candidates)
                for gone in list(pending_settle.keys()):
                    if gone not in live_set:
                        pending_settle.pop(gone, None)

                for fpath in candidates:
                    try:
                        st = fpath.stat()
                    except OSError:
                        continue
                    sig = (st.st_mtime_ns, st.st_size)
                    if seen.get(fpath) == sig or st.st_size == 0:
                        pending_settle.pop(fpath, None)
                        continue
                    # 2-tick mtime/size settle check to avoid parsing partially flushed scanner files
                    if run_once:
                        time.sleep(min(interval, 0.1))
                        try:
                            st2 = fpath.stat()
                        except OSError:
                            continue
                        sig2 = (st2.st_mtime_ns, st2.st_size)
                        if sig2 != sig:
                            time.sleep(min(interval, 0.1))
                            try:
                                st3 = fpath.stat()
                            except OSError:
                                continue
                            sig = (st3.st_mtime_ns, st3.st_size)
                            if sig != sig2 or st3.st_size == 0:
                                continue
                    else:
                        if pending_settle.get(fpath) != sig:
                            pending_settle[fpath] = sig
                            continue
                        pending_settle.pop(fpath, None)

                    seen[fpath] = sig
                    try:
                        raw = fpath.read_bytes()
                        data = kb.enrich_findings(
                            raw,
                            fmt=args.format,
                            fail_on=args.fail_on,
                            epss_threshold_pct=args.epss_threshold,
                            limit=args.limit,
                        )
                    except Exception as exc:
                        sys.stderr.write(f"[watch] skipped {fpath.name}: {exc}\n")
                        continue

                    summ = data["summary"]
                    if not summ.get("policy_passed", True):
                        any_violation = True
                    alerts = [
                        f for f in data.get("findings") or [] if f.get("priority") in ("P0-KEV", "P1-HIGH")
                    ]
                    if args.output_format == "json":
                        print(
                            json.dumps(
                                {
                                    "file": str(fpath),
                                    "summary": summ,
                                    "priority_alerts": alerts,
                                },
                                ensure_ascii=False,
                            ),
                            flush=True,
                        )
                    else:
                        gate = _sev_ansi(
                            "PASS" if summ["policy_passed"] else "FAIL", color=color
                        )
                        print(
                            f"[watch] {fpath.name} ({summ['format_detected']}) | "
                            f"total={summ['total_findings']} P0={summ['p0_kev']} P1={summ['p1_high']} "
                            f"KEV={summ['kev_matches']} gate={gate}",
                            flush=True,
                        )
                        for al in alerts:
                            badge = _sev_ansi(str(al["priority"]), color=color)
                            tgt = f" @ {al['target']}" if al.get("target") else ""
                            print(f"  -> [{badge}] {al['title']}{tgt}", flush=True)

                    if engagement:
                        _maybe_pin_engagement(
                            kb,
                            engagement,
                            kind="enrich",
                            title=f"Watch Enrich: {fpath.name}",
                            payload={"file": str(fpath), "summary": summ},
                            content_md=data.get("markdown"),
                        )

                if run_once:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            sys.stderr.write("\n[watch] Stopped.\n")
            return 0

    return 2 if (run_once and any_violation) else 0


def _cmd_enrich(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    if getattr(args, "watch", None):
        return _watch_enrich_dir(args)

    if not args.file:
        sys.stderr.write("Usage: boresight enrich <file|-> (or pass --watch <dir>)\n")
        return 2

    if getattr(args, "fail_on_new", False) and not getattr(args, "baseline", None):
        sys.stderr.write("Error: --fail-on-new requires --baseline <prev_scan|enriched.json>\n")
        return 2

    try:
        raw_bytes = _read_bytes_or_stdin(args.file)
    except FileNotFoundError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    baseline_bytes: Optional[bytes] = None
    if getattr(args, "baseline", None):
        bpath = Path(args.baseline).expanduser().resolve()
        if not bpath.is_file():
            sys.stderr.write(f"Baseline file not found: {bpath}\n")
            return 1
        baseline_bytes = bpath.read_bytes()

    engagement = getattr(args, "engagement", None)
    readonly = not bool(engagement)
    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=readonly,
    ) as kb:
        try:
            data = dict(
                kb.enrich_findings(
                    raw_bytes,
                    fmt=args.format,
                    fail_on=args.fail_on,
                    epss_threshold_pct=args.epss_threshold,
                    include_review=bool(getattr(args, "include_review", False)),
                    limit=args.limit,
                )
            )
            diff_data: Optional[Dict[str, Any]] = None
            if baseline_bytes is not None:
                diff_data = dict(
                    kb.diff_findings(
                        baseline_bytes,
                        data,
                        fmt=args.format,
                        fail_on_new=bool(args.fail_on_new),
                        fail_on=args.fail_on,
                        epss_threshold_pct=args.epss_threshold,
                        limit=args.limit,
                    )
                )
                data["diff"] = diff_data
                data["markdown"] = data["markdown"].rstrip() + "\n\n---\n\n" + diff_data["markdown"]
                if args.fail_on_new:
                    data["summary"]["policy_passed"] = bool(diff_data["policy_passed"])
                    data["summary"]["fail_on_new"] = True
                    data["summary"]["policy_violation_count"] = len(diff_data.get("policy_violations") or [])
                    data["policy_violations"] = diff_data.get("policy_violations") or []
        except ValueError as exc:
            sys.stderr.write(f"Enrichment error: {exc}\n")
            return 1

        if engagement:
            _maybe_pin_engagement(
                kb,
                engagement,
                kind="enrich",
                title=f"Enriched Findings ({data['format_detected']}): {args.file}",
                payload={"summary": data["summary"], "diff_summary": diff_data["summary"] if diff_data else None},
                content_md=data["markdown"],
            )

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


def _cmd_diff(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    if args.old == "-" and args.new == "-":
        sys.stderr.write("Error: only one of <old> or <new> may read from stdin '-'.\n")
        return 2
    try:
        old_bytes = _read_bytes_or_stdin(args.old)
        new_bytes = _read_bytes_or_stdin(args.new)
    except FileNotFoundError as exc:
        sys.stderr.write(f"{exc}\n")
        return 1

    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=True,
    ) as kb:
        try:
            res = kb.diff_findings(
                old_bytes,
                new_bytes,
                fmt=args.input_format,
                fail_on_new=args.fail_on_new,
                fail_on=args.fail_on,
                epss_threshold_pct=args.epss_threshold,
                limit=args.limit,
            )
        except ValueError as exc:
            sys.stderr.write(f"Diff error: {exc}\n")
            return 1

    out_text = json.dumps(res, indent=2, ensure_ascii=False) if args.format == "json" else res["markdown"]
    if args.out:
        p = Path(args.out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out_text, encoding="utf-8")
        sys.stderr.write(f"Wrote diff report to {p}\n")
    else:
        print(out_text, end="" if out_text.endswith("\n") else "\n")

    return 0 if res.get("policy_passed", True) else 2


def _cmd_ask(args: argparse.Namespace) -> int:
    from .engine.agent import run_ask_stream, run_ask_sync_payload
    from .sdk import BoresightKB

    question = args.question
    if question == "-":
        question = sys.stdin.read().strip()
        if not question:
            sys.stderr.write("Empty question received from stdin.\n")
            return 1

    settings = BoresightSettings.from_env(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
    )
    engagement = getattr(args, "engagement", None)
    eff_readonly: Optional[bool] = True if getattr(args, "readonly", False) else None
    with BoresightKB(
        db_path=settings.db_path,
        state_db_path=getattr(args, "state_db", None),
        readonly=eff_readonly,
        settings=settings,
    ) as kb:
        llm = kb._get_llm()
        if args.format == "json":
            payload = asyncio.run(
                run_ask_sync_payload(
                    kb.tools,
                    llm,
                    question=question,
                    program=args.program,
                    topic=args.topic,
                    scope=args.scope,
                    mode=args.mode,
                    limit=args.limit,
                    max_tokens=args.max_tokens,
                )
            )
            if engagement:
                _maybe_pin_engagement(
                    kb,
                    engagement,
                    kind="ask",
                    title=f"Analyst Q&A: {question[:72]}",
                    payload={"question": question, "receipt_id": payload.get("receipt_id"), "citations": payload.get("citations")},
                    content_md=f"# Question\n{question}\n\n## Answer\n{payload.get('answer', '')}\n",
                )
            print(json.dumps(payload, indent=2, ensure_ascii=False))
            return 0

        answer_chunks: List[str] = []
        done_meta: Dict[str, Any] = {}

        async def _stream() -> int:
            async for ev in run_ask_stream(
                kb.tools,
                llm,
                question=question,
                program=args.program,
                topic=args.topic,
                scope=args.scope,
                mode=args.mode,
                limit=args.limit,
                max_tokens=args.max_tokens,
            ):
                if ev["event"] == "token":
                    txt = ev["data"]["text"]
                    answer_chunks.append(txt)
                    sys.stdout.write(txt)
                    sys.stdout.flush()
                elif ev["event"] == "error":
                    sys.stderr.write(f"\n[error] {ev['data']['error']}\n")
                    return 1
                elif ev["event"] == "done":
                    done_meta.update(ev["data"])
                    t = ev["data"]["telemetry"]
                    sys.stdout.write(
                        f"\n\n---\n[boresight | {t['model']} | {t['decode_tok_per_sec']} tok/s | "
                        f"{t['latency_ms']} ms | receipt={ev['data']['receipt_id']}]\n"
                    )
            return 0

        rc = asyncio.run(_stream())
        if rc == 0 and engagement:
            ans_txt = done_meta.get("answer") or "".join(answer_chunks)
            _maybe_pin_engagement(
                kb,
                engagement,
                kind="ask",
                title=f"Analyst Q&A: {question[:72]}",
                payload={"question": question, "receipt_id": done_meta.get("receipt_id"), "citations": done_meta.get("citations")},
                content_md=f"# Question\n{question}\n\n## Answer\n{ans_txt}\n",
            )
        return rc


def _cmd_triage(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    settings = BoresightSettings.from_env(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
    )
    desc = args.desc or ""
    if args.desc_file:
        try:
            desc = _read_text_or_stdin(args.desc_file)
        except FileNotFoundError as exc:
            sys.stderr.write(f"{exc}\n")
            return 1
    elif desc == "-":
        desc = sys.stdin.read()

    template = getattr(args, "template", "h1") or "h1"
    use_llm = not bool(getattr(args, "no_llm", False))
    engagement = getattr(args, "engagement", None)
    eff_readonly: Optional[bool] = True if getattr(args, "readonly", False) else None

    with BoresightKB(
        db_path=settings.db_path,
        state_db_path=getattr(args, "state_db", None),
        readonly=eff_readonly,
        settings=settings,
    ) as kb:
        try:
            out = kb.triage(
                title=args.title,
                description=desc,
                program=args.program,
                weakness=args.weakness,
                severity_claim=args.severity,
                cvss_vector=getattr(args, "cvss_vector", None),
                cvss_score=getattr(args, "cvss_score", None),
                template=template,
                engagement=engagement,
                use_llm=use_llm,
            )
        except ValueError as exc:
            sys.stderr.write(f"Triage input error: {exc}\n")
            return 2

        if engagement:
            _maybe_pin_engagement(
                kb,
                engagement,
                kind="triage",
                title=f"Triage ({template}): {args.title[:72]}",
                payload={
                    "mode": out.get("mode"),
                    "template": template,
                    "predicted_class": out.get("predicted_class"),
                    "predicted_severity": out.get("predicted_severity"),
                    "cvss_score": out.get("cvss_score"),
                    "cvss_vector": out.get("cvss_vector"),
                    "duplicate_risk": out.get("duplicate_risk"),
                    "informative_risk": out.get("informative_risk"),
                    "receipt_id": (out.get("receipt") or {}).get("receipt_id"),
                },
                content_md=out.get("finding_draft_md"),
            )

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
    mode_lbl = out.get("mode", "llm")
    lines = [
        f"# Pre-Report Triage: {args.title}",
        f"- Mode: {mode_lbl} | Template: {out.get('template', template)}",
        f"- Predicted Class: {out['predicted_class']} ({out['predicted_class_name']}) | CWE: {out['predicted_cwe'] or 'n/a'}",
        f"- Predicted Severity: {out['predicted_severity']}",
    ]
    if out.get("cvss_score") is not None or out.get("cvss_vector"):
        lines.append(
            f"- CVSS v3.x: {out.get('cvss_score') if out.get('cvss_score') is not None else 'n/a'}"
            + (f" ({out['cvss_vector']})" if out.get("cvss_vector") else "")
        )
    lines.extend([
        f"- Duplicate Risk: {out['duplicate_risk']}% | Informative/N/A Risk: {out['informative_risk']}%",
        f"- Estimated Bounty: ${b['min']:,} - ${b['max']:,} (median ${b['median']:,})",
        f"\n## Summary\n{out['verdict_summary']}\n",
        "## Impact Strengthening Steps",
        *[f"- {s}" for s in out["impact_strengthening_steps"]],
    ])
    if out["nearest_neighbors"]:
        lines.append("\n## Nearest Disclosed Reports")
        for n in out["nearest_neighbors"][:5]:
            lines.append(f"- #{n['id']} {n['title']} ({n.get('program') or ''}, {n.get('severity') or 'n/a'})")
    rcpt = out.get("receipt") or {}
    lines.append(f"\nReceipt: {rcpt.get('receipt_id', 'n/a')} ({str(rcpt.get('receipt_hmac', ''))[:16]}...)")
    rendered = "\n".join(lines) + "\n"
    if args.out:
        p = Path(args.out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    techs: List[str] = []
    for raw in args.tech or []:
        for part in str(raw).split(","):
            s = part.strip()
            if s:
                techs.append(s)

    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=True,
    ) as kb:
        try:
            res = kb.export_ecosystem(
                args.target,
                program=args.program,
                scenario=args.scenario,
                vuln_class=args.vuln_class,
                protection=args.protection,
                technologies=techs or None,
                limit=args.limit,
                validate_schema=not bool(getattr(args, "no_validate", False)),
            )
        except ValueError as exc:
            sys.stderr.write(f"Export error: {exc}\n")
            return 2

    fmt = args.format
    payload = res["payload"]
    if fmt == "auto":
        out_text = res["rendered"]
    elif fmt == "json":
        out_text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    elif fmt == "yaml":
        try:
            import yaml

            out_text = yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)
        except ImportError:
            sys.stderr.write("PyYAML is required for --format yaml.\n")
            return 1
    elif fmt == "md":
        if isinstance(payload, dict) and isinstance(payload.get("markdown"), str):
            out_text = payload["markdown"]
        else:
            out_text = f"# Boresight Ecosystem Export ({args.target})\n\n```json\n" + json.dumps(
                payload, indent=2, ensure_ascii=False
            ) + "\n```\n"
    else:
        out_text = res["rendered"]

    if args.out:
        p = Path(args.out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(out_text, encoding="utf-8")
        sys.stderr.write(
            f"Wrote {args.target} export ({res['schema']}, validated={res['schema_validated']}) to {p}\n"
        )
    else:
        print(out_text, end="" if out_text.endswith("\n") else "\n")
    return 0


def _ingest_custom_doc_common(args: argparse.Namespace) -> int:
    from .core.custom_docs import normalize_slug
    from .sdk import BoresightKB

    from_stdin = args.file == "-"
    if from_stdin:
        content = sys.stdin.read()
        source_path: Optional[str] = None
        fallback_stem = "stdin-note"
    else:
        fpath = Path(args.file).expanduser().resolve()
        if not fpath.is_file():
            sys.stderr.write(f"File not found: {fpath}\n")
            return 1
        content = fpath.read_text(encoding="utf-8")
        source_path = str(fpath)
        fallback_stem = fpath.stem

    if not content.strip():
        sys.stderr.write("Note content is empty.\n")
        return 1

    title = args.title
    if not title:
        for line in content.splitlines():
            if line.strip().startswith("#"):
                title = line.strip().lstrip("#").strip()
                break
        if not title:
            title = "stdin-note" if from_stdin else fallback_stem.replace("-", " ").replace("_", " ").title()

    if args.slug:
        slug = args.slug
    elif from_stdin:
        try:
            slug = normalize_slug(title)
        except ValueError:
            slug = "stdin-note"
    else:
        slug = fallback_stem

    tags = [t.strip() for t in (args.tags or "").split(",") if t.strip()]
    engagement = getattr(args, "engagement", None)
    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
    ) as kb:
        doc = kb.add_custom_doc(
            slug=slug,
            title=title,
            content=content,
            program=args.program,
            vuln_class=args.vuln_class,
            severity=args.severity,
            tags=tags,
            source_path=source_path,
            embed=not args.no_embed,
        )
        if engagement:
            _maybe_pin_engagement(
                kb,
                engagement,
                kind="note",
                title=doc["title"],
                ref_id=doc["slug"],
                payload={"slug": doc["slug"], "id": doc["id"], "tags": doc.get("tags", [])},
                content_md=doc["content"],
            )
    print(json.dumps({"ok": True, "slug": doc["slug"], "id": doc["id"], "title": doc["title"], "embedded": doc["embedded"]}, indent=2))
    return 0


def _cmd_add_doc(args: argparse.Namespace) -> int:
    return _ingest_custom_doc_common(args)


def _cmd_doc(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    action = args.doc_action
    color = _use_color(args)

    if action == "add":
        return _ingest_custom_doc_common(args)

    if action == "list":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
            readonly=True,
        ) as kb:
            res = kb.list_custom_docs(
                program=args.program,
                vuln_class=args.vuln_class,
                q=args.q,
                limit=args.limit,
                offset=args.offset,
            )
        if args.format == "json":
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.format == "md":
            print(f"# Custom Notes ({res['total']})\n")
            for d in res["docs"]:
                print(f"- **`{d['slug']}`** - {d['title']} ({d.get('program') or 'global'}, {d.get('vuln_class') or '-'}, {d.get('severity') or '-'})")
            return 0
        print(f"Custom Docs: {res['total']} total ({len(res['docs'])} shown)")
        rows = [
            [
                str(d["slug"]),
                str(d.get("vuln_class") or "-"),
                str(d.get("severity") or "-"),
                str(d.get("program") or "-"),
                str(d.get("title") or ""),
            ]
            for d in res["docs"]
        ]
        print(
            _render_table(
                ["SLUG", "CLASS", "SEV", "PROGRAM", "TITLE"],
                rows,
                fixed_widths=[24, 8, 8, 16, None],
                flex_col=4,
                color=color,
                style_col={2: lambda s: _sev_ansi(s, color=color)},
            )
        )
        return 0

    if action == "get":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
            readonly=True,
        ) as kb:
            doc = kb.get_custom_doc(args.slug)
        if doc is None:
            sys.stderr.write(f"Custom doc not found: {args.slug}\n")
            return 1
        if args.format == "json":
            print(json.dumps(doc, indent=2, ensure_ascii=False))
            return 0
        print(f"# {doc['title']}\n")
        print(
            f"- Slug: `{doc['slug']}` | Program: {doc.get('program') or '-'} | "
            f"Class: {doc.get('vuln_class') or '-'} | Severity: {doc.get('severity') or '-'}"
        )
        if doc.get("tags"):
            print(f"- Tags: {', '.join(doc['tags'])}")
        print("\n" + doc["content"].rstrip() + "\n")
        return 0

    if action == "delete":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
        ) as kb:
            deleted = kb.delete_custom_doc(args.slug)
        if args.json:
            print(json.dumps({"ok": deleted, "deleted": deleted, "slug": args.slug}, indent=2))
        else:
            if deleted:
                print(f"Deleted custom doc: {args.slug}")
            else:
                sys.stderr.write(f"Custom doc not found: {args.slug}\n")
        return 0 if deleted else 1

    if action == "search":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
            readonly=True,
        ) as kb:
            res = kb.search_custom_docs(
                args.query,
                program=args.program,
                vuln_class=args.vuln_class,
                mode=args.mode,
                limit=args.limit,
            )
        items = res.get("results") or res.get("docs") or []
        if args.format == "json":
            print(json.dumps(res, indent=2, ensure_ascii=False))
            return 0
        if args.format == "md":
            print(f"# Custom Doc Search: `{args.query}` ({len(items)} hits)\n")
            for h in items:
                print(f"- **`{h.get('slug') or h.get('id')}`** - {h.get('title') or ''}")
                if h.get("snippet"):
                    print(f"  > {str(h['snippet'])[:200].replace(chr(10), ' ')}")
            return 0
        rows = [
            [
                str(h.get("slug") or h.get("id") or ""),
                str(h.get("vuln_class") or "-"),
                str(h.get("severity") or "-"),
                str(h.get("program") or "-"),
                str(h.get("title") or ""),
            ]
            for h in items
        ]
        print(
            _render_table(
                ["SLUG", "CLASS", "SEV", "PROGRAM", "TITLE"],
                rows,
                fixed_widths=[24, 8, 8, 16, None],
                flex_col=4,
                color=color,
                style_col={2: lambda s: _sev_ansi(s, color=color)},
            )
        )
        return 0

    return 2


def _render_session_markdown(detail: Dict[str, Any]) -> str:
    s = detail["session"]
    cv = detail["chain_verification"]
    lines = [
        f"# Agent Session: {s.get('title') or s['id']}",
        "",
        f"- **Session ID**: `{s['id']}`",
        f"- **Mode**: {s.get('mode')} | **Status**: {s.get('status')} | **Program**: {s.get('program') or '-'}",
        f"- **Model**: {s.get('model_id') or '-'} | **Updated**: {s.get('updated_at') or '-'}",
        f"- **Receipt Chain**: {'VALID' if cv.get('ok', cv.get('chain_valid')) else 'BROKEN'} ({cv.get('checked', cv.get('count', 0))} receipts)",
        "",
        "## Conversation Turns",
    ]
    for m in detail.get("messages") or []:
        role = str(m.get("role") or "unknown").upper()
        t_lbl = f" ({m['tool_name']})" if m.get("tool_name") else ""
        lines.append(f"\n### Turn {m.get('turn_index', 0)} - {role}{t_lbl}")
        lines.append(str(m.get("content") or ""))
    if detail.get("receipts"):
        lines.append("\n## Cryptographic Tool Receipts")
        for r in detail["receipts"]:
            lines.append(
                f"- `{r['receipt_id']}` | `{r['tool_name']}` | {r.get('duration_ms', 0)} ms | "
                f"hmac=`{str(r.get('receipt_hmac') or '')[:16]}...`"
            )
    return "\n".join(lines).strip() + "\n"


def _cmd_session(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    action = args.session_action
    color = _use_color(args)

    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=True,
    ) as kb:
        if action == "list":
            res = kb.list_sessions(limit=args.limit, offset=args.offset)
            if args.format == "json":
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0
            print(f"Agent Sessions: {res['total']} total ({len(res['sessions'])} shown)")
            rows = [
                [
                    str(s["id"])[:16],
                    str(s.get("mode") or "-"),
                    str(s.get("status") or "-"),
                    str(s.get("message_count", 0)),
                    str(s.get("receipt_count", 0)),
                    str(s.get("updated_at") or "")[:19],
                    str(s.get("title") or "-"),
                ]
                for s in res["sessions"]
            ]
            print(
                _render_table(
                    ["SESSION_ID", "MODE", "STATUS", "MSGS", "RCPT", "UPDATED", "TITLE"],
                    rows,
                    fixed_widths=[16, 8, 9, 4, 4, 19, None],
                    flex_col=6,
                    color=color,
                    style_col={2: lambda s: _sev_ansi(s, color=color)},
                )
            )
            return 0

        if action == "show":
            detail = kb.get_session(args.session_id)
            if detail is None:
                sys.stderr.write(f"Session not found: {args.session_id}\n")
                return 1
            if args.format == "json":
                print(json.dumps(detail, indent=2, ensure_ascii=False))
                return 0
            print(_render_session_markdown(detail), end="")
            return 0

        if action == "export":
            detail = kb.get_session(args.session_id)
            if detail is None:
                sys.stderr.write(f"Session not found: {args.session_id}\n")
                return 1
            out_txt = (
                json.dumps(detail, indent=2, ensure_ascii=False)
                if args.format == "json"
                else _render_session_markdown(detail)
            )
            if args.out:
                p = Path(args.out).expanduser()
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(out_txt, encoding="utf-8")
                sys.stderr.write(f"Exported session to {p}\n")
            else:
                print(out_txt, end="" if out_txt.endswith("\n") else "\n")
            return 0

        if action == "verify":
            detail = kb.get_session(args.session_id)
            if detail is None:
                err_obj = {"ok": False, "chain_valid": False, "session_id": args.session_id, "error": "session not found"}
                if args.json:
                    print(json.dumps(err_obj, indent=2))
                else:
                    sys.stderr.write(f"Session not found: {args.session_id}\n")
                return 1
            cv = detail["chain_verification"]
            ok_val = bool(cv.get("ok", cv.get("chain_valid")))
            if args.json:
                print(json.dumps(cv, indent=2, ensure_ascii=False))
            else:
                tag = _sev_ansi("PASS" if ok_val else "FAIL", color=color)
                print(
                    f"[{tag}] session={args.session_id} | checked={cv.get('checked', cv.get('count', 0))} | "
                    f"broken={len(cv.get('broken') or [])}"
                )
            return 0 if ok_val else 1

    return 2


def _cmd_receipts(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    action = args.receipts_action
    color = _use_color(args)

    if action == "verify":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
            readonly=True,
        ) as kb:
            res = kb.verify_receipts(session_id=args.session)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            tag = _sev_ansi("PASS" if res["ok"] else "FAIL", color=color)
            scope_lbl = f"session={res['session_id']}" if res.get("session_id") else "global"
            print(
                f"[{tag}] Receipt chain ({scope_lbl}): checked={res['checked']} | "
                f"broken={len(res.get('broken') or [])}"
            )
            if res.get("broken"):
                for b in res["broken"][:20]:
                    print(f"  - {b}")
        return 0 if res["ok"] else 1

    if action == "rotate":
        with BoresightKB(
            db_path=args.db,
            state_db_path=getattr(args, "state_db", None),
            readonly=False,
        ) as kb:
            res = kb.rotate_receipt_key(label=args.label)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            tag = _sev_ansi("ROTATED", color=color)
            print(
                f"[{tag}] new_key_id={res['key_id']} | previous={res.get('previous_key_id') or 'none'} | "
                f"keys={res.get('key_count')} | keyring={res.get('keyring_path')}"
            )
        return 0

    return 2


def _render_engagement_markdown(eng: Dict[str, Any]) -> str:
    lines = [
        f"# Engagement: {eng.get('name') or eng['slug']}",
        "",
        f"- **Slug**: `{eng['slug']}`",
        f"- **Status**: {eng.get('status') or 'active'} | **Target**: {eng.get('target') or '-'} | **Program**: {eng.get('program') or '-'}",
        f"- **Created**: {eng.get('created_at') or '-'} | **Updated**: {eng.get('updated_at') or '-'}",
    ]
    scope = eng.get("scope")
    if scope:
        if isinstance(scope, list):
            lines.append(f"- **Scope**: {', '.join(str(x) for x in scope)}")
        else:
            lines.append(f"- **Scope**: `{json.dumps(scope, ensure_ascii=False)}`")
    if eng.get("notes"):
        lines.extend(["", "## Notes", str(eng["notes"])])
    arts = eng.get("artifacts") or []
    lines.append(f"\n## Pinned Artifacts ({len(arts)})")
    if not arts:
        lines.append("_No pinned artifacts yet._")
    for a in arts:
        lines.append(f"\n### [{a['kind'].upper()}] {a['title']} (id={a['id']}, {a.get('created_at') or ''})")
        if a.get("ref_id"):
            lines.append(f"- Reference: `{a['ref_id']}`")
        if a.get("content_sha256"):
            lines.append(f"- SHA-256: `{a['content_sha256'][:16]}...`")
        if a.get("content_md"):
            lines.append("\n" + str(a["content_md"]).strip())
        elif a.get("payload") is not None:
            lines.append("\n```json\n" + json.dumps(a["payload"], indent=2, ensure_ascii=False) + "\n```")
    return "\n".join(lines).strip() + "\n"


def _cmd_engagement(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    action = args.engagement_action
    color = _use_color(args)
    readonly = action in ("list", "show", "export")

    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=readonly,
    ) as kb:
        if action == "create":
            scopes: List[str] = []
            for raw in args.scope or []:
                for part in str(raw).split(","):
                    s = part.strip()
                    if s:
                        scopes.append(s)
            eng = kb.create_engagement(
                slug=args.slug,
                name=args.name or args.slug,
                target=args.target,
                program=args.program,
                scope=scopes,
                status=args.status,
                notes=args.notes,
            )
            if args.json:
                print(json.dumps(eng, indent=2, ensure_ascii=False))
            else:
                tag = _sev_ansi("ACTIVE", color=color)
                print(f"[{tag}] Engagement '{eng['slug']}' ({eng['name']}) ready.")
            return 0

        if action == "list":
            res = kb.list_engagements(
                status=args.status,
                program=args.program,
                limit=args.limit,
                offset=args.offset,
            )
            if args.format == "json":
                print(json.dumps(res, indent=2, ensure_ascii=False))
                return 0
            print(f"Engagements: {res['total']} total ({len(res['engagements'])} shown)")
            rows = [
                [
                    str(e["slug"]),
                    str(e.get("status") or "active"),
                    str(e.get("target") or e.get("program") or "-"),
                    str(e.get("artifact_count", 0)),
                    str(e.get("updated_at") or "")[:19],
                    str(e.get("name") or ""),
                ]
                for e in res["engagements"]
            ]
            print(
                _render_table(
                    ["SLUG", "STATUS", "TARGET", "ARTS", "UPDATED", "NAME"],
                    rows,
                    fixed_widths=[20, 10, 18, 4, 19, None],
                    flex_col=5,
                    color=color,
                    style_col={1: lambda s: _sev_ansi(s, color=color)},
                )
            )
            return 0

        if action == "show":
            eng = kb.get_engagement(args.slug)
            if eng is None:
                sys.stderr.write(f"Engagement not found: {args.slug}\n")
                return 1
            if args.format == "json":
                print(json.dumps(eng, indent=2, ensure_ascii=False))
                return 0
            print(_render_engagement_markdown(eng), end="")
            return 0

        if action == "export":
            if args.format == "bundle":
                out_zip = args.out or f"{args.slug}-evidence-bundle.zip"
                try:
                    bres = kb.export_engagement_bundle(args.slug, out_path=out_zip)
                except KeyError:
                    sys.stderr.write(f"Engagement not found: {args.slug}\n")
                    return 1
                if getattr(args, "json", False):
                    print(json.dumps(bres, indent=2, ensure_ascii=False))
                else:
                    tag = _sev_ansi("PASS", color=color)
                    sig_lbl = f"signed ({bres['key_id']})" if bres.get("signed") else "sha256-attested"
                    print(
                        f"[{tag}] Exported offline evidence bundle '{args.slug}' -> {bres['path']} "
                        f"({bres['bytes']:,} B, {bres['file_count']} files, {sig_lbl}, sha256={bres['bundle_sha256'][:16]}...)"
                    )
                return 0

            eng = kb.get_engagement(args.slug)
            if eng is None:
                sys.stderr.write(f"Engagement not found: {args.slug}\n")
                return 1
            out_txt = (
                json.dumps(eng, indent=2, ensure_ascii=False)
                if args.format == "json"
                else _render_engagement_markdown(eng)
            )
            if args.out:
                p = Path(args.out).expanduser()
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(out_txt, encoding="utf-8")
                sys.stderr.write(f"Exported engagement '{args.slug}' to {p}\n")
            else:
                print(out_txt, end="" if out_txt.endswith("\n") else "\n")
            return 0

        if action == "delete":
            deleted = kb.delete_engagement(args.slug)
            if args.json:
                print(json.dumps({"ok": deleted, "deleted": deleted, "slug": args.slug}, indent=2))
            else:
                if deleted:
                    print(f"Deleted engagement: {args.slug}")
                else:
                    sys.stderr.write(f"Engagement not found: {args.slug}\n")
            return 0 if deleted else 1

    return 2


def _cmd_pack(args: argparse.Namespace) -> int:
    db_override = getattr(args, "db", None) or getattr(args, "pack_parent_db", None)
    settings = BoresightSettings.from_env(db_path=db_override)
    action = args.pack_action
    color = _use_color(args)

    if action == "pull":
        def _progress(label: str, done: int, total: int) -> None:
            if args.json:
                return
            pct = (100.0 * done / total) if total > 0 else 0.0
            sys.stderr.write(
                f"\r  downloading {label}: {done / (1024 * 1024):.1f}/{total / (1024 * 1024):.1f} MiB ({pct:5.1f}%)"
            )
            sys.stderr.flush()

        try:
            res = _pull_portable_pack_compat(
                settings,
                tag=args.tag,
                url=args.url,
                expected_sha256=args.expected_sha256,
                sha256sums_url=getattr(args, "sha256sums_url", None),
                expected_manifest_sha256=args.expected_manifest_sha256,
                out_dir=args.out,
                do_import=args.do_import,
                overwrite=args.overwrite,
                dry_run=args.dry_run,
                progress_cb=None if args.json else _progress,
            )
        except Exception as exc:
            if args.json:
                print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            else:
                sys.stderr.write(f"\nPack pull failed: {exc}\n")
            return 1
        if not args.json and not args.dry_run:
            sys.stderr.write("\n")
        if args.json:
            print(json.dumps(res, indent=2, default=str))
        else:
            tag = _sev_ansi("DRY-RUN" if args.dry_run else "OK", color=color)
            print(f"[{tag}] pack pull (tag={res.get('tag')}) -> {res.get('archive_path')}")
            print(f"  URL: {res.get('url')}")
            if res.get("sha256sums_url"):
                print(f"  SHA256SUMS: {res['sha256sums_url']}")
            if res.get("imported"):
                print(f"  Imported into: {settings.db_path}")
        return 0 if res.get("ok") else 1

    try:
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
    except ModuleNotFoundError:
        sys.stderr.write("boresight.pipeline.pack_exporter is not installed.\n")
        return 1

    def _emit_pack_json() -> bool:
        if getattr(args, "json", False):
            return True
        try:
            return not bool(sys.stdout.isatty())
        except Exception:
            return True

    if action == "verify":
        target = args.pack_dir or str((settings.portable_dir or settings.data_dir / "portable") / "latest")
        res = _call_supported(
            mod.verify_pack,
            target,
            expected_manifest_sha256=args.expected_manifest_sha256,
            check_indexes=not args.no_check_indexes,
        )
        if _emit_pack_json():
            print(json.dumps(res, indent=2, default=str))
        else:
            tag = _sev_ansi("PASS" if res.get("passed") else "FAIL", color=color)
            db_chk = res.get("db_checks") if isinstance(res.get("db_checks"), dict) else {}
            print(
                f"[{tag}] pack verify {target} | files={res.get('verified_files', 0)}/{res.get('total_manifest_files', 0)} | "
                f"fts={db_chk.get('fts5_mode', 'ok')} | errors={len(res.get('errors') or [])}"
            )
            for err in (res.get("errors") or [])[:15]:
                print(f"  - {err}")
        return 0 if res.get("passed") else 1

    if action == "export":
        out_dir = args.out_dir or str(settings.portable_dir or (settings.data_dir / "portable"))
        res = _call_supported(
            mod.export_pack,
            settings.db_path,
            out_dir,
            exclude_private=not args.include_private,
            include_assets=not args.no_assets,
            logos_dir=Path(args.logos_dir).expanduser().resolve() if args.logos_dir else settings.logos_dir,
            subdomains_dir=Path(args.subdomains_dir).expanduser().resolve() if args.subdomains_dir else settings.subdomains_dir,
        )
        if _emit_pack_json():
            print(json.dumps(res, indent=2, default=str))
        else:
            tag = _sev_ansi("PASS", color=color)
            print(
                f"[{tag}] pack export -> {res.get('pack_dir', out_dir)} | "
                f"files={res.get('file_count', 0)} | manifest_sha256={str(res.get('manifest_sha256') or '')[:16]}..."
            )
        return 0

    if action == "import":
        target_db = args.target_db or str(settings.db_path)
        res = _call_supported(
            mod.import_pack,
            args.pack_dir,
            target_db,
            overwrite=args.overwrite,
            expected_manifest_sha256=args.expected_manifest_sha256,
            logos_dir=Path(args.logos_dir).expanduser().resolve() if args.logos_dir else settings.logos_dir,
            subdomains_dir=Path(args.subdomains_dir).expanduser().resolve() if args.subdomains_dir else settings.subdomains_dir,
            restore_assets=not args.no_restore_assets,
        )
        if _emit_pack_json():
            print(json.dumps(res, indent=2, default=str))
        else:
            tag = _sev_ansi("PASS", color=color)
            print(
                f"[{tag}] pack import -> {res.get('target_db', target_db)} | "
                f"manifest_sha256={str(res.get('manifest_sha256') or '')[:16]}..."
            )
        return 0

    sys.stderr.write(f"Unknown pack action: {action}\n")
    return 1


def _cmd_backup(args: argparse.Namespace) -> int:
    from .pipeline.pack_exporter import backup_state

    settings = BoresightSettings.from_env(db_path=args.db)
    state_db = (
        Path(args.state_db).expanduser().resolve()
        if args.state_db
        else (
            Path(os.environ["BORESIGHT_STATE_DB"]).expanduser().resolve()
            if os.environ.get("BORESIGHT_STATE_DB")
            else None
        )
    )
    rk_path = Path(args.receipt_key).expanduser().resolve() if args.receipt_key else settings.receipt_key_path
    logos = Path(args.logos_dir).expanduser().resolve() if args.logos_dir else settings.logos_dir
    subs = Path(args.subdomains_dir).expanduser().resolve() if args.subdomains_dir else settings.subdomains_dir

    try:
        res = _call_supported(
            backup_state,
            settings.db_path,
            Path(args.dest).expanduser().resolve(),
            state_db_path=state_db,
            receipt_key_path=rk_path,
            logos_dir=logos,
            subdomains_dir=subs,
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            sys.stderr.write(f"Backup failed: {exc}\n")
        return 1

    if args.json:
        print(json.dumps(res, indent=2, default=str))
    else:
        tag = _sev_ansi("PASS", color=_use_color(args))
        print(f"[{tag}] State backup written to {res.get('archive', args.dest)} (manifest_sha256={res.get('manifest_sha256', 'n/a')})")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    from .pipeline.pack_exporter import restore_state

    settings = BoresightSettings.from_env(db_path=args.db)
    state_db = (
        Path(args.state_db).expanduser().resolve()
        if args.state_db
        else (
            Path(os.environ["BORESIGHT_STATE_DB"]).expanduser().resolve()
            if os.environ.get("BORESIGHT_STATE_DB")
            else None
        )
    )
    rk_path = Path(args.receipt_key).expanduser().resolve() if args.receipt_key else settings.receipt_key_path
    logos = Path(args.logos_dir).expanduser().resolve() if args.logos_dir else settings.logos_dir
    subs = Path(args.subdomains_dir).expanduser().resolve() if args.subdomains_dir else settings.subdomains_dir

    try:
        res = _call_supported(
            restore_state,
            Path(args.archive).expanduser().resolve(),
            settings.db_path,
            state_db_path=state_db,
            receipt_key_path=rk_path,
            logos_dir=logos,
            subdomains_dir=subs,
            overwrite=args.overwrite,
            expected_manifest_sha256=args.expected_manifest_sha256,
        )
    except Exception as exc:
        if args.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            sys.stderr.write(f"Restore failed: {exc}\n")
        return 1

    if args.json:
        print(json.dumps(res, indent=2, default=str))
    else:
        tag = _sev_ansi("PASS", color=_use_color(args))
        print(f"[{tag}] Restored Boresight state into {res.get('target_db', settings.db_path)}")
    return 0


def _render_completion_script(shell: str) -> str:
    top_cmds = (
        "models init serve mcp-stdio sync search hunt enrich diff ask triage export "
        "add-doc doc session receipts engagement pack backup restore doctor completion"
    )
    if shell == "bash":
        return f"""# bash completion for boresight v{__version__}
_boresight_complete() {{
    local cur prev cmd sub
    COMPREPLY=()
    cur="${{COMP_WORDS[COMP_CWORD]}}"
    prev="${{COMP_WORDS[COMP_CWORD-1]}}"
    cmd="${{COMP_WORDS[1]}}"
    sub="${{COMP_WORDS[2]}}"

    if [[ ${{COMP_CWORD}} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "{top_cmds} --version --no-color --help" -- "${{cur}}") )
        return 0
    fi

    case "${{cmd}}" in
        models)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "list verify pull" -- "${{cur}}") )
            else
                COMPREPLY=( $(compgen -W "--profile --force --fast --allow-unpinned --dry-run --json" -- "${{cur}}") )
            fi
            ;;
        init)
            COMPREPLY=( $(compgen -W "--db --embedder-only --pull-pack --pack-tag --pack-url --expected-sha256 --sha256sums-url --from-pack --expected-manifest-sha256 --overwrite --seed-limit --dry-run --json" -- "${{cur}}") )
            ;;
        serve)
            COMPREPLY=( $(compgen -W "--host --port --uds --ssl-certfile --ssl-keyfile --ssl-ca-certs --trusted-proxies --db --state-db --readonly --sandbox --lora --lora-sha256 --threads --reload --log-level" -- "${{cur}}") )
            ;;
        mcp-stdio)
            COMPREPLY=( $(compgen -W "--db --state-db --readonly --sandbox --profile" -- "${{cur}}") )
            ;;
        sync)
            COMPREPLY=( $(compgen -W "--delta --online --source-dir --since-hours --feeds --dry-run --db --state-db --json" -- "${{cur}}") )
            ;;
        search)
            COMPREPLY=( $(compgen -W "--db --state-db --scope --source --mode --rrf-k --alpha --topic --program --min-severity --status --limit --format" -- "${{cur}}") )
            ;;
        hunt)
            COMPREPLY=( $(compgen -W "--db --state-db --focus --tech --limit --with-llm --engagement --format --out" -- "${{cur}}") )
            ;;
        enrich)
            COMPREPLY=( $(compgen -W "--db --state-db --format --fail-on --fail-on-new --include-review --baseline --epss-threshold --limit --watch --interval --once --engagement --output-format --md-out --json-out --sarif-out" -- "${{cur}}") )
            ;;
        diff)
            COMPREPLY=( $(compgen -W "--db --state-db --input-format --format --fail-on-new --fail-on --epss-threshold --limit --out" -- "${{cur}}") )
            ;;
        ask)
            COMPREPLY=( $(compgen -W "--db --state-db --readonly --program --topic --scope --mode --limit --max-tokens --engagement --format" -- "${{cur}}") )
            ;;
        triage)
            COMPREPLY=( $(compgen -W "--title --desc --desc-file --db --state-db --readonly --program --weakness --severity --cvss-vector --cvss-score --template --no-llm --engagement --draft --out --format" -- "${{cur}}") )
            ;;
        export)
            COMPREPLY=( $(compgen -W "--target --program --scenario --vuln-class --protection --tech --limit --format --out --no-validate --db --state-db" -- "${{cur}}") )
            ;;
        add-doc)
            COMPREPLY=( $(compgen -W "--db --state-db --slug --title --program --class --severity --tags --no-embed --engagement" -- "${{cur}}") )
            ;;
        doc)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "add list get delete search" -- "${{cur}}") )
            else
                case "${{sub}}" in
                    add) COMPREPLY=( $(compgen -W "--db --state-db --slug --title --program --class --severity --tags --no-embed --engagement" -- "${{cur}}") ) ;;
                    list) COMPREPLY=( $(compgen -W "--db --state-db --program --class --q --limit --offset --format" -- "${{cur}}") ) ;;
                    get) COMPREPLY=( $(compgen -W "--db --state-db --format" -- "${{cur}}") ) ;;
                    delete) COMPREPLY=( $(compgen -W "--db --state-db --json" -- "${{cur}}") ) ;;
                    search) COMPREPLY=( $(compgen -W "--db --state-db --program --class --mode --limit --format" -- "${{cur}}") ) ;;
                esac
            fi
            ;;
        session)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "list show export verify" -- "${{cur}}") )
            else
                COMPREPLY=( $(compgen -W "--db --state-db --limit --offset --format --out --json" -- "${{cur}}") )
            fi
            ;;
        receipts)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "verify rotate" -- "${{cur}}") )
            else
                COMPREPLY=( $(compgen -W "--db --state-db --session --label --json" -- "${{cur}}") )
            fi
            ;;
        engagement)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "create list show export delete" -- "${{cur}}") )
            else
                COMPREPLY=( $(compgen -W "--db --state-db --name --target --program --scope --status --notes --limit --offset --format --out --json" -- "${{cur}}") )
            fi
            ;;
        pack)
            if [[ ${{COMP_CWORD}} -eq 2 ]]; then
                COMPREPLY=( $(compgen -W "export verify import pull" -- "${{cur}}") )
            else
                case "${{sub}}" in
                    export) COMPREPLY=( $(compgen -W "--db --include-private --no-assets --logos-dir --subdomains-dir --json" -- "${{cur}}") ) ;;
                    verify) COMPREPLY=( $(compgen -W "--db --expected-manifest-sha256 --no-check-indexes --json" -- "${{cur}}") ) ;;
                    import) COMPREPLY=( $(compgen -W "--db --overwrite --expected-manifest-sha256 --logos-dir --subdomains-dir --no-restore-assets --json" -- "${{cur}}") ) ;;
                    pull) COMPREPLY=( $(compgen -W "--db --tag --url --expected-sha256 --sha256sums-url --expected-manifest-sha256 --out --import --overwrite --dry-run --json" -- "${{cur}}") ) ;;
                esac
            fi
            ;;
        backup)
            COMPREPLY=( $(compgen -W "--db --state-db --receipt-key --logos-dir --subdomains-dir --json" -- "${{cur}}") )
            ;;
        restore)
            COMPREPLY=( $(compgen -W "--db --state-db --receipt-key --logos-dir --subdomains-dir --overwrite --expected-manifest-sha256 --json" -- "${{cur}}") )
            ;;
        doctor)
            COMPREPLY=( $(compgen -W "--db --fast --embedder-only --json" -- "${{cur}}") )
            ;;
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${{cur}}") )
            ;;
    esac
    return 0
}}
complete -F _boresight_complete boresight
"""

    if shell == "zsh":
        profiles_zsh = " ".join(sorted(MODEL_PROFILES_MAP.keys()))
        targets_zsh = " ".join(VALID_ECOSYSTEM_TARGETS)
        return f"""#compdef boresight
# zsh completion for boresight v{__version__}
_boresight() {{
    local -a commands
    commands=(
        'models:List, verify SHA-256 digests, or download official local models'
        'init:Guided 1-command bootstrap'
        'serve:Start the local FastAPI server'
        'mcp-stdio:Run Boresight MCP server over stdin/stdout'
        'sync:Opt-in incremental threat-intel delta sync (KEV/EPSS/NVD/OSV)'
        'search:Run hybrid semantic + lexical search'
        'hunt:Generate an offline Target Attack Dossier'
        'enrich:Enrich scanner outputs or SBOMs offline'
        'diff:Compare two scanner outputs or enriched snapshots'
        'ask:Ask the local ASMIE security analyst'
        'triage:Pre-submission bug bounty finding triage'
        'export:Export schema-validated ecosystem bundles (metamorph, bounty-report-studio, ebpf-sentinel)'
        'add-doc:Ingest a private Markdown note into custom_docs'
        'doc:Manage private Markdown notes (add, list, get, delete, search)'
        'session:Inspect, export, and verify agent sessions'
        'receipts:Verify receipt chains or rotate HMAC keys'
        'engagement:Manage assessment engagements and pinned artifacts'
        'pack:Export, verify, import, or pull Portable Knowledge Packs'
        'backup:Create an online full-state backup archive'
        'restore:Verify and restore a full-state backup archive'
        'doctor:Verify ASMIE, models, embedder, SQLite and FTS5'
        'completion:Generate shell completion scripts'
    )
    _arguments -C \\
        '--version[Show version]' \\
        '--no-color[Disable ANSI color output]' \\
        '1:command:->cmd' \\
        '*::arg:->args'

    case $state in
        cmd)
            _describe -t commands 'boresight command' commands
            ;;
        args)
            case $words[1] in
                models)
                    _arguments '1:action:(list verify pull)' \\
                        '--profile[Model profile]:profile:({profiles_zsh})' \\
                        '--force[Force re-download]' '--fast[Fast verify]' \\
                        '--allow-unpinned[Allow unpinned profiles]' '--dry-run[Plan only]' '--json[JSON output]'
                    ;;
                init)
                    _arguments '--db[SQLite DB path]:file:_files' '--embedder-only[MiniLM-only profile]' \\
                        '--pull-pack[Pull portable pack]' '--pack-tag[Release tag]:tag:' '--pack-url[Archive URL]:url:' \\
                        '--expected-sha256[Expected archive SHA-256]:sha256:' '--sha256sums-url[SHA256SUMS URL]:url:' \\
                        '--from-pack[Local pack path]:file:_files' '--expected-manifest-sha256[Manifest SHA-256]:sha256:' \\
                        '--overwrite[Overwrite existing DB]' '--seed-limit[Initial sync limit]:n:' '--dry-run[Plan only]' '--json[JSON output]'
                    ;;
                serve)
                    _arguments '--host[Bind host]:host:' '--port[Bind port]:port:' \\
                        '--uds[Unix domain socket path]:file:_files' \\
                        '--ssl-certfile[TLS certificate file]:file:_files' '--ssl-keyfile[TLS private key file]:file:_files' \\
                        '--ssl-ca-certs[TLS CA bundle]:file:_files' '--trusted-proxies[Trusted proxy CIDRs]:proxies:' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--readonly[Read-only DB mode]' '--sandbox[Enable ASMIE sandbox]' \\
                        '--lora[LoRA .asml path]:file:_files' '--lora-sha256[Expected LoRA SHA-256]:sha256:' \\
                        '--threads[CPU threads]:n:' '--reload[Dev reload]' '--log-level[Log level]:level:(debug info warning error)'
                    ;;
                mcp-stdio)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--readonly[Read-only DB mode]' '--sandbox[Enable ASMIE sandbox]' \\
                        '--profile[MCP tool profile]:profile:(full core)'
                    ;;
                sync)
                    _arguments '--delta[Run incremental delta overlay sync]' '--online[Explicit opt-in for online feed fetch]' \\
                        '--source-dir[Offline delta shuttle dir]:dir:_files -/' '--since-hours[Delta window hours]:hours:' \\
                        '--feeds[Comma-separated feeds]:feeds:' '--dry-run[Plan without writing]' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' '--json[JSON output]'
                    ;;
                search)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--scope[Search scope]:scope:(all reports sections techniques cves custom_docs)' \\
                        '--source[Technique source]:source:' '--mode[Search mode]:mode:(hybrid semantic lexical)' \\
                        '--topic[Topic filter]:topic:' '--program[Program filter]:program:' \\
                        '--min-severity[Minimum severity]:sev:(none low medium high critical)' \\
                        '--status[Status filter]:status:' '--limit[Result limit]:n:' \\
                        '--format[Output format]:fmt:(table json jsonl md)' '*:query:'
                    ;;
                hunt)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--focus[Focus area]:focus:' '*--tech[Detected technology]:tech:' '--limit[Limit]:n:' \\
                        '--with-llm[Append ASMIE briefing]' '--engagement[Pin to engagement]:slug:' \\
                        '--format[Output format]:fmt:(md json)' '--out[Output file]:file:_files' '1:target:'
                    ;;
                enrich)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--format[Input format]:fmt:(auto nuclei burp sarif nmap sbom trivy semgrep checkov checksec shearwall bulkhead caplock ebpf-sentinel metamorph)' \\
                        '--fail-on[Policy fail threshold]:sev:(none kev critical high medium low)' \\
                        '--include-review[Include SARIF kind=review findings in fail-on gate]' \\
                        '--baseline[Baseline scan file]:file:_files' '--fail-on-new[Fail on new findings]' \\
                        '--epss-threshold[EPSS threshold pct]:pct:' '--limit[Limit]:n:' \\
                        '--watch[Watch directory]:dir:_files -/' '--interval[Poll interval sec]:sec:' '--once[Single pass]' \\
                        '--engagement[Pin to engagement]:slug:' '--output-format[Stdout format]:fmt:(md json sarif)' \\
                        '--md-out[Markdown output]:file:_files' '--json-out[JSON output]:file:_files' \\
                        '--sarif-out[SARIF output]:file:_files' '1:file:_files'
                    ;;
                diff)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--input-format[Input format]:fmt:(auto nuclei burp sarif nmap sbom trivy semgrep checkov checksec shearwall bulkhead caplock ebpf-sentinel metamorph)' \\
                        '--format[Output format]:fmt:(md json)' '--fail-on-new[Fail on regressions]' \\
                        '--fail-on[Policy threshold]:sev:(none kev critical high medium low)' \\
                        '--epss-threshold[EPSS threshold]:pct:' '--limit[Limit]:n:' '--out[Output file]:file:_files' \\
                        '1:old:_files' '2:new:_files'
                    ;;
                ask)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--readonly[Read-only DB mode]' '--program[Program filter]:program:' '--topic[Topic filter]:topic:' \\
                        '--scope[Search scope]:scope:(all reports sections techniques cves custom_docs)' \\
                        '--mode[Search mode]:mode:(hybrid semantic lexical)' '--limit[Context hits]:n:' \\
                        '--max-tokens[Max completion tokens]:n:' '--engagement[Pin to engagement]:slug:' \\
                        '--format[Output format]:fmt:(md json)' '1:question:'
                    ;;
                triage)
                    _arguments '--title[Finding title]:title:' '--desc[Description]:desc:' '--desc-file[Description file]:file:_files' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--readonly[Read-only DB mode]' '--program[Program]:program:' '--weakness[Weakness]:weakness:' \\
                        '--severity[Severity claim]:sev:(none low medium high critical)' \\
                        '--cvss-vector[CVSS v3.x vector]:vector:' '--cvss-score[CVSS base score]:score:' \\
                        '--template[Draft template]:tpl:(h1 bugcrowd intigriti jira ghsa)' \\
                        '--no-llm[Deterministic mode]' '--engagement[Pin to engagement]:slug:' \\
                        '--draft[Emit finding draft]' '--out[Output file]:file:_files' '--format[Output format]:fmt:(md json)'
                    ;;
                export)
                    _arguments '--target[Ecosystem target]:target:({targets_zsh})' \\
                        '--program[Target program]:program:' '--scenario[Finding scenario]:scenario:' \\
                        '--vuln-class[Vulnerability class]:cls:' '--protection[Protection bypass filter]:prot:' \\
                        '*--tech[Stack technology]:tech:' '--limit[Max items]:n:' \\
                        '--format[Output format]:fmt:(auto json yaml md)' '--out[Output file]:file:_files' \\
                        '--no-validate[Skip JSON schema validation]' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files'
                    ;;
                doc)
                    _arguments '1:action:(add list get delete search)' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--slug[Doc slug]:slug:' '--title[Doc title]:title:' '--program[Program]:program:' \\
                        '--class[Vuln class]:cls:' '--severity[Severity]:sev:' '--tags[Tags]:tags:' \\
                        '--q[Filter query]:q:' '--mode[Search mode]:mode:(hybrid semantic lexical)' \\
                        '--limit[Limit]:n:' '--offset[Offset]:n:' '--format[Format]:fmt:(table json md)' '--json[JSON output]'
                    ;;
                session)
                    _arguments '1:action:(list show export verify)' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--limit[Limit]:n:' '--offset[Offset]:n:' '--format[Format]:fmt:(table md json)' \\
                        '--out[Output file]:file:_files' '--json[JSON output]'
                    ;;
                receipts)
                    _arguments '1:action:(verify rotate)' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--session[Session ID]:sid:' '--label[Key rotation label]:label:' '--json[JSON output]'
                    ;;
                engagement)
                    _arguments '1:action:(create list show export delete)' \\
                        '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--name[Engagement name]:name:' '--target[Target]:target:' '--program[Program]:program:' \\
                        '*--scope[In-scope asset]:scope:' '--status[Status]:st:(active paused completed archived)' \\
                        '--notes[Notes]:notes:' '--limit[Limit]:n:' '--offset[Offset]:n:' \\
                        '--format[Output format]:fmt:(table md json bundle)' '--out[Output path]:file:_files' '--json[JSON output]'
                    ;;
                pack)
                    _arguments '1:action:(export verify import pull)' \\
                        '--db[SQLite DB path]:file:_files' '--include-private[Include private data]' \\
                        '--no-assets[Skip assets]' '--overwrite[Overwrite target DB]' \\
                        '--expected-sha256[Expected archive SHA-256]:sha256:' '--sha256sums-url[SHA256SUMS URL]:url:' \\
                        '--expected-manifest-sha256[Expected manifest SHA-256]:sha256:' \\
                        '--no-check-indexes[Skip index check]' '--tag[Release tag]:tag:' '--url[Archive URL]:url:' \\
                        '--out[Output dir]:dir:_files -/' '--import[Import after pull]' '--dry-run[Plan only]' '--json[JSON output]'
                    ;;
                backup)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--receipt-key[Receipt key path]:file:_files' '--logos-dir[Logos dir]:dir:_files -/' \\
                        '--subdomains-dir[Subdomains dir]:dir:_files -/' '--json[JSON output]' '1:dest:_files'
                    ;;
                restore)
                    _arguments '--db[SQLite DB path]:file:_files' '--state-db[State DB path]:file:_files' \\
                        '--receipt-key[Receipt key path]:file:_files' '--logos-dir[Logos dir]:dir:_files -/' \\
                        '--subdomains-dir[Subdomains dir]:dir:_files -/' '--overwrite[Overwrite existing DB]' \\
                        '--expected-manifest-sha256[Expected manifest SHA-256]:sha256:' '--json[JSON output]' '1:archive:_files'
                    ;;
                doctor)
                    _arguments '--db[SQLite DB path]:file:_files' '--fast[Skip large GGUF SHA-256]' \\
                        '--embedder-only[Embedder-only check]' '--json[JSON output]'
                    ;;
                completion)
                    _values 'shell' bash zsh fish
                    ;;
                *) _files ;;
            esac
            ;;
    esac
}}
compdef _boresight boresight
"""

    if shell == "fish":
        profiles_fish = " ".join(sorted(MODEL_PROFILES_MAP.keys()))
        targets_fish = " ".join(VALID_ECOSYSTEM_TARGETS)
        return f"""# fish completion for boresight v{__version__}
complete -c boresight -f
complete -c boresight -l version -d "Show version"
complete -c boresight -l no-color -d "Disable ANSI color output"
complete -c boresight -n "__fish_use_subcommand" -a "models" -d "List, verify, or pull local models"
complete -c boresight -n "__fish_use_subcommand" -a "init" -d "Guided 1-command bootstrap"
complete -c boresight -n "__fish_use_subcommand" -a "serve" -d "Start local FastAPI server"
complete -c boresight -n "__fish_use_subcommand" -a "mcp-stdio" -d "Run MCP server over stdio"
complete -c boresight -n "__fish_use_subcommand" -a "sync" -d "Opt-in incremental threat-intel delta sync"
complete -c boresight -n "__fish_use_subcommand" -a "search" -d "Run hybrid semantic + lexical search"
complete -c boresight -n "__fish_use_subcommand" -a "hunt" -d "Generate offline Target Attack Dossier"
complete -c boresight -n "__fish_use_subcommand" -a "enrich" -d "Enrich scanner or SBOM outputs offline"
complete -c boresight -n "__fish_use_subcommand" -a "diff" -d "Diff two scanner outputs or snapshots"
complete -c boresight -n "__fish_use_subcommand" -a "ask" -d "Ask the local ASMIE analyst"
complete -c boresight -n "__fish_use_subcommand" -a "triage" -d "Pre-submission finding triage"
complete -c boresight -n "__fish_use_subcommand" -a "export" -d "Export schema-validated ecosystem bundles"
complete -c boresight -n "__fish_use_subcommand" -a "add-doc" -d "Ingest a private Markdown note"
complete -c boresight -n "__fish_use_subcommand" -a "doc" -d "Manage custom notes"
complete -c boresight -n "__fish_use_subcommand" -a "session" -d "Manage agent sessions"
complete -c boresight -n "__fish_use_subcommand" -a "receipts" -d "Verify receipt chains or rotate keys"
complete -c boresight -n "__fish_use_subcommand" -a "engagement" -d "Manage assessment engagements"
complete -c boresight -n "__fish_use_subcommand" -a "pack" -d "Export, verify, import, or pull packs"
complete -c boresight -n "__fish_use_subcommand" -a "backup" -d "Create full-state backup archive"
complete -c boresight -n "__fish_use_subcommand" -a "restore" -d "Restore full-state backup archive"
complete -c boresight -n "__fish_use_subcommand" -a "doctor" -d "Verify runtime health"
complete -c boresight -n "__fish_use_subcommand" -a "completion" -d "Print shell completions"

complete -c boresight -n "__fish_seen_subcommand_from models" -a "list verify pull"
complete -c boresight -n "__fish_seen_subcommand_from models" -l profile -r -a "{profiles_fish}" -d "Model profile"
complete -c boresight -n "__fish_seen_subcommand_from models" -l force -d "Force re-download"
complete -c boresight -n "__fish_seen_subcommand_from models" -l fast -d "Fast verify"
complete -c boresight -n "__fish_seen_subcommand_from models" -l allow-unpinned -d "Allow unpinned profiles"
complete -c boresight -n "__fish_seen_subcommand_from models" -l dry-run -d "Dry-run plan"
complete -c boresight -n "__fish_seen_subcommand_from models" -l json -d "JSON output"

complete -c boresight -n "__fish_seen_subcommand_from init" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from init" -l embedder-only -d "Embedder-only profile"
complete -c boresight -n "__fish_seen_subcommand_from init" -l pull-pack -d "Pull Portable Knowledge Pack"
complete -c boresight -n "__fish_seen_subcommand_from init" -l pack-tag -r -d "Release tag"
complete -c boresight -n "__fish_seen_subcommand_from init" -l pack-url -r -d "Pack archive URL"
complete -c boresight -n "__fish_seen_subcommand_from init" -l expected-sha256 -r -d "Expected archive SHA-256"
complete -c boresight -n "__fish_seen_subcommand_from init" -l sha256sums-url -r -d "Verified SHA256SUMS URL"
complete -c boresight -n "__fish_seen_subcommand_from init" -l expected-manifest-sha256 -r -d "Expected manifest SHA-256"
complete -c boresight -n "__fish_seen_subcommand_from init" -l from-pack -r -d "Local pack path"
complete -c boresight -n "__fish_seen_subcommand_from init" -l overwrite -d "Overwrite existing DB"
complete -c boresight -n "__fish_seen_subcommand_from init" -l dry-run -d "Dry-run plan"
complete -c boresight -n "__fish_seen_subcommand_from init" -l json -d "JSON output"

complete -c boresight -n "__fish_seen_subcommand_from serve" -l host -r -d "Bind host"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l port -r -d "Bind port"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l uds -r -d "Unix domain socket path"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l ssl-certfile -r -d "TLS cert file"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l ssl-keyfile -r -d "TLS key file"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l ssl-ca-certs -r -d "TLS CA bundle"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l trusted-proxies -r -d "Trusted proxy CIDRs"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l readonly -d "Read-only DB mode"
complete -c boresight -n "__fish_seen_subcommand_from serve" -l sandbox -d "ASMIE sandbox mode"

complete -c boresight -n "__fish_seen_subcommand_from search" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from search" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from search" -l scope -r -a "all reports sections techniques cves custom_docs" -d "Search scope"
complete -c boresight -n "__fish_seen_subcommand_from search" -l mode -r -a "hybrid semantic lexical" -d "Search mode"
complete -c boresight -n "__fish_seen_subcommand_from search" -l format -r -a "table json jsonl md" -d "Output format"

complete -c boresight -n "__fish_seen_subcommand_from ask" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from ask" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from ask" -l readonly -d "Read-only DB mode"
complete -c boresight -n "__fish_seen_subcommand_from ask" -l program -r -d "Program filter"
complete -c boresight -n "__fish_seen_subcommand_from ask" -l format -r -a "md json" -d "Output format"

complete -c boresight -n "__fish_seen_subcommand_from triage" -l title -r -d "Finding title"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l desc -r -d "Finding description"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l readonly -d "Read-only DB mode"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l cvss-vector -r -d "CVSS v3.x vector"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l cvss-score -r -d "CVSS base score"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l template -r -a "h1 bugcrowd intigriti jira ghsa" -d "Disclosure template"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l no-llm -d "Deterministic triage"
complete -c boresight -n "__fish_seen_subcommand_from triage" -l draft -d "Emit finding draft"

complete -c boresight -n "__fish_seen_subcommand_from export" -l target -r -a "{targets_fish}" -d "Ecosystem target"
complete -c boresight -n "__fish_seen_subcommand_from export" -l program -r -d "Target program"
complete -c boresight -n "__fish_seen_subcommand_from export" -l scenario -r -d "Security scenario"
complete -c boresight -n "__fish_seen_subcommand_from export" -l vuln-class -r -d "Vulnerability class"
complete -c boresight -n "__fish_seen_subcommand_from export" -l tech -r -d "Stack technology"
complete -c boresight -n "__fish_seen_subcommand_from export" -l format -r -a "auto json yaml md" -d "Output format"
complete -c boresight -n "__fish_seen_subcommand_from export" -l out -r -d "Output file"
complete -c boresight -n "__fish_seen_subcommand_from export" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from export" -l state-db -r -d "State DB path"

complete -c boresight -n "__fish_seen_subcommand_from doc" -a "add list get delete search"
complete -c boresight -n "__fish_seen_subcommand_from doc" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from doc" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from session" -a "list show export verify"
complete -c boresight -n "__fish_seen_subcommand_from session" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from session" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from receipts" -a "verify rotate"
complete -c boresight -n "__fish_seen_subcommand_from receipts" -l db -r -d "SQLite DB path"
complete -c boresight -n "__fish_seen_subcommand_from receipts" -l state-db -r -d "State DB path"
complete -c boresight -n "__fish_seen_subcommand_from receipts" -l json -d "JSON output"
complete -c boresight -n "__fish_seen_subcommand_from engagement" -a "create list show export delete"
complete -c boresight -n "__fish_seen_subcommand_from engagement" -l format -r -a "table md json bundle" -d "Output format"
complete -c boresight -n "__fish_seen_subcommand_from engagement" -l out -r -d "Output file or zip path"
complete -c boresight -n "__fish_seen_subcommand_from engagement" -l json -d "JSON output"
complete -c boresight -n "__fish_seen_subcommand_from pack" -a "export verify import pull"
complete -c boresight -n "__fish_seen_subcommand_from pack" -l expected-sha256 -r -d "Expected archive SHA-256"
complete -c boresight -n "__fish_seen_subcommand_from pack" -l sha256sums-url -r -d "SHA256SUMS URL"
complete -c boresight -n "__fish_seen_subcommand_from pack" -l json -d "JSON output"
complete -c boresight -n "__fish_seen_subcommand_from doctor" -l fast -d "Skip large GGUF SHA-256"
complete -c boresight -n "__fish_seen_subcommand_from doctor" -l embedder-only -d "Embedder-only check"
complete -c boresight -n "__fish_seen_subcommand_from doctor" -l json -d "JSON output"
complete -c boresight -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"
"""

    raise ValueError(f"Unsupported shell: {shell}")


def _cmd_completion(args: argparse.Namespace) -> int:
    print(_render_completion_script(args.shell), end="")
    return 0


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

    # 2. ASMIE v0.5.0 shared library & CPU ISA (non-critical in --embedder-only mode)
    asmie_ok = False
    asmie_v5_ready = False
    asmie_detail: Dict[str, Any] = {"lib_path": str(settings.asmie_lib_path), "version": "0.5.0"}
    try:
        rt = AsmieRuntime(settings)
        info = rt.health_info()
        cpu = info.get("cpu", {})
        asmie_v5_ready = bool(info.get("v5_accel_ready"))
        asmie_ok = settings.asmie_lib_path.exists() and "error" not in cpu
        asmie_detail.update({
            "version": info.get("version", "0.5.0"),
            "v5_accel_ready": asmie_v5_ready,
            "accel_backend": info.get("accel_backend"),
            "tokenizer_backend": info.get("tokenizer_backend"),
            "grammar_backend": info.get("grammar_backend"),
            "cpu": cpu,
            "threads": settings.threads,
            "kv_dtype": settings.kv_dtype,
        })
    except Exception as exc:
        asmie_detail["error"] = str(exc)
    _add("asmie_runtime", asmie_ok, asmie_detail, critical=not embedder_only)

    # 3. LLM GGUF + SHA-256 + Tokenizer (HF Rust optional when ASMIE v0.5.0 TokIndex is ready)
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
            llm_detail["sha256_match"] = actual == expected
            llm_ok = actual == expected
    _add("llm_gguf", llm_ok, llm_detail, critical=not embedder_only)

    tok_ok = False
    tok_detail: Dict[str, Any] = {
        "path": str(settings.llm_tokenizer_path),
        "asmie_tok_index_available": asmie_v5_ready,
    }
    if settings.llm_tokenizer_path.exists():
        try:
            from tokenizers import Tokenizer

            t = Tokenizer.from_file(str(settings.llm_tokenizer_path))
            ids = t.encode("<|im_start|>system\nhi<|im_end|>", add_special_tokens=False).ids
            tok_ok = len(ids) >= 3 and ids[0] == 151644 and ids[-1] == 151645
            get_vs = getattr(t, "get_vocab_size", None)
            tok_detail["vocab_size"] = int(get_vs()) if callable(get_vs) else int(getattr(t, "vocab_size", 0) or 0)
            tok_detail["chatml_specials_ok"] = tok_ok
        except Exception as exc:
            tok_detail["error"] = str(exc)
    elif asmie_v5_ready and str(getattr(settings, "tokenizer_backend", "auto")).lower() != "hf":
        tok_ok = True
        tok_detail["mode"] = "asmie_tok_index_embedded_gguf"
    _add("llm_tokenizer", tok_ok, tok_detail, critical=not embedder_only)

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
                emb_detail["sha256_match"] = actual == expected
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
    color = _use_color(args)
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
            lbl = "PASS" if c["ok"] else ("FAIL" if c["critical"] else "WARN")
            tag = _sev_ansi(lbl, color=color)
            print(f"[{tag}] {c['check']}: {json.dumps(c['detail'], ensure_ascii=False)}")
        overall = _sev_ansi("HEALTHY" if report["ok"] else "ISSUES DETECTED", color=color)
        print(f"\nOverall: {overall}")
    return 0 if report["ok"] else 1


# ---------------------------------------------------------------------------
# Argument Parser Builder
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="boresight",
        description=f"{APP_NAME}: 100% local offensive-security intelligence engine",
    )
    p.add_argument("--version", action="version", version=f"{APP_NAME} {__version__}")
    p.add_argument("--no-color", action="store_true", help="Disable ANSI color output (also respects NO_COLOR env)")
    sub = p.add_subparsers(dest="command", required=True)

    # models
    sp = sub.add_parser("models", help="List, verify SHA-256 digests, or download official local models")
    sp.add_argument("models_action", choices=["list", "verify", "pull"])
    sp.add_argument("--profile", default="full", choices=sorted(MODEL_PROFILES_MAP.keys()))
    sp.add_argument("--force", action="store_true", help="Re-download artifacts even if already present and verified")
    sp.add_argument("--fast", action="store_true", help="Skip full SHA-256 hashing on verify")
    sp.add_argument("--allow-unpinned", action="store_true", help="Opt in to unpinned community model tiers (edge, workstation-7b, reranker-minilm)")
    sp.add_argument("--dry-run", action="store_true", help="Print planned downloads without performing network I/O")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_models)

    # init
    sp = sub.add_parser("init", help="Guided 1-command bootstrap: models, optional pack pull/import or seed corpus, and doctor")
    sp.add_argument("--db", default=None)
    sp.add_argument("--embedder-only", action="store_true", help="Lightweight 22 MiB MiniLM INT8 profile (no 1.86 GiB LLM GGUF)")
    sp.add_argument("--pull-pack", action="store_true", help="Download and import a pre-built Portable Knowledge Pack")
    sp.add_argument("--pack-tag", default="latest", help="Release tag for --pull-pack (default: latest)")
    sp.add_argument("--pack-url", default=None, help="Explicit archive URL override for --pull-pack")
    sp.add_argument("--expected-sha256", default=None, help="Expected 64-hex SHA-256 digest of the downloaded pack archive")
    sp.add_argument("--sha256sums-url", default=None, help="Optional verified HTTPS SHA256SUMS URL for --pull-pack")
    sp.add_argument("--from-pack", default=None, help="Import a local Portable Knowledge Pack directory, .tar.gz, or .zip archive")
    sp.add_argument("--expected-manifest-sha256", default=None, help="Expected SHA-256 hex digest of pack manifest.json")
    sp.add_argument("--overwrite", action="store_true", help="Overwrite existing database when importing a pack")
    sp.add_argument("--seed-limit", type=int, default=0, help="Optional initial HackerOne write-up sync count (via run_phase_a)")
    sp.add_argument("--dry-run", action="store_true", help="Show bootstrap plan without downloading or mutating files")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_init)

    # serve
    sp = sub.add_parser("serve", help="Start the local FastAPI server (Command Deck UI + MCP + OpenAI + Ollama + Anthropic + REST v1)")
    sp.add_argument("--host", default=os.environ.get("BORESIGHT_HOST", "127.0.0.1"))
    sp.add_argument("--port", type=int, default=int(os.environ.get("BORESIGHT_PORT", "8787")))
    sp.add_argument("--uds", default=None, help="Bind a Unix domain socket path instead of TCP host:port")
    sp.add_argument("--ssl-certfile", default=None, help="TLS server certificate PEM file (requires --ssl-keyfile)")
    sp.add_argument("--ssl-keyfile", default=None, help="TLS server private key PEM file (requires --ssl-certfile)")
    sp.add_argument("--ssl-ca-certs", default=None, help="Optional TLS CA certificate bundle for mTLS")
    sp.add_argument("--trusted-proxies", default=None, help="Comma-separated trusted proxy IPs/CIDRs (sets BORESIGHT_TRUSTED_PROXIES)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None, help="Optional separate SQLite state DB path for sessions/receipts/engagements (BORESIGHT_STATE_DB)")
    sp.add_argument("--readonly", action="store_true", help="Open SQLite DB in read-only mode (also via BORESIGHT_READONLY=1)")
    sp.add_argument("--sandbox", action="store_true", help="Enable ASMIE v0.5.0 kernel sandbox mode (BORESIGHT_ASMIE_SANDBOX=1)")
    sp.add_argument("--lora", default=None, help="Optional .asml LoRA adapter path")
    sp.add_argument("--lora-sha256", default=None)
    sp.add_argument("--threads", type=int, default=None)
    sp.add_argument("--reload", action="store_true")
    sp.add_argument("--log-level", default="info")
    sp.set_defaults(func=_cmd_serve)

    # mcp-stdio
    sp = sub.add_parser("mcp-stdio", help="Run Boresight MCP server over stdin/stdout (zero TCP ports)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None, help="Optional separate SQLite state DB path (BORESIGHT_STATE_DB)")
    sp.add_argument("--readonly", action="store_true")
    sp.add_argument("--sandbox", action="store_true", help="Enable ASMIE v0.5.0 kernel sandbox mode")
    sp.add_argument("--profile", default=None, choices=["core", "full"], help="MCP tool budget profile: core (10 tools) or full (20 tools, default)")
    sp.set_defaults(func=_cmd_mcp_stdio)

    # sync (opt-in incremental delta sync; strictly fails closed unless --online / --source-dir / --dry-run)
    sp = sub.add_parser("sync", help="Opt-in incremental threat-intel delta sync (preserves BORESIGHT_OFFLINE=1 default)")
    sp.add_argument("--delta", action="store_true", help="Run incremental 24h/7d delta overlay sync (KEV/EPSS/NVD/OSV)")
    sp.add_argument("--online", action="store_true", help="Explicitly opt in to outbound HTTPS delta downloads (offline by default)")
    sp.add_argument("--feeds", default="kev,epss,nvd,osv", help="Comma-separated delta feeds: kev,epss,nvd,osv")
    sp.add_argument("--window-hours", type=int, default=24, help="Lookback window in hours for delta queries (default: 24)")
    sp.add_argument("--source-dir", default=None, help="Optional local fixture/shuttle directory for air-gapped delta import")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None, help="Writable overlay DB path (never mutates read-only base pack)")
    sp.add_argument("--dry-run", action="store_true", help="Preview planned delta endpoints without network I/O")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_sync)

    # search
    sp = sub.add_parser("search", help="Run hybrid semantic + lexical search against the local KB")
    sp.add_argument("query")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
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

    # hunt
    sp = sub.add_parser("hunt", help="Generate a 1-command offline Target Attack Dossier")
    sp.add_argument("target", help='Target program, organization, or product name, e.g. "Shopify"')
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--focus", default=None, help='Optional feature or bug class focus, e.g. "webhook SSRF"')
    sp.add_argument("--tech", action="append", default=[], help='Detected software version (repeatable or comma-separated), e.g. --tech "nginx 1.24"')
    sp.add_argument("--limit", type=int, default=8)
    sp.add_argument("--with-llm", action="store_true", help="Append a local ASMIE executive briefing to the dossier")
    sp.add_argument("--engagement", default=None, help="Pin output dossier to an engagement slug")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.add_argument("--out", default=None, help="Write output dossier to file")
    sp.set_defaults(func=_cmd_hunt)

    # enrich
    sp = sub.add_parser("enrich", help="Enrich Nuclei, Burp, SARIF 2.1.0, Nmap, SBOM, Trivy, Semgrep, Checkov, Checksec, Shearwall, Bulkhead, Caplock, eBPF-Sentinel, or Metamorph offline")
    sp.add_argument("file", nargs="?", default=None, help="Path to scanner output or SBOM file (use '-' for stdin; omit when using --watch)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--format", default="auto", choices=list(_ENRICH_FORMAT_CHOICES))
    sp.add_argument("--fail-on", default="none", choices=list(_FAIL_ON_CHOICES))
    sp.add_argument("--include-review", action="store_true", help="Include SARIF kind='review' (ManualVerify) items in severity/CI policy evaluation")
    sp.add_argument("--baseline", default=None, help="Optional baseline scanner file or enriched JSON snapshot to diff against")
    sp.add_argument("--fail-on-new", action="store_true", help="Exit 2 on net-new or escalated regressions vs --baseline")
    sp.add_argument("--epss-threshold", type=float, default=50.0)
    sp.add_argument("--limit", type=int, default=3)
    sp.add_argument("--watch", default=None, help="Watch a directory for new/updated scan files and stream P0/P1 alerts")
    sp.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds for --watch (default: 2.0)")
    sp.add_argument("--once", action="store_true", help="Run a single --watch scan pass and exit")
    sp.add_argument("--engagement", default=None, help="Pin enriched report to an engagement slug")
    sp.add_argument("--output-format", default="md", choices=["md", "json", "sarif"])
    sp.add_argument("--md-out", default=None)
    sp.add_argument("--json-out", default=None)
    sp.add_argument("--sarif-out", default=None)
    sp.set_defaults(func=_cmd_enrich)

    # diff
    sp = sub.add_parser("diff", help="Diff two scanner outputs or enriched JSON snapshots into NEW/FIXED/PERSISTING/ESCALATED")
    sp.add_argument("old", help="Baseline scanner output or enriched JSON snapshot (or '-')")
    sp.add_argument("new", help="Current scanner output or enriched JSON snapshot (or '-')")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--input-format", default="auto", choices=list(_ENRICH_FORMAT_CHOICES))
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.add_argument("--fail-on-new", action="store_true", help="Exit 2 on any net-new or escalated finding")
    sp.add_argument("--fail-on", default="none", choices=list(_FAIL_ON_CHOICES))
    sp.add_argument("--epss-threshold", type=float, default=50.0)
    sp.add_argument("--limit", type=int, default=3)
    sp.add_argument("--out", default=None, help="Write diff report to file")
    sp.set_defaults(func=_cmd_diff)

    # ask
    sp = sub.add_parser("ask", help="Ask the 100%% local ASMIE v0.5.0 security analyst (pass '-' to read from stdin)")
    sp.add_argument("question", help="Security question text, or '-' to read from stdin")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--readonly", action="store_true", help="Open corpus database in read-only mode")
    sp.add_argument("--program", default=None)
    sp.add_argument("--topic", default=None)
    sp.add_argument("--scope", default="all")
    sp.add_argument("--mode", default="hybrid", choices=["hybrid", "semantic", "lexical"])
    sp.add_argument("--limit", type=int, default=6)
    sp.add_argument("--max-tokens", type=int, default=512)
    sp.add_argument("--engagement", default=None, help="Pin Q&A answer to an engagement slug")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.set_defaults(func=_cmd_ask)

    # triage
    sp = sub.add_parser("triage", help="Pre-submission bug bounty finding triage (works in deterministic mode without LLM)")
    sp.add_argument("--title", required=True)
    sp.add_argument("--desc", default="", help="Finding description text, or '-' to read from stdin")
    sp.add_argument("--desc-file", default=None, help="Path to description text file, or '-' to read from stdin")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--readonly", action="store_true", help="Open corpus database in read-only mode")
    sp.add_argument("--program", default=None)
    sp.add_argument("--weakness", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--cvss-vector", default=None, help="Optional CVSS v3.0/v3.1 vector string (computed offline)")
    sp.add_argument("--cvss-score", type=float, default=None, help="Optional explicit numeric CVSS base score (0.0..10.0)")
    sp.add_argument("--template", default="h1", choices=list(VALID_TRIAGE_TEMPLATES), help="Disclosure draft template (default: h1)")
    sp.add_argument("--no-llm", "--deterministic", dest="no_llm", action="store_true", help="Force fast deterministic heuristic triage without loading LLM")
    sp.add_argument("--engagement", default=None, help="Pin triage verdict and draft to an engagement slug")
    sp.add_argument("--draft", action="store_true", help="Output submission-ready Markdown finding draft")
    sp.add_argument("--out", default=None, help="Write triage verdict or finding draft to file")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.set_defaults(func=_cmd_triage)

    # export
    sp = sub.add_parser("export", help="Export schema-validated offline ecosystem bundles (metamorph, bounty-report-studio, ebpf-sentinel, bulkhead-kev-catalog, ironforge-cti-pack, caisson-pov-seed)")
    sp.add_argument("--target", required=True, choices=list(VALID_ECOSYSTEM_TARGETS), help="Downstream ecosystem target")
    sp.add_argument("--program", default="Shopify", help="Target program or organization (default: Shopify)")
    sp.add_argument("--scenario", default=None, help="Finding or threat scenario description")
    sp.add_argument("--vuln-class", default="SSRF", help="Vulnerability class (default: SSRF)")
    sp.add_argument("--protection", default="ssrf", help="Defense protection category for bypass lookup (default: ssrf)")
    sp.add_argument("--tech", action="append", default=[], help="Stack technology/version (repeatable or comma-separated)")
    sp.add_argument("--limit", type=int, default=5, help="Max items per section (default: 5)")
    sp.add_argument("--format", default="auto", choices=["auto", "json", "yaml", "md"], help="Output serialization format")
    sp.add_argument("--out", default=None, help="Optional output file path")
    sp.add_argument("--no-validate", action="store_true", help="Skip Draft 2020-12 JSON schema validation")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.set_defaults(func=_cmd_export)

    # add-doc (preserved top-level alias for 100% backwards compatibility)
    sp = sub.add_parser("add-doc", help="Ingest a private Markdown note into custom_docs + Int8 vectors (use '-' for stdin)")
    sp.add_argument("file", help="Path to Markdown note file, or '-' to read from stdin")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--slug", default=None)
    sp.add_argument("--title", default=None)
    sp.add_argument("--program", default=None)
    sp.add_argument("--class", dest="vuln_class", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--tags", default="")
    sp.add_argument("--no-embed", action="store_true")
    sp.add_argument("--engagement", default=None, help="Pin ingested note to an engagement slug")
    sp.set_defaults(func=_cmd_add_doc)

    # doc {add,list,get,delete,search}
    sp_doc = sub.add_parser("doc", help="Manage private Markdown notes in custom_docs (add, list, get, delete, search)")
    doc_sub = sp_doc.add_subparsers(dest="doc_action", required=True)

    sp_da = doc_sub.add_parser("add", help="Ingest a Markdown note from file or '-' stdin")
    sp_da.add_argument("file", help="Path to Markdown file, or '-' for stdin")
    sp_da.add_argument("--db", default=None)
    sp_da.add_argument("--state-db", default=None)
    sp_da.add_argument("--slug", default=None)
    sp_da.add_argument("--title", default=None)
    sp_da.add_argument("--program", default=None)
    sp_da.add_argument("--class", dest="vuln_class", default=None)
    sp_da.add_argument("--severity", default=None)
    sp_da.add_argument("--tags", default="")
    sp_da.add_argument("--no-embed", action="store_true")
    sp_da.add_argument("--engagement", default=None)
    sp_da.set_defaults(func=_cmd_doc)

    sp_dl = doc_sub.add_parser("list", help="List private custom docs")
    sp_dl.add_argument("--db", default=None)
    sp_dl.add_argument("--state-db", default=None)
    sp_dl.add_argument("--program", default=None)
    sp_dl.add_argument("--class", dest="vuln_class", default=None)
    sp_dl.add_argument("--q", default=None)
    sp_dl.add_argument("--limit", type=int, default=50)
    sp_dl.add_argument("--offset", type=int, default=0)
    sp_dl.add_argument("--format", default="table", choices=["table", "json", "md"])
    sp_dl.set_defaults(func=_cmd_doc)

    sp_dg = doc_sub.add_parser("get", help="Show a private custom doc by slug")
    sp_dg.add_argument("slug")
    sp_dg.add_argument("--db", default=None)
    sp_dg.add_argument("--state-db", default=None)
    sp_dg.add_argument("--format", default="md", choices=["md", "json"])
    sp_dg.set_defaults(func=_cmd_doc)

    sp_dd = doc_sub.add_parser("delete", help="Delete a private custom doc by slug")
    sp_dd.add_argument("slug")
    sp_dd.add_argument("--db", default=None)
    sp_dd.add_argument("--state-db", default=None)
    sp_dd.add_argument("--json", action="store_true")
    sp_dd.set_defaults(func=_cmd_doc)

    sp_ds = doc_sub.add_parser("search", help="Search private custom docs via hybrid/semantic/lexical search")
    sp_ds.add_argument("query")
    sp_ds.add_argument("--db", default=None)
    sp_ds.add_argument("--state-db", default=None)
    sp_ds.add_argument("--program", default=None)
    sp_ds.add_argument("--class", dest="vuln_class", default=None)
    sp_ds.add_argument("--mode", default="hybrid", choices=["hybrid", "semantic", "lexical"])
    sp_ds.add_argument("--limit", type=int, default=10)
    sp_ds.add_argument("--format", default="table", choices=["table", "json", "md"])
    sp_ds.set_defaults(func=_cmd_doc)

    # session {list,show,export,verify}
    sp_sess = sub.add_parser("session", help="List, show, export, and verify local agent sessions")
    sess_sub = sp_sess.add_subparsers(dest="session_action", required=True)

    sp_sl = sess_sub.add_parser("list", help="List stored agent sessions")
    sp_sl.add_argument("--db", default=None)
    sp_sl.add_argument("--state-db", default=None)
    sp_sl.add_argument("--limit", type=int, default=30)
    sp_sl.add_argument("--offset", type=int, default=0)
    sp_sl.add_argument("--format", default="table", choices=["table", "json"])
    sp_sl.set_defaults(func=_cmd_session)

    sp_ss = sess_sub.add_parser("show", help="Show full turns and receipts for an agent session")
    sp_ss.add_argument("session_id")
    sp_ss.add_argument("--db", default=None)
    sp_ss.add_argument("--state-db", default=None)
    sp_ss.add_argument("--format", default="md", choices=["md", "json"])
    sp_ss.set_defaults(func=_cmd_session)

    sp_se = sess_sub.add_parser("export", help="Export an agent session as Markdown or JSON")
    sp_se.add_argument("session_id")
    sp_se.add_argument("--db", default=None)
    sp_se.add_argument("--state-db", default=None)
    sp_se.add_argument("--format", default="md", choices=["md", "json"])
    sp_se.add_argument("--out", default=None)
    sp_se.set_defaults(func=_cmd_session)

    sp_sv = sess_sub.add_parser("verify", help="Verify HMAC receipt chain for an agent session")
    sp_sv.add_argument("session_id")
    sp_sv.add_argument("--db", default=None)
    sp_sv.add_argument("--state-db", default=None)
    sp_sv.add_argument("--json", action="store_true")
    sp_sv.set_defaults(func=_cmd_session)

    # receipts {verify,rotate}
    sp_rcpt = sub.add_parser("receipts", help="Verify HMAC-SHA256 tool receipt chains or rotate local signing keys")
    rcpt_sub = sp_rcpt.add_subparsers(dest="receipts_action", required=True)

    sp_rv = rcpt_sub.add_parser("verify", help="Verify global or session receipt chain (exit 0 ok / exit 1 broken)")
    sp_rv.add_argument("--db", default=None)
    sp_rv.add_argument("--state-db", default=None)
    sp_rv.add_argument("--session", default=None, help="Verify a single session ID instead of the global ledger")
    sp_rv.add_argument("--json", action="store_true")
    sp_rv.set_defaults(func=_cmd_receipts)

    sp_rr = rcpt_sub.add_parser("rotate", help="Rotate the local HMAC receipt key via keyring")
    sp_rr.add_argument("--db", default=None)
    sp_rr.add_argument("--state-db", default=None)
    sp_rr.add_argument("--label", default=None, help="Optional human label suffix for the new key ID")
    sp_rr.add_argument("--json", action="store_true")
    sp_rr.set_defaults(func=_cmd_receipts)

    # engagement {create,list,show,export,delete}
    sp_eng = sub.add_parser("engagement", help="Create, inspect, and export assessment engagements with pinned artifacts")
    eng_sub = sp_eng.add_subparsers(dest="engagement_action", required=True)

    sp_ec = eng_sub.add_parser("create", help="Create or update an assessment engagement")
    sp_ec.add_argument("slug")
    sp_ec.add_argument("--name", default=None, help="Human-readable engagement name (defaults to slug)")
    sp_ec.add_argument("--target", default=None)
    sp_ec.add_argument("--program", default=None)
    sp_ec.add_argument("--scope", action="append", default=[], help="In-scope asset/domain (repeatable or comma-separated)")
    sp_ec.add_argument("--status", default="active", choices=["active", "paused", "completed", "archived"])
    sp_ec.add_argument("--notes", default=None)
    sp_ec.add_argument("--db", default=None)
    sp_ec.add_argument("--state-db", default=None)
    sp_ec.add_argument("--json", action="store_true")
    sp_ec.set_defaults(func=_cmd_engagement)

    sp_el = eng_sub.add_parser("list", help="List engagements")
    sp_el.add_argument("--db", default=None)
    sp_el.add_argument("--state-db", default=None)
    sp_el.add_argument("--status", default=None)
    sp_el.add_argument("--program", default=None)
    sp_el.add_argument("--limit", type=int, default=50)
    sp_el.add_argument("--offset", type=int, default=0)
    sp_el.add_argument("--format", default="table", choices=["table", "json"])
    sp_el.set_defaults(func=_cmd_engagement)

    sp_es = eng_sub.add_parser("show", help="Show engagement details and pinned artifacts")
    sp_es.add_argument("slug")
    sp_es.add_argument("--db", default=None)
    sp_es.add_argument("--state-db", default=None)
    sp_es.add_argument("--format", default="md", choices=["md", "json"])
    sp_es.set_defaults(func=_cmd_engagement)

    sp_ex = eng_sub.add_parser("export", help="Export engagement report as Markdown, JSON, or signed offline .zip bundle")
    sp_ex.add_argument("slug")
    sp_ex.add_argument("--db", default=None)
    sp_ex.add_argument("--state-db", default=None)
    sp_ex.add_argument("--format", default="md", choices=["md", "json", "bundle"])
    sp_ex.add_argument("--out", default=None)
    sp_ex.add_argument("--json", action="store_true", help="Emit JSON summary when exporting --format bundle")
    sp_ex.set_defaults(func=_cmd_engagement)

    sp_ed = eng_sub.add_parser("delete", help="Delete an engagement and its pinned artifacts")
    sp_ed.add_argument("slug")
    sp_ed.add_argument("--db", default=None)
    sp_ed.add_argument("--state-db", default=None)
    sp_ed.add_argument("--json", action="store_true")
    sp_ed.set_defaults(func=_cmd_engagement)

    # pack {export,verify,import,pull}
    sp_pack = sub.add_parser("pack", help="Export, verify, import, or pull a 360-degree Portable Knowledge Pack")
    sp_pack.add_argument("--db", dest="pack_parent_db", default=None)
    pack_sub = sp_pack.add_subparsers(dest="pack_action", required=True)

    sp_pe = pack_sub.add_parser("export", help="Export a self-contained Portable Knowledge Pack")
    sp_pe.add_argument("out_dir", nargs="?", default=None)
    sp_pe.add_argument("--db", default=None)
    sp_pe.add_argument("--include-private", action="store_true", help="Include private notes/sessions/receipts")
    sp_pe.add_argument("--no-assets", action="store_true", help="Do not bundle subdomains/logos assets")
    sp_pe.add_argument("--logos-dir", default=None)
    sp_pe.add_argument("--subdomains-dir", default=None)
    sp_pe.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sp_pe.set_defaults(func=_cmd_pack)

    sp_pv = pack_sub.add_parser("verify", help="Cryptographically and structurally verify a Portable Knowledge Pack")
    sp_pv.add_argument("pack_dir", nargs="?", default=None)
    sp_pv.add_argument("--db", default=None)
    sp_pv.add_argument("--expected-manifest-sha256", default=None, help="Pin exact expected SHA-256 of manifest.json")
    sp_pv.add_argument("--no-check-indexes", action="store_true", help="Skip canonical SQLite index parity check")
    sp_pv.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sp_pv.set_defaults(func=_cmd_pack)

    sp_pi = pack_sub.add_parser("import", help="Verify and import a Portable Knowledge Pack directory or archive")
    sp_pi.add_argument("pack_dir", help="Pack directory, .tar.gz, .tgz, or .zip archive")
    sp_pi.add_argument("target_db", nargs="?", default=None)
    sp_pi.add_argument("--db", default=None)
    sp_pi.add_argument("--overwrite", action="store_true")
    sp_pi.add_argument("--expected-manifest-sha256", default=None, help="Pin exact expected SHA-256 of manifest.json")
    sp_pi.add_argument("--logos-dir", default=None)
    sp_pi.add_argument("--subdomains-dir", default=None)
    sp_pi.add_argument("--no-restore-assets", action="store_true")
    sp_pi.add_argument("--json", action="store_true", help="Emit machine-readable JSON output")
    sp_pi.set_defaults(func=_cmd_pack)

    sp_pp = pack_sub.add_parser("pull", help="Download (and optionally import) a hosted Portable Knowledge Pack")
    sp_pp.add_argument("--db", default=None)
    sp_pp.add_argument("--tag", default="latest", help="Release tag to pull (default: latest)")
    sp_pp.add_argument("--url", default=None, help="Explicit pack archive URL override")
    sp_pp.add_argument("--expected-sha256", default=None, help="Expected SHA-256 hex digest of the downloaded archive")
    sp_pp.add_argument("--sha256sums-url", default=None, help="Optional verified HTTPS SHA256SUMS URL")
    sp_pp.add_argument("--expected-manifest-sha256", default=None, help="Expected SHA-256 hex digest of manifest.json when importing")
    sp_pp.add_argument("--out", default=None, help="Output directory for downloaded pack archive")
    sp_pp.add_argument("--import", dest="do_import", action="store_true", help="Verify and import the pack after downloading")
    sp_pp.add_argument("--overwrite", action="store_true", help="Overwrite target DB when used with --import")
    sp_pp.add_argument("--dry-run", action="store_true", help="Show planned download without network I/O")
    sp_pp.add_argument("--json", action="store_true")
    sp_pp.set_defaults(func=_cmd_pack)

    # backup & restore
    sp_bk = sub.add_parser("backup", help="Create an online full-state backup archive (corpus + state DB + keys + assets)")
    sp_bk.add_argument("dest", help="Destination .tar.gz archive path")
    sp_bk.add_argument("--db", default=None)
    sp_bk.add_argument("--state-db", default=None)
    sp_bk.add_argument("--receipt-key", default=None)
    sp_bk.add_argument("--logos-dir", default=None)
    sp_bk.add_argument("--subdomains-dir", default=None)
    sp_bk.add_argument("--json", action="store_true")
    sp_bk.set_defaults(func=_cmd_backup)

    sp_rs = sub.add_parser("restore", help="Verify and restore a full-state Boresight backup archive")
    sp_rs.add_argument("archive", help="Source backup .tar.gz archive path")
    sp_rs.add_argument("--db", default=None)
    sp_rs.add_argument("--state-db", default=None)
    sp_rs.add_argument("--receipt-key", default=None)
    sp_rs.add_argument("--logos-dir", default=None)
    sp_rs.add_argument("--subdomains-dir", default=None)
    sp_rs.add_argument("--overwrite", action="store_true")
    sp_rs.add_argument("--expected-manifest-sha256", default=None)
    sp_rs.add_argument("--json", action="store_true")
    sp_rs.set_defaults(func=_cmd_restore)

    # doctor
    sp = sub.add_parser("doctor", help="Verify ASMIE v0.5.0, model SHA-256, ONNX embedder, SQLite & FTS5")
    sp.add_argument("--db", default=None)
    sp.add_argument("--fast", action="store_true", help="Skip full 1.86 GiB GGUF SHA-256 hashing")
    sp.add_argument("--embedder-only", action="store_true", help="Pass when ONNX embedder + SQLite/FTS5 are healthy without LLM GGUF")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_doctor)

    # completion
    sp_comp = sub.add_parser("completion", help="Print shell completion script for bash, zsh, or fish")
    sp_comp.add_argument("shell", choices=["bash", "zsh", "fish"])
    sp_comp.set_defaults(func=_cmd_completion)

    return p


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args) or 0)
    except FileNotFoundError as exc:
        msg = str(exc) or "Required file not found."
        if "Boresight database not found" in msg:
            sys.stderr.write(
                f"Error: {msg}. Run `boresight init` (or `boresight pack import <pack>`), "
                "pass `--db <path>`, or set `BORESIGHT_DB`.\n"
            )
        else:
            sys.stderr.write(f"Error: {msg}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
