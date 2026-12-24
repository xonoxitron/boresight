"""Boresight CLI (`boresight init|models|serve|mcp-stdio|search|hunt|enrich|diff|ask|triage|add-doc|doc|session|receipts|engagement|pack|backup|restore|doctor|completion`)."""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib
import inspect
import json
import os
import shutil
import sqlite3
import sys
import tarfile
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import APP_NAME, __version__
from .config import BoresightSettings, EMBEDDER_PRESETS, KNOWN_MODEL_SHA256, reset_settings
from .sdk import VALID_TRIAGE_TEMPLATES, _call_supported, _state_fetchall, _state_fetchone

_ENRICH_FORMAT_CHOICES: Tuple[str, ...] = (
    "auto",
    "nuclei",
    "burp",
    "sarif",
    "nmap",
    "sbom",
    "ebpf-sentinel",
    "metamorph",
)
_FAIL_ON_CHOICES: Tuple[str, ...] = ("none", "kev", "critical", "high", "medium", "low")
_WATCH_EXTENSIONS: Tuple[str, ...] = (".jsonl", ".json", ".xml", ".sarif")
_MAX_RESTORE_ARCHIVE_BYTES = 4 * 1024 * 1024 * 1024  # 4 GiB streamed cap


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
# Portable Pack Pull & Backup/Restore Compatibility Wrappers
# ---------------------------------------------------------------------------


def _pull_portable_pack_compat(
    settings: BoresightSettings,
    *,
    tag: str = "latest",
    url: Optional[str] = None,
    expected_sha256: Optional[str] = None,
    expected_manifest_sha256: Optional[str] = None,
    out_dir: Optional[str | Path] = None,
    do_import: bool = False,
    overwrite: bool = False,
    dry_run: bool = False,
    progress_cb: Optional[Callable[[str, int, int], None]] = None,
) -> Dict[str, Any]:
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

    pull_fn = getattr(models_mod, "pull_portable_pack", None)
    if callable(pull_fn):
        sig = inspect.signature(pull_fn)
        pnames = list(sig.parameters.keys())
        can_use_canonical = bool(expected_sha256) or not dry_run
        if pnames and pnames[0] == "url":
            if expected_sha256 or not dry_run:
                res = _call_supported(
                    pull_fn,
                    eff_url,
                    dest_dir=dest_root,
                    expected_sha256=expected_sha256 or "",
                    expected_bytes=0,
                    filename=archive_name,
                    dry_run=dry_run,
                    force=overwrite,
                    progress_cb=progress_cb,
                    settings=settings,
                )
            else:
                # Dry-run without explicit expected_sha256: call if accepted, else emit clean dry-run plan
                try:
                    res = _call_supported(
                        pull_fn,
                        eff_url,
                        dest_dir=dest_root,
                        expected_sha256="",
                        expected_bytes=0,
                        filename=archive_name,
                        dry_run=True,
                        progress_cb=progress_cb,
                        settings=settings,
                    )
                except ValueError:
                    res = None
        elif can_use_canonical:
            res = _call_supported(
                pull_fn,
                settings,
                tag=clean_tag,
                url=eff_url,
                expected_sha256=expected_sha256,
                expected_manifest_sha256=expected_manifest_sha256,
                out_dir=dest_root,
                dest_dir=dest_root,
                import_pack=do_import,
                overwrite=overwrite,
                dry_run=dry_run,
                progress_cb=progress_cb,
            )
        else:
            res = None

        if isinstance(res, dict):
            res = dict(res)
            res.setdefault("ok", True)
            res.setdefault("tag", clean_tag)
            res.setdefault("url", eff_url)
            resolved_arc = res.get("archive_path") or res.get("path") or str(archive_path)
            res["archive_path"] = str(resolved_arc)
            res["path"] = str(resolved_arc)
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

    if dry_run:
        return {
            "ok": True,
            "dry_run": True,
            "status": "would_download",
            "tag": clean_tag,
            "url": eff_url,
            "path": str(archive_path),
            "archive_path": str(archive_path),
            "expected_sha256": expected_sha256,
            "expected_manifest_sha256": expected_manifest_sha256,
            "will_import": bool(do_import),
            "target_db": str(settings.db_path),
        }

    dest_root.mkdir(parents=True, exist_ok=True)
    if expected_sha256:
        dl_bytes, actual_sha = models_mod._download_with_resume(
            eff_url,
            archive_path,
            expected_sha256.lower(),
            0,
            progress_cb=progress_cb,
            label=archive_name,
        )
    else:
        import urllib.parse
        import urllib.request

        parsed_url = urllib.parse.urlparse(eff_url)
        if parsed_url.scheme != "https" or not parsed_url.hostname:
            raise ValueError(f"Refusing non-HTTPS portable pack URL: {eff_url!r}")

        part_path = archive_path.with_name(archive_path.name + ".part")
        req = urllib.request.Request(eff_url, headers={"User-Agent": models_mod.USER_AGENT})
        opener = urllib.request.build_opener(models_mod._SafeHttpsRedirectHandler())
        downloaded = 0
        with opener.open(req, timeout=120) as resp:
            cl_hdr = resp.headers.get("Content-Length")
            total = int(cl_hdr) if (cl_hdr and cl_hdr.isdigit()) else 0
            with part_path.open("wb") as out_f:
                while True:
                    chunk = resp.read(models_mod.CHUNK_SIZE)
                    if not chunk:
                        break
                    out_f.write(chunk)
                    downloaded += len(chunk)
                    if progress_cb is not None:
                        progress_cb(archive_name, downloaded, total)
        actual_sha = models_mod.sha256_file(part_path)
        dl_bytes = part_path.stat().st_size
        os.replace(part_path, archive_path)

    out: Dict[str, Any] = {
        "ok": True,
        "dry_run": False,
        "status": "downloaded_verified" if expected_sha256 else "downloaded",
        "tag": clean_tag,
        "url": eff_url,
        "path": str(archive_path),
        "archive_path": str(archive_path),
        "bytes": dl_bytes,
        "sha256": actual_sha,
    }
    if do_import:
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
        imp_res = _call_supported(
            mod.import_pack,
            archive_path,
            settings.db_path,
            overwrite=overwrite,
            expected_manifest_sha256=expected_manifest_sha256,
            logos_dir=settings.logos_dir,
            subdomains_dir=settings.subdomains_dir,
            restore_assets=True,
        )
        out["imported"] = bool(imp_res.get("imported", True))
        out["import_result"] = imp_res
    return out


def _backup_state_fallback(
    db_path: Path,
    dest_archive: Path,
    *,
    state_db_path: Optional[Path] = None,
    receipt_key_path: Optional[Path] = None,
    logos_dir: Optional[Path] = None,
    subdomains_dir: Optional[Path] = None,
) -> Dict[str, Any]:
    """Online full-state SQLite + receipt key + assets backup archive (.tar.gz)."""
    db_p = db_path.expanduser().resolve()
    if not db_p.is_file():
        raise FileNotFoundError(f"Database not found: {db_p}")
    dest_p = dest_archive.expanduser().resolve()
    dest_p.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="boresight_backup_") as td:
        stage = Path(td)
        files_meta: Dict[str, Dict[str, Any]] = {}

        def _backup_sqlite(src: Path, dst_rel: str) -> None:
            dst = stage / dst_rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            s_conn = sqlite3.connect(str(src), timeout=30.0)
            try:
                d_conn = sqlite3.connect(str(dst), timeout=30.0)
                try:
                    s_conn.backup(d_conn, pages=256, sleep=0.005)
                finally:
                    d_conn.close()
            finally:
                s_conn.close()
            files_meta[dst_rel] = {"sha256": _sha256_file(dst), "bytes": dst.stat().st_size}

        _backup_sqlite(db_p, "boresight.db")
        if state_db_path and state_db_path.expanduser().resolve().is_file():
            st_p = state_db_path.expanduser().resolve()
            if st_p != db_p:
                _backup_sqlite(st_p, "boresight_state.db")

        has_secrets = False
        rk = receipt_key_path.expanduser().resolve() if receipt_key_path else (db_p.parent / ".receipt_key")
        for key_candidate, rel_name in (
            (rk, "secrets/.receipt_key"),
            (rk.with_name(".receipt_keys.json"), "secrets/.receipt_keys.json"),
        ):
            if key_candidate.is_file():
                dst = stage / rel_name
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(key_candidate, dst)
                os.chmod(dst, 0o600)
                files_meta[rel_name] = {
                    "sha256": _sha256_file(dst),
                    "bytes": dst.stat().st_size,
                    "mode": "0600",
                }
                has_secrets = True

        for src_dir, rel_prefix in (
            (subdomains_dir, "assets/subdomains"),
            (logos_dir, "assets/logos"),
        ):
            if src_dir and Path(src_dir).is_dir():
                base_d = Path(src_dir).resolve()
                for item in sorted(base_d.iterdir()):
                    if item.is_file() and not item.is_symlink():
                        rel = f"{rel_prefix}/{item.name}"
                        dst = stage / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(item, dst)
                        files_meta[rel] = {"sha256": _sha256_file(dst), "bytes": dst.stat().st_size}

        manifest = {
            "schema": "boresight-state-backup-v1",
            "created_at": _now_iso(),
            "has_secrets": has_secrets,
            "files": files_meta,
        }
        m_path = stage / "backup_manifest.json"
        m_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        manifest_sha = _sha256_file(m_path)

        tmp_arc = dest_p.with_name(dest_p.name + f".{os.getpid()}.tmp")
        with tarfile.open(tmp_arc, "w:gz") as tf:
            tf.add(m_path, arcname="backup_manifest.json")
            for rel in sorted(files_meta.keys()):
                tf.add(stage / rel, arcname=rel)
        os.replace(tmp_arc, dest_p)
        if has_secrets:
            try:
                os.chmod(dest_p, 0o600)
            except OSError:
                pass

    return {
        "ok": True,
        "archive": str(dest_p),
        "bytes": dest_p.stat().st_size,
        "file_count": len(files_meta),
        "manifest_sha256": manifest_sha,
        "has_secrets": has_secrets,
    }


def _restore_state_fallback(
    archive_path: Path,
    target_db_path: Path,
    *,
    state_db_path: Optional[Path] = None,
    receipt_key_path: Optional[Path] = None,
    logos_dir: Optional[Path] = None,
    subdomains_dir: Optional[Path] = None,
    overwrite: bool = False,
    expected_manifest_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Safely verify and restore a Boresight full-state backup archive."""
    arc_p = archive_path.expanduser().resolve()
    if not arc_p.is_file():
        raise FileNotFoundError(f"Backup archive not found: {arc_p}")
    dst_db = target_db_path.expanduser().resolve()
    if dst_db.exists() and not overwrite:
        raise FileExistsError(f"Target DB already exists (pass --overwrite): {dst_db}")

    with tempfile.TemporaryDirectory(prefix="boresight_restore_") as td:
        stage = Path(td).resolve()
        extracted_bytes = 0
        with tarfile.open(arc_p, "r:*") as tf:
            for member in tf.getmembers():
                if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                    raise ValueError(f"Links/special files forbidden in backup archive: {member.name!r}")
                norm = member.name.replace("\\", "/")
                if norm.startswith("/") or ".." in norm.split("/"):
                    raise ValueError(f"Unsafe path in backup archive: {member.name!r}")
                target = (stage / norm).resolve()
                target.relative_to(stage)
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                if not member.isfile():
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                src_f = tf.extractfile(member)
                if src_f is None:
                    continue
                with src_f, target.open("wb") as out_f:
                    while True:
                        chunk = src_f.read(1024 * 1024)
                        if not chunk:
                            break
                        extracted_bytes += len(chunk)
                        if extracted_bytes > _MAX_RESTORE_ARCHIVE_BYTES:
                            raise ValueError("Backup archive exceeds uncompressed safety limit.")
                        out_f.write(chunk)

        m_path = stage / "backup_manifest.json"
        if not m_path.is_file():
            raise FileNotFoundError("backup_manifest.json missing from archive")
        actual_m_sha = _sha256_file(m_path)
        if expected_manifest_sha256 and actual_m_sha.lower() != expected_manifest_sha256.strip().lower():
            raise ValueError(
                f"Backup manifest SHA-256 mismatch: expected {expected_manifest_sha256}, got {actual_m_sha}"
            )
        manifest = json.loads(m_path.read_text(encoding="utf-8"))
        files_meta: Dict[str, Dict[str, Any]] = manifest.get("files") or {}
        for rel, info in files_meta.items():
            fp = (stage / rel).resolve()
            fp.relative_to(stage)
            if not fp.is_file():
                raise FileNotFoundError(f"Missing archived file listed in manifest: {rel}")
            if _sha256_file(fp) != info["sha256"]:
                raise ValueError(f"SHA-256 mismatch for {rel}")

        def _atomic_restore_db(src_file: Path, dest_file: Path) -> None:
            dest_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_f = dest_file.parent / f".{dest_file.name}.restore.{os.getpid()}.tmp"
            shutil.copy2(src_file, tmp_f)
            conn = sqlite3.connect(str(tmp_f), timeout=30.0)
            try:
                conn.execute("PRAGMA journal_mode = WAL;")
                ic = conn.execute("PRAGMA integrity_check;").fetchone()[0]
                if ic != "ok":
                    raise RuntimeError(f"Restored DB integrity_check failed: {ic}")
            finally:
                conn.close()
            for sc in (Path(f"{dest_file}-wal"), Path(f"{dest_file}-shm")):
                sc.unlink(missing_ok=True)
            os.replace(tmp_f, dest_file)
            for sc in (Path(f"{tmp_f}-wal"), Path(f"{tmp_f}-shm")):
                sc.unlink(missing_ok=True)

        _atomic_restore_db(stage / "boresight.db", dst_db)
        restored_state_db: Optional[str] = None
        if (stage / "boresight_state.db").is_file():
            st_dst = (
                state_db_path.expanduser().resolve()
                if state_db_path
                else (dst_db.parent / "boresight_state.db")
            )
            _atomic_restore_db(stage / "boresight_state.db", st_dst)
            restored_state_db = str(st_dst)

        restored_secrets: List[str] = []
        rk_dst = (
            receipt_key_path.expanduser().resolve()
            if receipt_key_path
            else (dst_db.parent / ".receipt_key")
        )
        for rel_name, dst_key in (
            ("secrets/.receipt_key", rk_dst),
            ("secrets/.receipt_keys.json", rk_dst.with_name(".receipt_keys.json")),
        ):
            src_k = stage / rel_name
            if src_k.is_file():
                dst_key.parent.mkdir(parents=True, exist_ok=True)
                tmp_k = dst_key.with_name(dst_key.name + ".restore.tmp")
                fd = os.open(str(tmp_k), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
                try:
                    os.write(fd, src_k.read_bytes())
                finally:
                    os.close(fd)
                os.replace(tmp_k, dst_key)
                try:
                    os.chmod(dst_key, 0o600)
                except OSError:
                    pass
                restored_secrets.append(str(dst_key))

        restored_assets = {"subdomains": 0, "logos": 0}
        for key_name, src_sub, dst_dir in (
            ("subdomains", stage / "assets" / "subdomains", subdomains_dir or (dst_db.parent / "subdomains")),
            ("logos", stage / "assets" / "logos", logos_dir or (dst_db.parent / "logos")),
        ):
            if src_sub.is_dir():
                d_out = Path(dst_dir).expanduser().resolve()
                d_out.mkdir(parents=True, exist_ok=True)
                for f in sorted(src_sub.iterdir()):
                    if f.is_file():
                        shutil.copy2(f, d_out / f.name)
                        restored_assets[key_name] += 1

    return {
        "ok": True,
        "restored": True,
        "target_db": str(dst_db),
        "state_db": restored_state_db,
        "manifest_sha256": actual_m_sha,
        "restored_secrets": restored_secrets,
        "restored_assets": restored_assets,
    }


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
        res = verify_models(settings, profile=profile, fast=args.fast)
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
    reset_settings()
    uvicorn.run(
        "boresight.main:create_app",
        factory=True,
        host=args.host,
        port=args.port,
        reload=args.reload,
        log_level=args.log_level,
        timeout_graceful_shutdown=20,
    )
    return 0


def _cmd_mcp_stdio(args: argparse.Namespace) -> int:
    from .api.mcp import run_stdio_loop
    from .sdk import BoresightKB

    if getattr(args, "state_db", None):
        os.environ["BORESIGHT_STATE_DB"] = str(Path(args.state_db).expanduser().resolve())
    if getattr(args, "sandbox", False):
        os.environ["BORESIGHT_ASMIE_SANDBOX"] = "1"
        os.environ["BORESIGHT_SANDBOX"] = "1"
    with BoresightKB(
        db_path=args.db,
        state_db_path=getattr(args, "state_db", None),
        readonly=args.readonly,
    ) as kb:
        return run_stdio_loop(kb.tools)


def _cmd_search(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    color = _use_color(args)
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
                for fpath in candidates:
                    try:
                        st = fpath.stat()
                    except OSError:
                        continue
                    sig = (st.st_mtime_ns, st.st_size)
                    if seen.get(fpath) == sig or st.st_size == 0:
                        continue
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
    from .engine.asmie_runtime import AsmieRuntime
    from .sdk import BoresightKB

    question = args.question
    if question == "-":
        question = sys.stdin.read().strip()
        if not question:
            sys.stderr.write("Empty question received from stdin.\n")
            return 1

    settings = BoresightSettings.from_env(db_path=args.db)
    engagement = getattr(args, "engagement", None)
    with BoresightKB(
        db_path=settings.db_path,
        state_db_path=getattr(args, "state_db", None),
        settings=settings,
    ) as kb:
        llm = AsmieRuntime(settings)
        try:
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
        finally:
            llm.close()


def _cmd_triage(args: argparse.Namespace) -> int:
    from .sdk import BoresightKB

    settings = BoresightSettings.from_env(db_path=args.db)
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

    with BoresightKB(
        db_path=settings.db_path,
        state_db_path=getattr(args, "state_db", None),
        settings=settings,
    ) as kb:
        out = kb.triage(
            title=args.title,
            description=desc,
            program=args.program,
            weakness=args.weakness,
            severity_claim=args.severity,
            template=template,
            use_llm=use_llm,
        )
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
        with BoresightKB(db_path=args.db, readonly=True) as kb:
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
        with BoresightKB(db_path=args.db, readonly=True) as kb:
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
        with BoresightKB(db_path=args.db) as kb:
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
        with BoresightKB(db_path=args.db, readonly=True) as kb:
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


def _fetch_sessions_list(db: Any, *, limit: int, offset: int) -> Dict[str, Any]:
    lim = min(max(int(limit or 30), 1), 100)
    off = max(int(offset or 0), 0)
    try:
        total = int(_state_fetchone(db, "SELECT COUNT(*) AS n FROM agent_sessions")["n"])
        rows = _state_fetchall(
            db,
            """
            SELECT s.*,
                   (SELECT COUNT(*) FROM agent_messages m WHERE m.session_id = s.id) AS message_count,
                   (SELECT COUNT(*) FROM tool_receipts r WHERE r.session_id = s.id) AS receipt_count
            FROM agent_sessions s
            ORDER BY s.updated_at DESC
            LIMIT ? OFFSET ?
            """,
            (lim, off),
        )
        return {"total": total, "sessions": [dict(r) for r in rows]}
    except sqlite3.OperationalError:
        return {"total": 0, "sessions": []}


def _fetch_session_detail(kb: Any, session_id: str) -> Optional[Dict[str, Any]]:
    try:
        row = _state_fetchone(kb.db, "SELECT * FROM agent_sessions WHERE id = ?", (session_id,))
    except sqlite3.OperationalError:
        return None
    if not row:
        return None
    msgs = []
    for m in _state_fetchall(
        kb.db,
        "SELECT * FROM agent_messages WHERE session_id = ? ORDER BY turn_index ASC, id ASC",
        (session_id,),
    ):
        d = dict(m)
        try:
            d["citations"] = json.loads(d.pop("citations_json") or "[]")
        except Exception:
            d["citations"] = []
        msgs.append(d)
    rcpts = []
    for r in _state_fetchall(
        kb.db,
        "SELECT * FROM tool_receipts WHERE session_id = ? ORDER BY id ASC",
        (session_id,),
    ):
        d = dict(r)
        d["is_error"] = bool(d.get("is_error"))
        try:
            d["args"] = json.loads(d.pop("args_json") or "{}")
        except Exception:
            d["args"] = {}
        rcpts.append(d)
    chain = kb.verify_receipts(session_id=session_id)
    return {
        "session": dict(row),
        "messages": msgs,
        "receipts": rcpts,
        "chain_verification": chain,
    }


def _render_session_markdown(detail: Dict[str, Any]) -> str:
    s = detail["session"]
    cv = detail["chain_verification"]
    lines = [
        f"# Agent Session: {s.get('title') or s['id']}",
        "",
        f"- **Session ID**: `{s['id']}`",
        f"- **Mode**: {s.get('mode')} | **Status**: {s.get('status')} | **Program**: {s.get('program') or '-'}",
        f"- **Model**: {s.get('model_id') or '-'} | **Updated**: {s.get('updated_at') or '-'}",
        f"- **Receipt Chain**: {'VALID' if cv.get('ok') else 'BROKEN'} ({cv.get('checked', 0)} receipts)",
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
            res = _fetch_sessions_list(kb.db, limit=args.limit, offset=args.offset)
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
            detail = _fetch_session_detail(kb, args.session_id)
            if detail is None:
                sys.stderr.write(f"Session not found: {args.session_id}\n")
                return 1
            if args.format == "json":
                print(json.dumps(detail, indent=2, ensure_ascii=False))
                return 0
            print(_render_session_markdown(detail), end="")
            return 0

        if action == "export":
            detail = _fetch_session_detail(kb, args.session_id)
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
            detail = _fetch_session_detail(kb, args.session_id)
            if detail is None:
                err_obj = {"ok": False, "chain_valid": False, "session_id": args.session_id, "error": "session not found"}
                if args.json:
                    print(json.dumps(err_obj, indent=2))
                else:
                    sys.stderr.write(f"Session not found: {args.session_id}\n")
                return 1
            cv = detail["chain_verification"]
            if args.json:
                print(json.dumps(cv, indent=2, ensure_ascii=False))
            else:
                tag = _sev_ansi("PASS" if cv["ok"] else "FAIL", color=color)
                print(
                    f"[{tag}] session={args.session_id} | checked={cv['checked']} | "
                    f"broken={len(cv.get('broken') or [])}"
                )
            return 0 if cv["ok"] else 1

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
            if res.get("imported"):
                print(f"  Imported into: {settings.db_path}")
        return 0 if res.get("ok") else 1

    try:
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
    except ModuleNotFoundError:
        sys.stderr.write("boresight.pipeline.pack_exporter is not installed.\n")
        return 1

    if action == "verify":
        target = args.pack_dir or str((settings.portable_dir or settings.data_dir / "portable") / "latest")
        res = _call_supported(
            mod.verify_pack,
            target,
            expected_manifest_sha256=args.expected_manifest_sha256,
            check_indexes=not args.no_check_indexes,
        )
        print(json.dumps(res, indent=2, default=str))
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
        print(json.dumps(res, indent=2, default=str))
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
        print(json.dumps(res, indent=2, default=str))
        return 0

    sys.stderr.write(f"Unknown pack action: {action}\n")
    return 1


def _cmd_backup(args: argparse.Namespace) -> int:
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
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
        backup_fn = getattr(mod, "backup_state", None)
    except ModuleNotFoundError:
        backup_fn = None

    try:
        if callable(backup_fn):
            res = _call_supported(
                backup_fn,
                settings.db_path,
                Path(args.dest).expanduser().resolve(),
                state_db_path=state_db,
                receipt_key_path=rk_path,
                logos_dir=logos,
                subdomains_dir=subs,
            )
        else:
            res = _backup_state_fallback(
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
        mod = importlib.import_module("boresight.pipeline.pack_exporter")
        restore_fn = getattr(mod, "restore_state", None)
    except ModuleNotFoundError:
        restore_fn = None

    try:
        if callable(restore_fn):
            res = _call_supported(
                restore_fn,
                Path(args.archive).expanduser().resolve(),
                settings.db_path,
                state_db_path=state_db,
                receipt_key_path=rk_path,
                logos_dir=logos,
                subdomains_dir=subs,
                overwrite=args.overwrite,
                expected_manifest_sha256=args.expected_manifest_sha256,
            )
        else:
            res = _restore_state_fallback(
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
        "models init serve mcp-stdio search hunt enrich diff ask triage "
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
                COMPREPLY=( $(compgen -W "--profile --force --fast --dry-run --json" -- "${{cur}}") )
            fi
            ;;
        init)
            COMPREPLY=( $(compgen -W "--db --embedder-only --pull-pack --pack-tag --pack-url --from-pack --expected-manifest-sha256 --overwrite --seed-limit --dry-run --json" -- "${{cur}}") )
            ;;
        serve)
            COMPREPLY=( $(compgen -W "--host --port --db --state-db --readonly --sandbox --lora --lora-sha256 --threads --reload --log-level" -- "${{cur}}") )
            ;;
        mcp-stdio)
            COMPREPLY=( $(compgen -W "--db --state-db --readonly --sandbox" -- "${{cur}}") )
            ;;
        search)
            COMPREPLY=( $(compgen -W "--db --scope --source --mode --rrf-k --alpha --topic --program --min-severity --status --limit --format" -- "${{cur}}") )
            ;;
        hunt)
            COMPREPLY=( $(compgen -W "--db --state-db --focus --tech --limit --with-llm --engagement --format --out" -- "${{cur}}") )
            ;;
        enrich)
            COMPREPLY=( $(compgen -W "--db --state-db --format --fail-on --fail-on-new --baseline --epss-threshold --limit --watch --interval --once --engagement --output-format --md-out --json-out --sarif-out" -- "${{cur}}") )
            ;;
        diff)
            COMPREPLY=( $(compgen -W "--db --state-db --input-format --format --fail-on-new --fail-on --epss-threshold --limit --out" -- "${{cur}}") )
            ;;
        ask)
            COMPREPLY=( $(compgen -W "--db --state-db --program --topic --scope --mode --limit --max-tokens --engagement --format" -- "${{cur}}") )
            ;;
        triage)
            COMPREPLY=( $(compgen -W "--title --desc --desc-file --db --state-db --program --weakness --severity --template --no-llm --engagement --draft --out --format" -- "${{cur}}") )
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
                    list) COMPREPLY=( $(compgen -W "--db --program --class --q --limit --offset --format" -- "${{cur}}") ) ;;
                    get) COMPREPLY=( $(compgen -W "--db --format" -- "${{cur}}") ) ;;
                    delete) COMPREPLY=( $(compgen -W "--db --json" -- "${{cur}}") ) ;;
                    search) COMPREPLY=( $(compgen -W "--db --program --class --mode --limit --format" -- "${{cur}}") ) ;;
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
                    export) COMPREPLY=( $(compgen -W "--db --include-private --no-assets --logos-dir --subdomains-dir" -- "${{cur}}") ) ;;
                    verify) COMPREPLY=( $(compgen -W "--db --expected-manifest-sha256 --no-check-indexes" -- "${{cur}}") ) ;;
                    import) COMPREPLY=( $(compgen -W "--db --overwrite --expected-manifest-sha256 --logos-dir --subdomains-dir --no-restore-assets" -- "${{cur}}") ) ;;
                    pull) COMPREPLY=( $(compgen -W "--db --tag --url --expected-sha256 --expected-manifest-sha256 --out --import --overwrite --dry-run --json" -- "${{cur}}") ) ;;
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
        return f"""#compdef boresight
# zsh completion for boresight v{__version__}
_boresight() {{
    local -a commands
    commands=(
        'models:List, verify SHA-256 digests, or download official local models'
        'init:Guided 1-command bootstrap'
        'serve:Start the local FastAPI server'
        'mcp-stdio:Run Boresight MCP server over stdin/stdout'
        'search:Run hybrid semantic + lexical search'
        'hunt:Generate an offline Target Attack Dossier'
        'enrich:Enrich scanner outputs or SBOMs offline'
        'diff:Compare two scanner outputs or enriched snapshots'
        'ask:Ask the local ASMIE security analyst'
        'triage:Pre-submission bug bounty finding triage'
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
                models) _values 'action' list verify pull ;;
                doc) _values 'action' add list get delete search ;;
                session) _values 'action' list show export verify ;;
                receipts) _values 'action' verify rotate ;;
                engagement) _values 'action' create list show export delete ;;
                pack) _values 'action' export verify import pull ;;
                completion) _values 'shell' bash zsh fish ;;
                *) _files ;;
            esac
            ;;
    esac
}}
compdef _boresight boresight
"""

    if shell == "fish":
        return f"""# fish completion for boresight v{__version__}
complete -c boresight -f
complete -c boresight -n "__fish_use_subcommand" -a "models" -d "List, verify, or pull local models"
complete -c boresight -n "__fish_use_subcommand" -a "init" -d "Guided 1-command bootstrap"
complete -c boresight -n "__fish_use_subcommand" -a "serve" -d "Start local FastAPI server"
complete -c boresight -n "__fish_use_subcommand" -a "mcp-stdio" -d "Run MCP server over stdio"
complete -c boresight -n "__fish_use_subcommand" -a "search" -d "Run hybrid semantic + lexical search"
complete -c boresight -n "__fish_use_subcommand" -a "hunt" -d "Generate offline Target Attack Dossier"
complete -c boresight -n "__fish_use_subcommand" -a "enrich" -d "Enrich scanner or SBOM outputs offline"
complete -c boresight -n "__fish_use_subcommand" -a "diff" -d "Diff two scanner outputs or snapshots"
complete -c boresight -n "__fish_use_subcommand" -a "ask" -d "Ask the local ASMIE analyst"
complete -c boresight -n "__fish_use_subcommand" -a "triage" -d "Pre-submission finding triage"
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
complete -c boresight -n "__fish_seen_subcommand_from doc" -a "add list get delete search"
complete -c boresight -n "__fish_seen_subcommand_from session" -a "list show export verify"
complete -c boresight -n "__fish_seen_subcommand_from receipts" -a "verify rotate"
complete -c boresight -n "__fish_seen_subcommand_from engagement" -a "create list show export delete"
complete -c boresight -n "__fish_seen_subcommand_from pack" -a "export verify import pull"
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
            llm_detail["sha256_match"] = actual == expected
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
    sp.add_argument("--profile", default="full", choices=["full", "embedder-only", "bge", "all"])
    sp.add_argument("--force", action="store_true", help="Re-download artifacts even if already present and verified")
    sp.add_argument("--fast", action="store_true", help="Skip full SHA-256 hashing on verify")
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
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None, help="Optional separate SQLite state DB path for sessions/receipts/engagements (BORESIGHT_STATE_DB)")
    sp.add_argument("--readonly", action="store_true", help="Open SQLite DB in read-only mode (also via BORESIGHT_READONLY=1)")
    sp.add_argument("--sandbox", action="store_true", help="Enable ASMIE v0.4.0 kernel sandbox mode (BORESIGHT_ASMIE_SANDBOX=1)")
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
    sp.add_argument("--sandbox", action="store_true", help="Enable ASMIE v0.4.0 kernel sandbox mode")
    sp.set_defaults(func=_cmd_mcp_stdio)

    # search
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
    sp = sub.add_parser("enrich", help="Enrich Nuclei JSONL, Burp XML, SARIF 2.1.0, Nmap XML, SBOM, eBPF-Sentinel, or Metamorph offline")
    sp.add_argument("file", nargs="?", default=None, help="Path to scanner output or SBOM file (use '-' for stdin; omit when using --watch)")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
    sp.add_argument("--format", default="auto", choices=list(_ENRICH_FORMAT_CHOICES))
    sp.add_argument("--fail-on", default="none", choices=list(_FAIL_ON_CHOICES))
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
    sp = sub.add_parser("ask", help="Ask the 100%% local ASMIE v0.4.0 security analyst (pass '-' to read from stdin)")
    sp.add_argument("question", help="Security question text, or '-' to read from stdin")
    sp.add_argument("--db", default=None)
    sp.add_argument("--state-db", default=None)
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
    sp.add_argument("--program", default=None)
    sp.add_argument("--weakness", default=None)
    sp.add_argument("--severity", default=None)
    sp.add_argument("--template", default="h1", choices=list(VALID_TRIAGE_TEMPLATES), help="Disclosure draft template (default: h1)")
    sp.add_argument("--no-llm", "--deterministic", dest="no_llm", action="store_true", help="Force fast deterministic heuristic triage without loading LLM")
    sp.add_argument("--engagement", default=None, help="Pin triage verdict and draft to an engagement slug")
    sp.add_argument("--draft", action="store_true", help="Output submission-ready Markdown finding draft")
    sp.add_argument("--out", default=None, help="Write triage verdict or finding draft to file")
    sp.add_argument("--format", default="md", choices=["md", "json"])
    sp.set_defaults(func=_cmd_triage)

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
    sp_dg.add_argument("--format", default="md", choices=["md", "json"])
    sp_dg.set_defaults(func=_cmd_doc)

    sp_dd = doc_sub.add_parser("delete", help="Delete a private custom doc by slug")
    sp_dd.add_argument("slug")
    sp_dd.add_argument("--db", default=None)
    sp_dd.add_argument("--json", action="store_true")
    sp_dd.set_defaults(func=_cmd_doc)

    sp_ds = doc_sub.add_parser("search", help="Search private custom docs via hybrid/semantic/lexical search")
    sp_ds.add_argument("query")
    sp_ds.add_argument("--db", default=None)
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

    sp_ex = eng_sub.add_parser("export", help="Export engagement report as Markdown or JSON")
    sp_ex.add_argument("slug")
    sp_ex.add_argument("--db", default=None)
    sp_ex.add_argument("--state-db", default=None)
    sp_ex.add_argument("--format", default="md", choices=["md", "json"])
    sp_ex.add_argument("--out", default=None)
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
    sp_pe.set_defaults(func=_cmd_pack)

    sp_pv = pack_sub.add_parser("verify", help="Cryptographically and structurally verify a Portable Knowledge Pack")
    sp_pv.add_argument("pack_dir", nargs="?", default=None)
    sp_pv.add_argument("--db", default=None)
    sp_pv.add_argument("--expected-manifest-sha256", default=None, help="Pin exact expected SHA-256 of manifest.json")
    sp_pv.add_argument("--no-check-indexes", action="store_true", help="Skip canonical SQLite index parity check")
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
    sp_pi.set_defaults(func=_cmd_pack)

    sp_pp = pack_sub.add_parser("pull", help="Download (and optionally import) a hosted Portable Knowledge Pack")
    sp_pp.add_argument("--db", default=None)
    sp_pp.add_argument("--tag", default="latest", help="Release tag to pull (default: latest)")
    sp_pp.add_argument("--url", default=None, help="Explicit pack archive URL override")
    sp_pp.add_argument("--expected-sha256", default=None, help="Expected SHA-256 hex digest of the downloaded archive")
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
    sp = sub.add_parser("doctor", help="Verify ASMIE v0.4.0, model SHA-256, ONNX embedder, SQLite & FTS5")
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
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
