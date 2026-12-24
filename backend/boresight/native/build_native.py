"""Build helper for compiling `boresight_simd.c` into a portable native shared library.

Usage:
    .venv/bin/python -m boresight.native.build_native
    .venv/bin/python backend/boresight/native/build_native.py
"""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence


NATIVE_DIR = Path(__file__).resolve().parent
SRC_PATH = NATIVE_DIR / "boresight_simd.c"


def default_lib_filename() -> str:
    if sys.platform.startswith("win"):
        return "boresight_simd.dll"
    if sys.platform == "darwin":
        return "libboresight_simd.dylib"
    return "libboresight_simd.so"


def default_lib_path() -> Path:
    return NATIVE_DIR / default_lib_filename()


def _pick_compiler(explicit: Optional[str] = None) -> Optional[str]:
    if explicit:
        return shutil.which(explicit) or (explicit if Path(explicit).exists() else None)
    env_cc = os.environ.get("CC")
    candidates = [env_cc] if env_cc else []
    if sys.platform.startswith("win"):
        candidates.extend(["gcc", "clang", "cl"])
    else:
        candidates.extend(["cc", "gcc", "clang"])
    for cand in candidates:
        if not cand:
            continue
        found = shutil.which(cand)
        if found:
            return found
    return None


def build_shared_lib(
    *,
    output_path: Optional[Path] = None,
    compiler: Optional[str] = None,
    verbose: bool = True,
) -> Path:
    """Compile `boresight_simd.c` into a shared library and return its path."""
    if not SRC_PATH.exists():
        raise FileNotFoundError(f"SIMD C source not found: {SRC_PATH}")

    out = Path(output_path).expanduser().resolve() if output_path else default_lib_path()
    out.parent.mkdir(parents=True, exist_ok=True)

    cc = _pick_compiler(compiler)
    if not cc:
        raise RuntimeError("No C compiler found in PATH (tried CC, cc, gcc, clang)")

    cc_name = Path(cc).name.lower()
    tmp_out = out.with_name(f".{out.name}.tmp.{os.getpid()}")

    if cc_name in ("cl", "cl.exe"):
        cmd: List[str] = [
            cc,
            "/O2",
            "/LD",
            str(SRC_PATH),
            f"/Fe:{tmp_out}",
        ]
    else:
        cmd = [
            cc,
            "-O3",
            "-std=c99",
            "-Wall",
            "-Wextra",
            "-fno-math-errno",
        ]
        if sys.platform == "darwin":
            cmd.extend(["-dynamiclib", "-fPIC"])
        elif sys.platform.startswith("win"):
            cmd.extend(["-shared"])
        else:
            cmd.extend(["-shared", "-fPIC"])

        # On ARM64, enable dotprod if supported by compiler/target; on x86_64
        # boresight_simd.c uses runtime CPUID + __attribute__((target("avx2")))
        # so the resulting binary stays portable across all x86_64 hosts.
        arch = platform.machine().lower()
        if arch in ("arm64", "aarch64") and sys.platform == "darwin":
            cmd.append("-march=armv8.2-a+dotprod")

        cmd.extend(["-o", str(tmp_out), str(SRC_PATH), "-lm"])

    if verbose:
        print(f"[boresight_simd] Compiling: {' '.join(cmd)}")

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass
        raise RuntimeError(
            f"Failed to compile {SRC_PATH} with {cc} (exit {proc.returncode}):\n"
            f"{proc.stdout}\n{proc.stderr}"
        )

    os.replace(tmp_out, out)
    if verbose:
        print(f"[boresight_simd] Built {out} ({out.stat().st_size:,} bytes)")
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Build Boresight native C99 SIMD Int8 kernel.")
    parser.add_argument("-o", "--output", type=Path, default=None, help="Output shared library path")
    parser.add_argument("--cc", type=str, default=None, help="C compiler path or name")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress compiler logs")
    args = parser.parse_args(argv)
    try:
        out = build_shared_lib(output_path=args.output, compiler=args.cc, verbose=not args.quiet)
        if not args.quiet:
            try:
                from . import reload_simd_lib, simd_isa

                reload_simd_lib(out)
                print(f"[boresight_simd] Loaded ISA: {simd_isa()}")
            except ImportError:
                # Allow compiling libboresight_simd before numpy/boresight are installed
                import ctypes

                lib = ctypes.CDLL(str(out))
                lib.boresight_simd_isa.restype = ctypes.c_char_p
                isa = (lib.boresight_simd_isa() or b"native").decode("utf-8", errors="replace")
                print(f"[boresight_simd] Loaded ISA: {isa}")
        return 0
    except Exception as exc:
        print(f"[boresight_simd] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
