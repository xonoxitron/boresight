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
import tempfile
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


def _compiler_supports_arm_dotprod(cc: str) -> bool:
    """Probe whether the C compiler accepts `-march=armv8.2-a+dotprod` cleanly."""
    with tempfile.TemporaryDirectory(prefix="bs_arm_probe_") as td:
        probe_c = Path(td) / "probe.c"
        probe_o = Path(td) / "probe.o"
        probe_c.write_text(
            "#include <arm_neon.h>\n"
            "int32x4_t f(int32x4_t a, int8x16_t b, int8x16_t c) { return vdotq_s32(a, b, c); }\n",
            encoding="utf-8",
        )
        proc = subprocess.run(
            [cc, "-O2", "-march=armv8.2-a+dotprod", "-c", str(probe_c), "-o", str(probe_o)],
            capture_output=True,
            text=True,
        )
        return proc.returncode == 0


def _build_command(
    cc: str,
    tmp_out: Path,
    *,
    arm_dotprod_mode: str = "auto",
) -> List[str]:
    cc_name = Path(cc).name.lower()
    if cc_name in ("cl", "cl.exe"):
        return [
            cc,
            "/nologo",
            "/O2",
            "/LD",
            str(SRC_PATH),
            f"/Fe:{tmp_out}",
        ]

    cmd: List[str] = [
        cc,
        "-O3",
        "-std=c99",
        "-Wall",
        "-Wextra",
        "-fno-math-errno",
    ]
    if sys.platform == "darwin":
        cmd.extend(["-dynamiclib", "-fPIC", "-pthread"])
    elif sys.platform.startswith("win"):
        cmd.extend(["-shared"])
    else:
        cmd.extend(["-shared", "-fPIC", "-pthread"])

    # On x86_64, boresight_simd.c uses runtime CPUID/XGETBV + per-function
    # target attributes (`avx2`, `avx512vnni`) so binaries remain portable.
    # On ARM64, macOS always has dotprod; Linux ARM64 uses runtime
    # `getauxval(AT_HWCAP)` + target("arch=armv8.2-a+dotprod") (with clean
    # fallback if an older compiler rejects the target attribute).
    arch = platform.machine().lower()
    if arch in ("arm64", "aarch64"):
        if sys.platform == "darwin":
            cmd.append("-march=armv8.2-a+dotprod")
        elif arm_dotprod_mode == "march":
            cmd.append("-march=armv8.2-a+dotprod")
        elif arm_dotprod_mode == "disable_target":
            cmd.append("-DBS_NO_ARM_DOTPROD_TARGET=1")

    cmd.extend(["-o", str(tmp_out), str(SRC_PATH), "-lm"])
    return cmd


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
        raise RuntimeError("No C compiler found in PATH (tried CC, cc, gcc, clang, cl)")

    cc_name = Path(cc).name.lower()
    arch = platform.machine().lower()

    # Compile inside a dedicated temporary directory on the same filesystem so:
    # 1) `tmp_out` preserves exact `.dll`/`.so`/`.dylib` suffix (fixing MSVC /Fe:),
    # 2) MSVC `.obj`/`.exp`/`.lib` intermediates are automatically cleaned up,
    # 3) Final `os.replace()` into `out` is atomic.
    with tempfile.TemporaryDirectory(prefix=".bs_simd_build_", dir=str(out.parent)) as tmpdir:
        tmp_dir_path = Path(tmpdir)
        tmp_out = tmp_dir_path / f"{out.stem}.tmp.{os.getpid()}{out.suffix}"

        cmd = _build_command(cc, tmp_out, arm_dotprod_mode="auto")
        if verbose:
            print(f"[boresight_simd] Compiling: {' '.join(cmd)}")

        proc = subprocess.run(cmd, cwd=str(tmp_dir_path), capture_output=True, text=True)

        # Linux ARM64 compatibility fallback: if an older toolchain rejects
        # target("arch=armv8.2-a+dotprod"), try global `-march=armv8.2-a+dotprod`
        # or baseline NEON cleanly.
        if (
            proc.returncode != 0
            and cc_name not in ("cl", "cl.exe")
            and arch in ("arm64", "aarch64")
            and sys.platform.startswith("linux")
        ):
            fallback_mode = "march" if _compiler_supports_arm_dotprod(cc) else "disable_target"
            retry_cmd = _build_command(cc, tmp_out, arm_dotprod_mode=fallback_mode)
            if verbose:
                print(f"[boresight_simd] Retrying ARM64 build ({fallback_mode}): {' '.join(retry_cmd)}")
            proc = subprocess.run(retry_cmd, cwd=str(tmp_dir_path), capture_output=True, text=True)

        if proc.returncode != 0:
            raise RuntimeError(
                f"Failed to compile {SRC_PATH} with {cc} (exit {proc.returncode}):\n"
                f"{proc.stdout}\n{proc.stderr}"
            )
        if not tmp_out.is_file():
            raise FileNotFoundError(
                f"Compiler {cc} exited 0 but did not produce expected library: {tmp_out}"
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
