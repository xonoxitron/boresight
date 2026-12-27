#!/usr/bin/env python3
"""Boresight repository quality, brand asset, offline-isolation, and release gate.

Zero external dependencies (Python 3 stdlib only). Modeled on xonoxitron/asmie
and xonoxitron/metamorph quality gates.

Checks performed:
  1. Governance files presence (.dockerignore, py.typed, etc.) & full 24-point version
     parity across pyproject.toml, __init__.py, CHANGELOG.md, frontend/package*.json,
     Makefile, deploy/*, packaging/homebrew/boresight.rb, flake.nix, action.yml,
     scripts/install.{sh,ps1}, SECURITY.md, Cargo.toml, 06_docker_and_ci_quickstart.sh,
     and examples/10_broad_compatibility/github_action_enrich_sarif.yml
  2. Secret, personal-path (/home/<user>, /Users/<user>), .dockerignore & runtime-key hygiene
  3. Oversized binary gate (> 5 MiB outside ignored runtime directories)
  4. Brand SVG XML safety & dimensions (assets/*.svg, frontend/public/favicon.svg)
  5. Brand PNG header & exact dimensions (boresight-icon.png 512x512, boresight-social-preview.png 1280x640)
  6. JSON validity across examples/04_mcp_clients/*.json, docs/schemas/*.json, and repo JSON configs
  7. Relative Markdown link integrity across docs, README, AGENTS, llms.txt, SKILL.md, examples
  8. Strict offline invariant: zero remote CDN/font URLs in frontend/src, frontend/dist,
     and /api/docs (backend/boresight/main.py), plus zero forbidden outbound HTTP client
     imports in backend/boresight/{core,engine,api,sdk.py}
  9. Immutable 40-char commit SHA pinning across all GitHub Actions `uses:` references
 10. Hard zero-em-dash (U+2014) typography gate across ALL tracked and workspace text files
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Iterable, List, Sequence, Set, Tuple

ROOT = Path(__file__).resolve().parent.parent

MAX_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB

SKIP_DIRS: Set[str] = {
    ".git",
    ".venv",
    "venv",
    "env",
    "data",
    "asmie",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "build",
    "dist",
}

BINARY_EXTS: Set[str] = {
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".gif",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".zip",
    ".gz",
    ".tar",
    ".bz2",
    ".xz",
    ".pdf",
    ".so",
    ".dylib",
    ".dll",
    ".exe",
    ".db",
    ".gguf",
    ".onnx",
    ".bin",
}

REQUIRED_ROOT_FILES: Tuple[str, ...] = (
    "LICENSE",
    "DISCLAIMER.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SECURITY.md",
    ".gitignore",
    ".dockerignore",
    ".editorconfig",
    "Makefile",
    "pyproject.toml",
    "db/schema.sql",
    "backend/boresight/py.typed",
)

REQUIRED_DOCKERIGNORE_PATTERNS: Tuple[str, ...] = (
    "data/",
    ".venv/",
    "frontend/node_modules/",
    "frontend/dist/",
    "asmie/build/",
    ".git/",
    "**/__pycache__/",
    "**/*.pyc",
    "backend/boresight/native/*.so",
    "backend/boresight/native/*.dylib",
    "backend/boresight/native/*.dll",
    ".receipt_key*",
    "*.db",
    "*.gguf",
    "*.onnx",
    "*.asml",
    "*.aspx",
    "*.jsonl",
)

EXPECTED_ASSET_SVGS: Tuple[str, ...] = (
    "assets/boresight-logo.svg",
    "assets/boresight-banner-dark.svg",
    "assets/boresight-banner-light.svg",
    "assets/boresight-arch-dark.svg",
    "assets/boresight-arch-light.svg",
    "assets/boresight-social-preview.svg",
)

EXPECTED_PNG_DIMENSIONS: Dict[str, Tuple[int, int]] = {
    "assets/boresight-icon.png": (512, 512),
    "assets/boresight-social-preview.png": (1280, 640),
}

FORBIDDEN_CDN_MARKERS: Tuple[str, ...] = (
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdnjs.cloudflare.com",
    "cdn.jsdelivr.net",
    "unpkg.com",
    "esm.sh",
    "cdn.tailwindcss.com",
    "googletagmanager.com",
    "google-analytics.com",
    "fastapi.tiangolo.com",
)

FORBIDDEN_OFFLINE_IMPORTS: Set[str] = {
    "urllib.request",
    "http.client",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
}

EM_DASH = "\u2014"

EM_DASH_TEXT_EXTS: Set[str] = {
    ".md",
    ".py",
    ".ts",
    ".tsx",
    ".js",
    ".mjs",
    ".css",
    ".html",
    ".sh",
    ".yml",
    ".yaml",
    ".json",
    ".svg",
    ".c",
    ".h",
    ".go",
    ".rs",
    ".sql",
    ".txt",
    ".toml",
    ".service",
    ".timer",
    ".rb",
    ".nix",
    ".ps1",
}

EM_DASH_TEXT_NAMES: Set[str] = {
    "Makefile",
    "Dockerfile",
    "LICENSE",
    "pyproject.toml",
    ".gitignore",
    ".dockerignore",
    ".editorconfig",
}

# Dynamically constructed personal-path regex so this gate never matches itself.
PERSONAL_PATH_RE: re.Pattern[str] = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:/" + "home|/" + "Users)/([A-Za-z0-9._-]+)"
)
ALLOWED_PLACEHOLDER_USERS: Set[str] = {
    "user",
    "username",
    "you",
    "youruser",
    "your-user",
    "analyst",
    "operator",
    "runner",
    "ci",
    "boresight",
    "example",
}

# Construct regexes dynamically so this audit script never triggers its own secret scan.
SECRET_PATTERNS: Dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile("AK" + "IA[0-9A-Z]{16}"),
    "github_token": re.compile("gh[pousr]_" + "[A-Za-z0-9]{20,}"),
    "slack_token": re.compile("xox[baprs]-" + "[A-Za-z0-9-]{10,}"),
    "private_key": re.compile(
        "-----BEGIN " + "(?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
    ),
    "google_api_key": re.compile("AI" + "za[0-9A-Za-z_-]{35}"),
    "anthropic_key": re.compile("sk-ant-" + "[A-Za-z0-9_-]{20,}"),
    "openai_proj_key": re.compile("sk-proj-" + "[A-Za-z0-9_-]{20,}"),
}


class RepoAuditor:
    def __init__(
        self,
        *,
        strict_security: bool = False,
        allow_missing_assets: bool = False,
        check_frontend_dist: bool = False,
    ) -> None:
        self.strict_security = strict_security
        self.allow_missing_assets = allow_missing_assets
        self.check_frontend_dist = check_frontend_dist
        self.errors: List[str] = []
        self.warnings: List[str] = []
        self.stats: Dict[str, int] = {}

    def err(self, msg: str) -> None:
        self.errors.append(msg)

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)

    def _iter_repo_files(self) -> Iterable[Path]:
        for path in ROOT.rglob("*"):
            if not path.is_file():
                continue
            rel_parts = path.relative_to(ROOT).parts
            if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts):
                continue
            yield path

    def check_governance_and_versions(self) -> None:
        for rel in REQUIRED_ROOT_FILES:
            if not (ROOT / rel).exists():
                self.err(f"missing required root file: {rel}")

        gitignore = ROOT / ".gitignore"
        if gitignore.exists():
            gi_text = gitignore.read_text(encoding="utf-8")
            for must_ignore in ("data/*", ".receipt_key", ".venv/", "*.gguf", "*.onnx"):
                if must_ignore not in gi_text:
                    self.err(f".gitignore missing required entry: {must_ignore}")

        dockerignore = ROOT / ".dockerignore"
        if dockerignore.exists():
            di_lines = {ln.strip() for ln in dockerignore.read_text(encoding="utf-8").splitlines() if ln.strip() and not ln.lstrip().startswith("#")}
            for must_pat in REQUIRED_DOCKERIGNORE_PATTERNS:
                if must_pat not in di_lines:
                    self.err(f".dockerignore missing required exclusion pattern: {must_pat}")

        def _regex_ver(rel: str, pattern: str) -> str | None:
            p = ROOT / rel
            if not p.exists():
                return None
            m = re.search(pattern, p.read_text(encoding="utf-8"), re.M)
            return m.group(1) if m else None

        def _json_ver(rel: str, *, lock_root_pkg: bool = False) -> str | None:
            p = ROOT / rel
            if not p.exists():
                return None
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                return None
            if lock_root_pkg:
                pkgs = data.get("packages") or {}
                root_pkg = pkgs.get("") if isinstance(pkgs, dict) else None
                val = root_pkg.get("version") if isinstance(root_pkg, dict) else None
            else:
                val = data.get("version")
            return str(val) if isinstance(val, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", val) else None

        versions: Dict[str, str | None] = {
            "pyproject.toml": _regex_ver("pyproject.toml", r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"'),
            "backend/boresight/__init__.py": _regex_ver(
                "backend/boresight/__init__.py", r'^__version__\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "CHANGELOG.md": _regex_ver("CHANGELOG.md", r"^## \[([0-9]+\.[0-9]+\.[0-9]+)\]"),
            "frontend/package.json": _json_ver("frontend/package.json"),
            "frontend/package-lock.json": _json_ver("frontend/package-lock.json"),
            "frontend/package-lock.json[packages.'']": _json_ver(
                "frontend/package-lock.json", lock_root_pkg=True
            ),
            "Makefile": _regex_ver("Makefile", r"^BORESIGHT_VERSION\s*:=\s*([0-9]+\.[0-9]+\.[0-9]+)\b"),
            "deploy/Dockerfile": _regex_ver(
                "deploy/Dockerfile", r'org\.opencontainers\.image\.version="([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "deploy/docker-compose.yml": _regex_ver(
                "deploy/docker-compose.yml", r"^\s*image:\s*boresight:([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "deploy/boresight.service": _regex_ver(
                "deploy/boresight.service", r"^Description=Boresight v([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "deploy/boresight-refresh.service": _regex_ver(
                "deploy/boresight-refresh.service", r"^#\s*Boresight v([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "deploy/boresight-refresh.timer": _regex_ver(
                "deploy/boresight-refresh.timer", r"^#\s*Boresight v([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "deploy/k8s-deployment.yaml": _regex_ver(
                "deploy/k8s-deployment.yaml", r'app\.kubernetes\.io/version:\s*"([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "deploy/k8s-deployment.yaml[image]": _regex_ver(
                "deploy/k8s-deployment.yaml", r"^\s*image:\s*ghcr\.io/xonoxitron/boresight:([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "packaging/homebrew/boresight.rb": _regex_ver(
                "packaging/homebrew/boresight.rb", r'^\s*version\s+"([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "flake.nix": _regex_ver(
                "flake.nix", r'^\s*version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)";'
            ),
            "action.yml": _regex_ver(
                "action.yml", r'boresight-version:[\s\S]{0,240}?default:\s*"([0-9]+\.[0-9]+\.[0-9]+)"'
            ),
            "action.yml[cache-key]": _regex_ver(
                "action.yml", r"boresight-ci-v([0-9]+\.[0-9]+\.[0-9]+)-"
            ),
            "scripts/install.sh": _regex_ver(
                "scripts/install.sh", r"^#\s*Boresight v([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "scripts/install.ps1": _regex_ver(
                "scripts/install.ps1", r"^#\s*Boresight v([0-9]+\.[0-9]+\.[0-9]+)\b"
            ),
            "examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml": _regex_ver(
                "examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml",
                r'^version\s*=\s*"([0-9]+\.[0-9]+\.[0-9]+)"',
            ),
            "examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh": _regex_ver(
                "examples/10_broad_compatibility/06_docker_and_ci_quickstart.sh",
                r'^IMAGE_TAG="boresight:([0-9]+\.[0-9]+\.[0-9]+)-local"',
            ),
            "examples/10_broad_compatibility/github_action_enrich_sarif.yml": _regex_ver(
                "examples/10_broad_compatibility/github_action_enrich_sarif.yml",
                r"uses:\s*xonoxitron/boresight@(?:[0-9a-f]{40}\s*#\s*v|v)([0-9]+\.[0-9]+\.[0-9]+)\b",
            ),
        }
        missing = [k for k, v in versions.items() if v is None]
        if missing:
            self.err(f"version missing in manifests ({', '.join(missing)}): {versions}")
        elif len(set(versions.values())) != 1:
            self.err(f"version mismatch across manifests: {versions}")
        else:
            canonical = next(iter(versions.values()))
            assert canonical is not None
            major_minor = ".".join(canonical.split(".")[:2])
            sec_mm = _regex_ver(
                "SECURITY.md", r"^\|\s*`([0-9]+\.[0-9]+)\.x`\s*/\s*`main`\s*\|\s*Yes\s*\|"
            )
            if sec_mm is None:
                self.err("SECURITY.md missing active supported version row (`X.Y.x` / `main` | Yes)")
            elif sec_mm != major_minor:
                self.err(
                    f"SECURITY.md active version series '{sec_mm}.x' does not match canonical version '{canonical}'"
                )
            brew_tag = _regex_ver("packaging/homebrew/boresight.rb", r'^\s*tag:\s*"v([0-9]+\.[0-9]+\.[0-9]+)"')
            brew_test = _regex_ver(
                "packaging/homebrew/boresight.rb", r'assert_match\s+"([0-9]+\.[0-9]+\.[0-9]+)"'
            )
            if brew_tag != canonical:
                self.err(
                    f"packaging/homebrew/boresight.rb tag 'v{brew_tag}' does not match canonical version '{canonical}'"
                )
            if brew_test != canonical:
                self.err(
                    f"packaging/homebrew/boresight.rb test assert_match '{brew_test}' does not match canonical version '{canonical}'"
                )
        self.stats["version_manifests_checked"] = len(versions) + 1

    def check_secrets_and_sizes(self) -> None:
        scanned = 0
        for path in self._iter_repo_files():
            rel = path.relative_to(ROOT)
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                self.err(f"oversized file (> 5 MiB): {rel} ({size / (1024 * 1024):.2f} MiB)")

            if path.name == ".receipt_key" or path.suffix in {".pem", ".key"}:
                self.err(f"forbidden secret/key file in repository tree: {rel}")
                continue

            if path.suffix.lower() in BINARY_EXTS:
                continue

            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError as exc:
                self.err(f"unable to read {rel}: {exc}")
                continue

            scanned += 1
            for kind, pat in SECRET_PATTERNS.items():
                if pat.search(text):
                    self.err(f"possible {kind} detected in {rel}")

            for lineno, line in enumerate(text.splitlines(), 1):
                for m in PERSONAL_PATH_RE.finditer(line):
                    user = m.group(1)
                    if user.lower() not in ALLOWED_PLACEHOLDER_USERS:
                        self.err(
                            f"personal filesystem path leak '{m.group(0)}' detected in {rel}:{lineno}"
                        )

        # If git is initialized at ROOT, also verify the git index holds zero secret/data files.
        if (ROOT / ".git").exists():
            try:
                out = subprocess.check_output(
                    ["git", "-C", str(ROOT), "ls-files"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    if re.search(
                        r"(^|/)\.receipt_key$|(^|/)\.receipt_keys\.json$|^data/|\.db(-wal|-shm)?$|\.gguf$|\.onnx$|\.asml$|\.aspx$|\.so$|\.dylib$|\.dll$",
                        line,
                    ):
                        self.err(f"forbidden runtime/secret artifact tracked in git index: {line}")
            except (OSError, subprocess.CalledProcessError):
                pass

        self.stats["files_secret_scanned"] = scanned

    def _validate_svg(self, path: Path) -> None:
        rel = path.relative_to(ROOT)
        try:
            raw = path.read_text(encoding="utf-8")
            root_el = ET.fromstring(raw)
        except (OSError, ET.ParseError) as exc:
            self.err(f"invalid SVG XML in {rel}: {exc}")
            return

        if not root_el.tag.lower().endswith("svg"):
            self.err(f"SVG root tag is not <svg> in {rel}: {root_el.tag}")
        if "viewBox" not in root_el.attrib:
            self.err(f"SVG missing explicit viewBox attribute: {rel}")

        lower = raw.lower()
        for marker in (*FORBIDDEN_CDN_MARKERS, "@import"):
            if marker in lower:
                self.err(f"forbidden remote font/CDN reference '{marker}' in SVG: {rel}")

        for danger in ("<script", "javascript:", "<foreignobject"):
            if danger in lower:
                self.err(f"unsafe active SVG construct '{danger}' in {rel}")

    def _parse_png_dimensions(self, path: Path) -> Tuple[int, int] | None:
        rel = path.relative_to(ROOT)
        try:
            header = path.read_bytes()[:32]
        except OSError as exc:
            self.err(f"unable to read PNG {rel}: {exc}")
            return None
        if len(header) < 24 or header[:8] != b"\x89PNG\r\n\x1a\n" or header[12:16] != b"IHDR":
            self.err(f"invalid PNG header/IHDR signature in {rel}")
            return None
        width, height = struct.unpack(">II", header[16:24])
        if width <= 0 or height <= 0:
            self.err(f"invalid PNG dimensions ({width}x{height}) in {rel}")
            return None
        return width, height

    def check_brand_assets(self) -> None:
        svg_count = 0
        png_count = 0
        assets_dir = ROOT / "assets"

        for rel in EXPECTED_ASSET_SVGS:
            p = ROOT / rel
            if not p.exists():
                if self.allow_missing_assets:
                    self.warn(f"canonical SVG not yet created: {rel}")
                else:
                    self.err(f"missing canonical SVG asset: {rel}")

        for rel, expected_dim in EXPECTED_PNG_DIMENSIONS.items():
            p = ROOT / rel
            if not p.exists():
                if self.allow_missing_assets:
                    self.warn(f"canonical PNG not yet created: {rel}")
                else:
                    self.err(f"missing canonical PNG asset: {rel}")
            else:
                dims = self._parse_png_dimensions(p)
                if dims is not None and dims != expected_dim:
                    self.err(
                        f"unexpected PNG dimensions for {rel}: got {dims[0]}x{dims[1]}, expected {expected_dim[0]}x{expected_dim[1]}"
                    )

        svg_targets: List[Path] = []
        if assets_dir.exists():
            svg_targets.extend(sorted(assets_dir.glob("*.svg")))
        favicon = ROOT / "frontend" / "public" / "favicon.svg"
        if favicon.exists():
            svg_targets.append(favicon)

        for svg_path in svg_targets:
            self._validate_svg(svg_path)
            svg_count += 1

        if assets_dir.exists():
            for png_path in sorted(assets_dir.glob("*.png")):
                self._parse_png_dimensions(png_path)
                png_count += 1

        self.stats["svgs_checked"] = svg_count
        self.stats["pngs_checked"] = png_count

    def check_json_configs(self) -> None:
        checked = 0
        mcp_dir = ROOT / "examples" / "04_mcp_clients"
        if mcp_dir.exists():
            mcp_jsons = sorted(mcp_dir.glob("*.json"))
            if not mcp_jsons:
                self.err("no JSON templates found under examples/04_mcp_clients/")
            for jf in mcp_jsons:
                try:
                    json.loads(jf.read_text(encoding="utf-8"))
                    checked += 1
                except ValueError as exc:
                    self.err(f"invalid MCP JSON config {jf.relative_to(ROOT)}: {exc}")

        for path in self._iter_repo_files():
            if path.suffix != ".json":
                continue
            if path.name.startswith("tsconfig"):
                continue  # TypeScript configs allow JSONC comments
            if mcp_dir in path.parents:
                continue
            try:
                json.loads(path.read_text(encoding="utf-8"))
                checked += 1
            except ValueError as exc:
                self.err(f"invalid JSON in {path.relative_to(ROOT)}: {exc}")

        self.stats["json_checked"] = checked

    def check_markdown_links(self) -> None:
        md_files: List[Path] = []
        for rel in (
            "README.md",
            "AGENTS.md",
            "llms.txt",
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "SECURITY.md",
            "DISCLAIMER.md",
            "CODE_OF_CONDUCT.md",
            "examples/README.md",
            "skills/boresight/SKILL.md",
        ):
            p = ROOT / rel
            if p.exists():
                md_files.append(p)
        docs_dir = ROOT / "docs"
        if docs_dir.exists():
            md_files.extend(sorted(docs_dir.glob("*.md")))
        examples_dir = ROOT / "examples"
        if examples_dir.exists():
            md_files.extend(sorted(examples_dir.glob("*/README.md")))

        link_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
        links_checked = 0

        for md in md_files:
            raw_lines = md.read_text(encoding="utf-8").splitlines()
            cleaned_lines: List[str] = []
            in_fence = False
            for line in raw_lines:
                if line.lstrip().startswith(("```", "~~~")):
                    in_fence = not in_fence
                    continue
                if not in_fence:
                    # Strip inline code spans so examples like `[text](path)` do not false-positive
                    cleaned_lines.append(re.sub(r"`[^`]*`", "", line))

            body = "\n".join(cleaned_lines)
            for match in link_re.finditer(body):
                raw_target = match.group(1).strip()
                # Strip optional title: (path "title")
                if raw_target.startswith("<") and ">" in raw_target:
                    target = raw_target[1 : raw_target.index(">")]
                else:
                    target = raw_target.split()[0]
                target = target.split("#", 1)[0].split("?", 1)[0].strip()
                if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                    continue
                if target.startswith("file://"):
                    self.err(f"non-portable local file:// URI in {md.relative_to(ROOT)}: {target}")
                    continue
                resolved = (md.parent / target).resolve()
                links_checked += 1
                if not resolved.exists():
                    rel_target = str(Path(target))
                    if self.allow_missing_assets and rel_target.startswith("assets/"):
                        self.warn(f"pending asset link in {md.relative_to(ROOT)}: {target}")
                    else:
                        self.err(f"broken relative link in {md.relative_to(ROOT)}: {target}")

        self.stats["markdown_links_checked"] = links_checked

    def check_offline_isolation(self) -> None:
        # 1. Frontend src & (optionally) dist zero-CDN check
        fe_roots: List[Path] = []
        for candidate in (ROOT / "frontend" / "src", ROOT / "frontend" / "index.html"):
            if candidate.exists():
                fe_roots.append(candidate)
        dist_dir = ROOT / "frontend" / "dist"
        if dist_dir.exists():
            fe_roots.append(dist_dir)
        elif self.check_frontend_dist:
            self.err("frontend/dist missing while --check-frontend-dist was requested")

        fe_checked = 0
        for item in fe_roots:
            targets = [item] if item.is_file() else [p for p in item.rglob("*") if p.is_file()]
            for f in targets:
                if f.suffix.lower() in BINARY_EXTS:
                    continue
                text = f.read_text(encoding="utf-8", errors="ignore").lower()
                fe_checked += 1
                for marker in FORBIDDEN_CDN_MARKERS:
                    if marker in text:
                        self.err(f"forbidden external CDN/font reference '{marker}' in {f.relative_to(ROOT)}")

        # 1b. Audit /api/docs server wiring in backend/boresight/main.py for zero external CDNs
        main_py = ROOT / "backend" / "boresight" / "main.py"
        if main_py.exists():
            main_text = main_py.read_text(encoding="utf-8", errors="ignore")
            main_lower = main_text.lower()
            for marker in FORBIDDEN_CDN_MARKERS:
                if marker in main_lower:
                    self.err(
                        f"forbidden external CDN reference '{marker}' in backend/boresight/main.py (/api/docs)"
                    )
            if re.search(r'\b(?:docs_url|redoc_url)\s*=\s*["\'][^"\']+["\']', main_text):
                self.err(
                    "FastAPI default CDN docs_url/redoc_url enabled in backend/boresight/main.py; "
                    "must set docs_url=None and redoc_url=None to enforce zero-CDN /api/docs"
                )

        # 2. Offline backend AST import audit (zero outbound HTTP clients in runtime modules)
        offline_targets: List[Path] = []
        for sub in ("core", "engine", "api"):
            d = ROOT / "backend" / "boresight" / sub
            if d.exists():
                offline_targets.extend(sorted(d.rglob("*.py")))
        sdk_py = ROOT / "backend" / "boresight" / "sdk.py"
        if sdk_py.exists():
            offline_targets.append(sdk_py)

        py_checked = 0
        for pyf in offline_targets:
            src = pyf.read_text(encoding="utf-8")
            try:
                tree = ast.parse(src, filename=str(pyf))
            except SyntaxError as exc:
                if sys.version_info < (3, 12) and "f-string" in str(exc):
                    # Python < 3.12 lacks PEP 701 f-string parsing; fall back to import-line scan.
                    py_checked += 1
                    for lineno, line in enumerate(src.splitlines(), 1):
                        stripped = line.strip()
                        for bad in FORBIDDEN_OFFLINE_IMPORTS:
                            if re.match(rf"^(?:import|from)\s+{re.escape(bad)}\b", stripped):
                                self.err(
                                    f"forbidden outbound network import '{bad}' in offline module {pyf.relative_to(ROOT)}:{lineno}"
                                )
                    continue
                self.err(f"Python syntax error in {pyf.relative_to(ROOT)}: {exc}")
                continue
            py_checked += 1
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name in FORBIDDEN_OFFLINE_IMPORTS:
                            self.err(
                                f"forbidden outbound network import '{alias.name}' in offline module {pyf.relative_to(ROOT)}:{node.lineno}"
                            )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    mod = node.module
                    if mod in FORBIDDEN_OFFLINE_IMPORTS:
                        self.err(
                            f"forbidden outbound network import 'from {mod}' in offline module {pyf.relative_to(ROOT)}:{node.lineno}"
                        )
                    if mod == "urllib":
                        for alias in node.names:
                            if alias.name == "request":
                                self.err(
                                    f"forbidden outbound network import 'from urllib import request' in offline module {pyf.relative_to(ROOT)}:{node.lineno}"
                                )

        self.stats["frontend_files_audited"] = fe_checked
        self.stats["offline_python_audited"] = py_checked

    def check_no_em_dashes(self) -> None:
        """Hard CI gate: zero U+2014 em-dashes in any tracked or workspace text file."""
        candidates: Set[Path] = set()

        for path in self._iter_repo_files():
            if path.suffix.lower() in BINARY_EXTS:
                continue
            if path.suffix.lower() in EM_DASH_TEXT_EXTS or path.name in EM_DASH_TEXT_NAMES:
                candidates.add(path)

        if (ROOT / ".git").exists():
            try:
                out = subprocess.check_output(
                    ["git", "-C", str(ROOT), "ls-files"],
                    text=True,
                    stderr=subprocess.DEVNULL,
                )
                for line in out.splitlines():
                    p = ROOT / line
                    if not p.is_file():
                        continue
                    rel_parts = p.relative_to(ROOT).parts
                    if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in rel_parts):
                        continue
                    if p.suffix.lower() in BINARY_EXTS:
                        continue
                    if p.suffix.lower() in EM_DASH_TEXT_EXTS or p.name in EM_DASH_TEXT_NAMES:
                        candidates.add(p)
            except (OSError, subprocess.CalledProcessError):
                pass

        checked = 0
        for path in sorted(candidates):
            rel = path.relative_to(ROOT)
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            checked += 1
            count = text.count(EM_DASH)
            if count > 0:
                first_line = next(
                    (idx for idx, ln in enumerate(text.splitlines(), 1) if EM_DASH in ln),
                    1,
                )
                self.err(
                    f"forbidden em-dash (U+2014) found in {rel} ({count}x; first at line {first_line})"
                )

        self.stats["em_dash_files_audited"] = checked

    def check_action_sha_pins(self) -> None:
        """Enforce immutable 40-char commit SHA pinning across all GitHub Actions `uses:` references."""
        targets: List[Path] = []
        wf_dir = ROOT / ".github" / "workflows"
        if wf_dir.exists():
            targets.extend(sorted(wf_dir.glob("*.yml")))
            targets.extend(sorted(wf_dir.glob("*.yaml")))
        for extra in (
            ROOT / "action.yml",
            ROOT / "examples" / "10_broad_compatibility" / "github_action_enrich_sarif.yml",
        ):
            if extra.exists():
                targets.append(extra)

        uses_re = re.compile(r"^\s*(?:-\s*)?uses:\s*['\"]?([^'\"\s#]+)['\"]?")
        sha_pin_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
        checked = 0
        for path in targets:
            rel = path.relative_to(ROOT)
            for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                m = uses_re.match(line)
                if not m:
                    continue
                ref = m.group(1)
                if ref.startswith(("./", "docker://")):
                    continue
                checked += 1
                if not sha_pin_re.match(ref):
                    self.err(
                        f"unpinned GitHub Action reference '{ref}' in {rel}:{lineno} "
                        "(must pin to immutable 40-char lowercase commit SHA)"
                    )
        self.stats["action_uses_pinned"] = checked

    def run_all(self) -> int:
        self.check_governance_and_versions()
        self.check_secrets_and_sizes()
        self.check_brand_assets()
        self.check_json_configs()
        self.check_markdown_links()
        self.check_offline_isolation()
        self.check_action_sha_pins()
        self.check_no_em_dashes()
        return 0 if not self.errors else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Boresight repository hygiene, asset, link, secret, and offline-isolation gate."
    )
    parser.add_argument(
        "--strict-security",
        action="store_true",
        help="Treat security and asset checks strictly (default already fails closed).",
    )
    parser.add_argument(
        "--allow-missing-assets",
        action="store_true",
        help="Downgrade missing canonical assets/* to warnings (useful before art generation).",
    )
    parser.add_argument(
        "--check-frontend-dist",
        action="store_true",
        help="Require frontend/dist to exist and audit it for zero external CDN/font links.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON report.")
    args = parser.parse_args(argv)

    auditor = RepoAuditor(
        strict_security=args.strict_security,
        allow_missing_assets=args.allow_missing_assets,
        check_frontend_dist=args.check_frontend_dist,
    )
    rc = auditor.run_all()

    if args.json:
        print(
            json.dumps(
                {
                    "ok": rc == 0,
                    "errors": auditor.errors,
                    "warnings": auditor.warnings,
                    "stats": auditor.stats,
                },
                indent=2,
            )
        )
        return rc

    for w in auditor.warnings:
        print(f"WARN  {w}")
    for e in auditor.errors:
        print(f"FAIL  {e}")

    if rc == 0:
        stats_summary = ", ".join(f"{k}={v}" for k, v in sorted(auditor.stats.items()))
        print(f"OK    Boresight repo audit passed ({stats_summary})")
    else:
        print(f"\nFAILED Boresight repo audit with {len(auditor.errors)} error(s).")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
