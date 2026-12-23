# 04 — MCP Clients (Stdio & Streamable HTTP)

Boresight exposes **both** MCP transports from the exact same offline JSON-RPC 2.0 dispatcher (`backend/boresight/api/mcp.py`):

| Transport | Entrypoint | Best For | TCP Port? |
|---|---|---|---|
| **Stdio MCP** | `.venv/bin/boresight mcp-stdio --readonly` | Claude Code, Claude Desktop, Cursor, Antigravity, Windsurf, Zed, local CLI agents | **None** (zero listening sockets) |
| **Streamable HTTP MCP** | `POST http://127.0.0.1:8787/api/mcp` (via `boresight serve`) | Shared multi-client workspaces, browser/IDE HTTP MCP clients, Docker/LAN tools | `127.0.0.1:8787` |

Both transports share:
- **Protocol versions**: `2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`
- **All 14 read-only `boresight_*` tools** (`readOnlyHint: true`, `destructiveHint: false`, `openWorldHint: false`) plus transparent **`hexbrain_*`** and unprefixed aliases
- **11 lateral infosec source filters** (`Exploit-DB`, `HackTricks`, `PayloadsAllTheThings`, `OWASP-CheatSheets`, `MITRE-CWE`, `MITRE-ATTACK`, `OWASP-WSTG`, `MITRE-CAPEC`, `GTFOBins`, `SigmaHQ`, `LOLBAS`) on `boresight_semantic_search` and `boresight_find_payloads`
- **2 built-in workflow prompts**: `hunt_program` and `check_finding`
- **Tamper-evident `HMAC-SHA256` tool receipts** returned inside `structuredContent._receipt`
- **Strict offline isolation** (`BORESIGHT_OFFLINE=1`)

---

## One-Command Config Generator & Handshake Test

If you cloned Boresight into a different directory, regenerate validated configs for your actual path and run a live Stdio handshake in one command:

```bash
# Print a ready-to-paste config for Claude Code (auto-detects your repo path)
./examples/04_mcp_clients/bootstrap_mcp.sh --client claude-code

# Emit validated JSON files for every supported client into a folder + run live handshake test
./examples/04_mcp_clients/bootstrap_mcp.sh \
  --client all \
  --out-dir /tmp/boresight-mcp-configs \
  --test
```

---

## Ready-to-Paste IDE & Desktop Client Configs

All templates below use `--readonly` (zero writes to `data/boresight.db`) and `BORESIGHT_OFFLINE=1`. Omit `--readonly` only if you want MCP tool receipts persisted into the SQLite `tool_receipts` audit table.

### 1. Claude Code
Copy [`claude_code_mcp.json`](./claude_code_mcp.json) to `.mcp.json` in your project root (or merge under `mcpServers` in `~/.claude.json`), or register via CLI:

```bash
claude mcp add --transport stdio boresight \
  --env BORESIGHT_DB=/home/matteo/Development/cyber-asmie/data/boresight.db \
  --env BORESIGHT_OFFLINE=1 \
  -- /home/matteo/Development/cyber-asmie/.venv/bin/boresight mcp-stdio --readonly
```

### 2. Claude Desktop
Merge [`claude_desktop_config.json`](./claude_desktop_config.json) into:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

### 3. Cursor
Copy [`cursor_mcp.json`](./cursor_mcp.json) to `.cursor/mcp.json` (project-scoped) or `~/.cursor/mcp.json` (global), then reload MCP servers in Cursor Settings.

### 4. Antigravity
Merge [`antigravity_mcp.json`](./antigravity_mcp.json) into your Antigravity MCP config (`~/.gemini/antigravity/mcp_config.json` or workspace `.antigravity/mcp_config.json`).

### 5. Windsurf
Merge [`windsurf_mcp.json`](./windsurf_mcp.json) into `~/.codeium/windsurf/mcp_config.json`.

### 6. Zed
Merge [`zed_mcp.json`](./zed_mcp.json) into `~/.config/zed/settings.json` under `"context_servers"`.

> **Note for older Zed builds**: if your Zed version expects a nested command object, replace `"command": "/path", "args": [...]` with `"command": {"path": "/path", "args": [...], "env": {...}}`.

### 7. Streamable HTTP MCP (Custom Agents & Shared Server)
Start Boresight locally:

```bash
.venv/bin/boresight serve --host 127.0.0.1 --port 8787
```

Point any Streamable HTTP MCP client at `http://127.0.0.1:8787/api/mcp` with `Origin: http://127.0.0.1:8787` (or add external origins via `BORESIGHT_ALLOWED_ORIGINS=https://your-host`). Optional Bearer authentication can be enabled with `BORESIGHT_API_TOKEN=<secret>`.

Built-in HTTP MCP hardening:
- Rejects cross-origin browser requests (`403`, JSON-RPC `-32000`)
- Rejects `GET`/`DELETE` on `/api/mcp` (`405`, `Allow: POST`)
- Enforces `65,536` byte max body (`413`) and max `10` messages per JSON-RPC batch (`400`)

---

## Runnable Reference Clients

### Stdio MCP Client (Zero External Dependencies)
Spawns `.venv/bin/boresight mcp-stdio --readonly` using only Python stdlib (`subprocess` + `json`), enumerates all 14 tools, calls canonical `boresight_*`, legacy `hexbrain_*`, lateral source-filtered queries (`MITRE-ATTACK`, `OWASP-CheatSheets`, `GTFOBins`), and renders `prompts/get` (`hunt_program`):

```bash
python3 examples/04_mcp_clients/stdio_mcp_client.py
python3 examples/04_mcp_clients/stdio_mcp_client.py --program GitLab --focus OAuth
```

### Streamable HTTP MCP Client
Talks to `POST /api/mcp` with valid `Origin`, JSON-RPC 2.0 batch calls, tool invocations (`boresight_plan_tests`, `SigmaHQ` semantic search, `hexbrain_find_cves`), `prompts/get` (`check_finding`), and verifies all 4 HTTP security guards:

```bash
.venv/bin/python examples/04_mcp_clients/http_mcp_client.py --base-url http://127.0.0.1:8787
```

---

## All 14 Advertised MCP Tools

| Canonical Tool | Legacy Alias | Purpose |
|---|---|---|
| `boresight_list_classes` | `hexbrain_list_classes` | Enumerate vulnerability classes, report counts, bounties & weaknesses |
| `boresight_search_reports` | `hexbrain_search_reports` | FTS5 search with topic, program, severity, status & bounty filters |
| `boresight_get_report` | `hexbrain_get_report` | Full offline write-up, CVSS/CWE, duplicate/bypass links & HTTP requests |
| `boresight_get_testing_playbook` | `hexbrain_get_testing_playbook` | Reproduction-scored real reports & chained vulnerability classes |
| `boresight_get_program_history` | `hexbrain_get_program_history` | Program bug distribution, bounties, informative/N/A rates & attack surface |
| `boresight_find_bypasses` | `hexbrain_find_bypasses` | Real defense bypass passages, quoted payloads & fix-regression chains |
| `boresight_find_payloads` | `hexbrain_find_payloads` | Source-filterable payloads, ATT&CK, OWASP, HackTricks, GTFOBins, SigmaHQ, Exploit-DB |
| `boresight_plan_tests` | `hexbrain_plan_tests` | Lift-ranked vulnerability classes to test for a described feature |
| `boresight_find_cves` | `hexbrain_find_cves` | Version-aware CVE lookup with CISA KEV, FIRST EPSS & Nuclei checks |
| `boresight_get_attack_surface` | `hexbrain_get_attack_surface` | Local Chaos subdomains by program/domain/substring (verify scope first) |
| `boresight_get_cve` | `hexbrain_get_cve` | Full CVE record including embedded Nuclei YAML template |
| `boresight_semantic_search` | `hexbrain_semantic_search` | Hybrid Int8 cosine + FTS5 BM25 RRF search across reports/passages/11 sources/CVEs/docs |
| `boresight_similar_reports` | `hexbrain_similar_reports` | Dense cosine nearest neighbors + duplicate cluster + fix-regression links |
| `boresight_search_custom_docs` | `hexbrain_search_custom_docs` | Hybrid search over your private `custom_docs` pentest notes |
