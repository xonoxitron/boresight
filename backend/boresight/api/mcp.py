"""Dual MCP Transport (Streamable HTTP `POST /api/mcp` + Stdio `boresight mcp-stdio`).

Both transports share the exact same JSON-RPC 2.0 dispatcher, 16 canonical
`boresight_*` tools (plus `hexbrain_*` & unprefixed aliases), prompts,
read-only `boresight://*` resources, and hash-chained HMAC-SHA256 tool receipts.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, List, Optional
from urllib.parse import unquote, urlparse

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from .. import APP_NAME, __version__
from ..core.tools import INSTRUCTIONS, PROMPTS, TOOLS, ToolError, ToolRuntime

VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]
MAX_BODY_BYTES = 65_536
MAX_BATCH_SIZE = 10

STATIC_RESOURCES: List[Dict[str, Any]] = [
    {
        "uri": "boresight://stats",
        "name": "Boresight Corpus Statistics",
        "description": "Live counts of local HackerOne reports, write-ups, lateral corpora, CVEs, subdomains, and Int8 vectors.",
        "mimeType": "application/json",
    },
    {
        "uri": "boresight://classes",
        "name": "Vulnerability Taxonomy Classes",
        "description": "All 18 Boresight vulnerability classes with report volumes, paid bounties, and HackerOne weakness breakdown.",
        "mimeType": "application/json",
    },
]

RESOURCE_TEMPLATES: List[Dict[str, Any]] = [
    {
        "uriTemplate": "boresight://report/{id}",
        "name": "HackerOne Disclosed Report",
        "description": "Full local report metadata, summary, write-up, CVSS/CWE, and duplicate/bypass graph by report ID.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "boresight://cve/{id}",
        "name": "CVE Intelligence Record",
        "description": "Full local CVE intelligence including CVSS, CWE, CISA KEV status, FIRST EPSS score, and Nuclei template.",
        "mimeType": "application/json",
    },
    {
        "uriTemplate": "boresight://program/{name}",
        "name": "Program Vulnerability History",
        "description": "Program-specific disclosed history, payout profile, rejection trends, and attack surface summary.",
        "mimeType": "application/json",
    },
]


def _ok(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _fail(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _read_resource(rt: ToolRuntime, uri: str) -> Dict[str, Any]:
    clean = (uri or "").strip()
    if not clean.startswith("boresight://") or "\x00" in clean or len(clean) > 512:
        raise ValueError(f"Unsupported or invalid resource URI: {uri!r}")

    parsed = urlparse(clean)
    host = (parsed.netloc or "").strip().lower()
    path_seg = unquote((parsed.path or "").lstrip("/")).strip()

    if host == "stats" and not path_seg:
        payload = {
            "product": APP_NAME,
            "version": __version__,
            "offline": True,
            "tools_count": len(TOOLS),
            "corpus": rt.db.ingest_status(),
            "embeddings": rt.search_engine.stats(),
        }
        return {
            "contents": [
                {
                    "uri": "boresight://stats",
                    "mimeType": "application/json",
                    "text": json.dumps(payload, indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "classes" and not path_seg:
        out = rt.execute("boresight_list_classes", {}, caller="mcp_resource", record_audit=False)
        return {
            "contents": [
                {
                    "uri": "boresight://classes",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "report" and path_seg:
        if not path_seg.isdigit():
            raise ValueError(f"Report resource ID must be numeric (got {path_seg!r}).")
        out = rt.execute(
            "boresight_get_report",
            {"id": int(path_seg), "max_chars": 20000},
            caller="mcp_resource",
            record_audit=False,
        )
        return {
            "contents": [
                {
                    "uri": f"boresight://report/{int(path_seg)}",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "cve" and path_seg:
        out = rt.execute(
            "boresight_get_cve",
            {"id": path_seg.upper()},
            caller="mcp_resource",
            record_audit=False,
        )
        return {
            "contents": [
                {
                    "uri": f"boresight://cve/{path_seg.upper()}",
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    if host == "program" and path_seg:
        out = rt.execute(
            "boresight_get_program_history",
            {"program": path_seg, "limit": 10},
            caller="mcp_resource",
            record_audit=False,
        )
        return {
            "contents": [
                {
                    "uri": clean,
                    "mimeType": "application/json",
                    "text": json.dumps(out["data"], indent=2, ensure_ascii=False, default=str),
                }
            ]
        }

    raise ValueError(
        f"Unknown resource URI {uri!r}. Supported: boresight://stats, boresight://classes, "
        "boresight://report/{id}, boresight://cve/{id}, boresight://program/{name}."
    )


def handle_rpc_message(
    rt: ToolRuntime,
    msg: Any,
    *,
    caller: str = "mcp_http",
) -> Optional[Dict[str, Any]]:
    """Process one JSON-RPC 2.0 MCP message synchronously."""
    if not isinstance(msg, dict):
        return _fail(None, -32600, "Not a JSON-RPC 2.0 request.")
    if msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
        return _fail(msg.get("id"), -32600, "Not a JSON-RPC 2.0 request.")
    if "id" not in msg:
        # Notification: no reply
        return None

    req_id = msg.get("id")
    method = msg["method"]
    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

    if method == "initialize":
        asked = str(params.get("protocolVersion") or "")
        ver = asked if asked in VERSIONS else VERSIONS[1]
        return _ok(
            req_id,
            {
                "protocolVersion": ver,
                "capabilities": {
                    "tools": {"listChanged": False},
                    "prompts": {"listChanged": False},
                    "resources": {"subscribe": False, "listChanged": False},
                },
                "serverInfo": {"name": "boresight", "title": APP_NAME, "version": __version__},
                "instructions": INSTRUCTIONS,
            },
        )

    if method == "ping":
        return _ok(req_id, {})

    if method == "tools/list":
        return _ok(
            req_id,
            {
                "tools": [
                    {
                        "name": t.name,
                        "title": t.title,
                        "description": t.description,
                        "inputSchema": t.input_schema,
                        "annotations": {
                            "title": t.title,
                            "readOnlyHint": True,
                            "destructiveHint": False,
                            "idempotentHint": True,
                            "openWorldHint": False,
                        },
                    }
                    for t in TOOLS
                ]
            },
        )

    if method == "tools/call":
        raw_name = str(params.get("name") or "")
        tool = rt.resolve_tool(raw_name)
        if not tool:
            return _fail(
                req_id,
                -32602,
                f'Unknown tool "{raw_name}". Available: {", ".join(t.name for t in TOOLS)}.',
            )
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        try:
            out = rt.execute(tool.name, arguments, caller=caller, record_audit=True)
            structured = out["data"]
            if isinstance(structured, dict) and out.get("receipt"):
                structured = {
                    **structured,
                    "_receipt": {
                        "receipt_id": out["receipt"]["receipt_id"],
                        "receipt_hmac": out["receipt"]["receipt_hmac"],
                    },
                }
            return _ok(
                req_id,
                {
                    "content": [{"type": "text", "text": out["text"]}],
                    "structuredContent": structured,
                    "isError": False,
                },
            )
        except ToolError as exc:
            return _ok(req_id, {"content": [{"type": "text", "text": str(exc)}], "isError": True})
        except Exception as exc:
            sys.stderr.write(f"[mcp:{caller}] {tool.name} failed: {exc}\n")
            return _ok(
                req_id,
                {
                    "content": [{"type": "text", "text": "The tool failed unexpectedly. Try again or narrow your request."}],
                    "isError": True,
                },
            )

    if method == "resources/list":
        return _ok(req_id, {"resources": list(STATIC_RESOURCES)})

    if method == "resources/templates/list":
        return _ok(req_id, {"resourceTemplates": list(RESOURCE_TEMPLATES)})

    if method == "resources/read":
        uri = str(params.get("uri") or "")
        if not uri:
            return _fail(req_id, -32602, "uri is required for resources/read.")
        try:
            return _ok(req_id, _read_resource(rt, uri))
        except (ValueError, ToolError) as exc:
            return _fail(req_id, -32602, str(exc))
        except Exception as exc:
            sys.stderr.write(f"[mcp:{caller}] resources/read({uri}) failed: {exc}\n")
            return _fail(req_id, -32603, "Failed to read resource.")

    if method == "prompts/list":
        return _ok(
            req_id,
            {
                "prompts": [
                    {
                        "name": p["name"],
                        "title": p["title"],
                        "description": p["description"],
                        "arguments": p["arguments"],
                    }
                    for p in PROMPTS
                ]
            },
        )

    if method == "prompts/get":
        pname = str(params.get("name") or "")
        prompt_def = next((p for p in PROMPTS if p["name"] == pname), None)
        if not prompt_def:
            return _fail(
                req_id,
                -32602,
                f'Unknown prompt "{pname}". Available: {", ".join(p["name"] for p in PROMPTS)}.',
            )
        given = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        missing = [
            x["name"]
            for x in prompt_def["arguments"]
            if x.get("required") and not str(given.get(x["name"]) or "").strip()
        ]
        if missing:
            return _fail(req_id, -32602, f"Missing argument: {', '.join(missing)}.")

        def _arg(key: str) -> str:
            return " ".join(str(given.get(key) or "").split())[:600]

        rendered = prompt_def["render"](_arg)
        return _ok(
            req_id,
            {
                "description": prompt_def["description"],
                "messages": [{"role": "user", "content": {"type": "text", "text": rendered}}],
            },
        )

    return _fail(req_id, -32601, f'Method "{method}" is not supported.')


def run_stdio_loop(rt: ToolRuntime) -> int:
    """Run Boresight MCP server over newline-delimited stdin/stdout JSON-RPC 2.0."""
    stdin = sys.stdin
    stdout = sys.stdout
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            resp = _fail(None, -32700, "Parse error: invalid JSON.")
            stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            stdout.flush()
            continue

        if isinstance(payload, list):
            if len(payload) > MAX_BATCH_SIZE:
                resp = _fail(None, -32600, f"A batch may hold at most {MAX_BATCH_SIZE} messages.")
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
                continue
            out = [r for r in (handle_rpc_message(rt, m, caller="mcp_stdio") for m in payload) if r is not None]
            if out:
                stdout.write(json.dumps(out, ensure_ascii=False) + "\n")
                stdout.flush()
        else:
            resp = handle_rpc_message(rt, payload, caller="mcp_stdio")
            if resp is not None:
                stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                stdout.flush()
    return 0


def _origin_allowed(request: Request, allowed_origins: List[str]) -> bool:
    origin = request.headers.get("origin")
    if not origin:
        return True
    if origin in allowed_origins:
        return True
    try:
        parsed_origin = urlparse(origin)
        req_host = request.headers.get("host") or urlparse(str(request.url)).netloc
        return bool(parsed_origin.netloc and parsed_origin.netloc == req_host)
    except Exception:
        return False


def build_mcp_router() -> APIRouter:
    router = APIRouter()

    @router.post("/api/mcp")
    async def mcp_post(request: Request) -> Response:
        rt: ToolRuntime = request.app.state.tools
        settings = request.app.state.settings
        if not _origin_allowed(request, settings.allowed_origins):
            return JSONResponse(_fail(None, -32000, "Origin not allowed."), status_code=403)

        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return JSONResponse(
                _fail(None, -32600, f"Request body exceeds {MAX_BODY_BYTES} byte limit."),
                status_code=413,
            )
        try:
            body = json.loads(raw.decode("utf-8"))
        except Exception:
            return JSONResponse(_fail(None, -32700, "Invalid JSON body."), status_code=400)

        if isinstance(body, list):
            if len(body) > MAX_BATCH_SIZE:
                return JSONResponse(
                    _fail(None, -32600, f"A batch may hold at most {MAX_BATCH_SIZE} messages."),
                    status_code=400,
                )
            results = [r for r in (handle_rpc_message(rt, m, caller="mcp_http") for m in body) if r is not None]
            return JSONResponse(results) if results else Response(status_code=202)

        res = handle_rpc_message(rt, body, caller="mcp_http")
        return JSONResponse(res) if res is not None else Response(status_code=202)

    @router.get("/api/mcp")
    @router.delete("/api/mcp")
    async def mcp_method_not_allowed() -> Response:
        return Response(status_code=405, headers={"Allow": "POST"})

    return router
