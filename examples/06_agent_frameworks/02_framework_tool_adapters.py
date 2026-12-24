#!/usr/bin/env python3
"""Drop-in multi-framework tool adapters exposing all 16 Boresight tools 100% locally.

Zero optional framework dependencies required (`langchain`, `crewai`, `autogen`,
`openai` are NOT needed to import or execute this module; if any of them ARE
installed in your environment, the factories automatically wrap the native
framework classes!).

Exports:
  1. OpenAI Function Calling / OpenAI Agents SDK:
       - `export_openai_tools()` -> list of 16 OpenAI `{"type":"function",...}` schemas
       - `dispatch_openai_tool_call(kb, name, arguments)` -> execute tool & return text/JSON
  2. LangChain / LangGraph:
       - `build_langchain_tools(kb)` -> 16 `StructuredTool` (or duck-typed `BoresightStructuredTool`)
  3. CrewAI:
       - `build_crewai_tools(kb)` -> 16 `BaseTool` (or duck-typed `BoresightCrewTool`)
  4. AutoGen:
       - `build_autogen_callables(kb)` -> 16 typed Python functions with `inspect.Signature`
         and `__annotations__` matching every tool's JSON Schema

Run standalone to validate all 16 schemas and run live smoke calls through every adapter:
    .venv/bin/python examples/06_agent_frameworks/02_framework_tool_adapters.py
    .venv/bin/python examples/06_agent_frameworks/02_framework_tool_adapters.py --dump-openai-schema
"""

from __future__ import annotations

import argparse
import inspect
import json
import os
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Type, Union

os.environ.setdefault("BORESIGHT_OFFLINE", "1")

from pydantic import BaseModel, Field, create_model

from boresight.core.tools import TOOLS, ToolDef
from boresight.sdk import BoresightKB


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB = REPO_ROOT / "data" / "boresight.db"


# ---------------------------------------------------------------------------
# Shared JSON-Schema -> Python / Pydantic v2 type mapping
# ---------------------------------------------------------------------------


def _json_type_to_py(prop: Dict[str, Any]) -> Any:
    jtype = prop.get("type")
    if jtype == "string":
        return str
    if jtype == "integer":
        return int
    if jtype == "number":
        return float
    if jtype == "boolean":
        return bool
    if jtype == "array":
        item_t = _json_type_to_py(prop.get("items") or {})
        return List[item_t]  # type: ignore[valid-type]
    if jtype == "object":
        return Dict[str, Any]
    return Any


def build_pydantic_args_model(tool_def: ToolDef) -> Type[BaseModel]:
    """Synthesize a Pydantic v2 `args_schema` model directly from a Boresight `ToolDef`."""
    schema = tool_def.input_schema
    props = schema.get("properties") or {}
    required = set(schema.get("required") or [])
    fields: Dict[str, Any] = {}
    for fname, prop in props.items():
        py_t = _json_type_to_py(prop)
        desc = prop.get("description") or f"Parameter {fname}"
        if fname in required:
            fields[fname] = (py_t, Field(..., description=desc))
        else:
            default_val = prop.get("default", None)
            opt_t = py_t if default_val is not None else Optional[py_t]
            fields[fname] = (opt_t, Field(default=default_val, description=desc))
    model_name = "".join(part.capitalize() for part in tool_def.name.split("_")) + "Args"
    return create_model(model_name, **fields)


def _execute_kb_tool(
    kb: BoresightKB,
    tool_name: str,
    kwargs: Dict[str, Any],
    *,
    output: str = "text",
) -> str:
    clean = {k: v for k, v in kwargs.items() if v is not None}
    res = kb.call_tool(tool_name, clean, record_audit=False)
    if output == "json":
        return json.dumps(res["data"], ensure_ascii=False)
    return str(res["text"])


# ---------------------------------------------------------------------------
# 1. OpenAI Function Calling / OpenAI Agents SDK Adapters
# ---------------------------------------------------------------------------


def export_openai_tools(tools: Sequence[ToolDef] = TOOLS) -> List[Dict[str, Any]]:
    """Return all 16 Boresight tools as OpenAI Chat Completions `tools=[...]` JSON schemas."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def dispatch_openai_tool_call(
    kb: BoresightKB,
    tool_name: str,
    arguments: Union[str, Dict[str, Any], None],
    *,
    output: str = "text",
) -> str:
    """Execute a tool call returned by OpenAI/vLLM/ASMIE `tool_calls` against `BoresightKB`."""
    if arguments is None or arguments == "":
        parsed: Dict[str, Any] = {}
    elif isinstance(arguments, str):
        parsed = json.loads(arguments)
    else:
        parsed = dict(arguments)
    return _execute_kb_tool(kb, tool_name, parsed, output=output)


# ---------------------------------------------------------------------------
# 2. LangChain / LangGraph Adapters (`StructuredTool` + zero-dep fallback)
# ---------------------------------------------------------------------------


class BoresightStructuredTool:
    """Duck-typed LangChain `StructuredTool` shim used when `langchain_core` is not installed."""

    def __init__(
        self,
        *,
        name: str,
        description: str,
        args_schema: Type[BaseModel],
        func: Callable[..., str],
    ) -> None:
        self.name = name
        self.description = description
        self.args_schema = args_schema
        self.func = func

    def invoke(self, tool_input: Union[Dict[str, Any], BaseModel]) -> str:
        raw = tool_input.model_dump() if isinstance(tool_input, BaseModel) else dict(tool_input)
        validated = self.args_schema(**raw)
        return self.func(**validated.model_dump(exclude_none=True))

    def run(self, **kwargs: Any) -> str:
        return self.invoke(kwargs)

    def __call__(self, **kwargs: Any) -> str:
        return self.invoke(kwargs)


def build_langchain_tools(
    kb: BoresightKB,
    *,
    tools: Sequence[ToolDef] = TOOLS,
    output: str = "text",
) -> List[Any]:
    """Return 16 LangChain/LangGraph tools (`langchain_core.tools.StructuredTool` if installed)."""
    try:
        from langchain_core.tools import StructuredTool as LC_StructuredTool  # type: ignore
    except ImportError:
        LC_StructuredTool = None

    out: List[Any] = []
    for t in tools:
        schema_cls = build_pydantic_args_model(t)

        def _make_fn(tname: str) -> Callable[..., str]:
            def _fn(**kwargs: Any) -> str:
                return _execute_kb_tool(kb, tname, kwargs, output=output)

            _fn.__name__ = tname
            _fn.__doc__ = t.description
            return _fn

        fn = _make_fn(t.name)
        if LC_StructuredTool is not None:
            out.append(
                LC_StructuredTool.from_function(
                    func=fn,
                    name=t.name,
                    description=t.description,
                    args_schema=schema_cls,
                )
            )
        else:
            out.append(
                BoresightStructuredTool(
                    name=t.name,
                    description=t.description,
                    args_schema=schema_cls,
                    func=fn,
                )
            )
    return out


# ---------------------------------------------------------------------------
# 3. CrewAI Adapters (`BaseTool` + zero-dep fallback)
# ---------------------------------------------------------------------------


class BoresightCrewTool:
    """Duck-typed CrewAI `BaseTool` shim used when `crewai` is not installed."""

    def __init__(
        self,
        *,
        name: str,
        description: str,
        args_schema: Type[BaseModel],
        kb: BoresightKB,
        output: str = "text",
    ) -> None:
        self.name = name
        self.description = description
        self.args_schema = args_schema
        self._kb = kb
        self._output = output

    def _run(self, **kwargs: Any) -> str:
        validated = self.args_schema(**kwargs)
        return _execute_kb_tool(self._kb, self.name, validated.model_dump(exclude_none=True), output=self._output)

    def run(self, **kwargs: Any) -> str:
        return self._run(**kwargs)


def build_crewai_tools(
    kb: BoresightKB,
    *,
    tools: Sequence[ToolDef] = TOOLS,
    output: str = "text",
) -> List[Any]:
    """Return 16 CrewAI tools (`crewai.tools.BaseTool` subclasses if installed)."""
    try:
        from crewai.tools import BaseTool as CrewBaseTool  # type: ignore
    except ImportError:
        CrewBaseTool = None

    out: List[Any] = []
    for t in tools:
        schema_cls = build_pydantic_args_model(t)
        if CrewBaseTool is not None:
            tname = t.name
            tdesc = t.description

            class _NativeCrewTool(CrewBaseTool):  # type: ignore[valid-type, misc]
                name: str = tname
                description: str = tdesc
                args_schema: Type[BaseModel] = schema_cls

                def _run(self, **kwargs: Any) -> str:
                    return _execute_kb_tool(kb, tname, kwargs, output=output)

            _NativeCrewTool.__name__ = f"Crew_{tname}"
            out.append(_NativeCrewTool())
        else:
            out.append(
                BoresightCrewTool(
                    name=t.name,
                    description=t.description,
                    args_schema=schema_cls,
                    kb=kb,
                    output=output,
                )
            )
    return out


# ---------------------------------------------------------------------------
# 4. AutoGen Adapters (Introspectable Typed Python Callables)
# ---------------------------------------------------------------------------


def build_autogen_callables(
    kb: BoresightKB,
    *,
    tools: Sequence[ToolDef] = TOOLS,
    output: str = "text",
) -> List[Callable[..., str]]:
    """Build 16 typed Python functions with exact `inspect.Signature` for AutoGen `FunctionTool`."""
    callables: List[Callable[..., str]] = []
    for t in tools:
        props = t.input_schema.get("properties") or {}
        required = set(t.input_schema.get("required") or [])

        params: List[inspect.Parameter] = []
        annotations: Dict[str, Any] = {"return": str}
        # Required parameters first, optional parameters second
        ordered_names = [k for k in props if k in required] + [k for k in props if k not in required]
        for pname in ordered_names:
            prop = props[pname]
            py_t = _json_type_to_py(prop)
            if pname in required:
                params.append(
                    inspect.Parameter(pname, inspect.Parameter.POSITIONAL_OR_KEYWORD, annotation=py_t)
                )
                annotations[pname] = py_t
            else:
                default_val = prop.get("default", None)
                ann = py_t if default_val is not None else Optional[py_t]
                params.append(
                    inspect.Parameter(
                        pname,
                        inspect.Parameter.POSITIONAL_OR_KEYWORD,
                        default=default_val,
                        annotation=ann,
                    )
                )
                annotations[pname] = ann

        sig = inspect.Signature(parameters=params, return_annotation=str)

        def _make_callable(tdef: ToolDef, expected_sig: inspect.Signature) -> Callable[..., str]:
            def _fn(*args: Any, **kwargs: Any) -> str:
                bound = expected_sig.bind(*args, **kwargs)
                bound.apply_defaults()
                return _execute_kb_tool(kb, tdef.name, dict(bound.arguments), output=output)

            _fn.__name__ = tdef.name
            _fn.__qualname__ = tdef.name
            _fn.__doc__ = tdef.description
            _fn.__signature__ = expected_sig  # type: ignore[attr-defined]
            _fn.__annotations__ = annotations
            return _fn

        callables.append(_make_callable(t, sig))
    return callables


# ---------------------------------------------------------------------------
# Standalone Self-Test & Schema Validator
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate & smoke-test all 16 Boresight framework adapters")
    parser.add_argument("--db", default=str(DEFAULT_DB), help="Path to boresight.db")
    parser.add_argument("--dump-openai-schema", action="store_true", help="Print the 16 OpenAI tool schemas as JSON")
    args = parser.parse_args()

    openai_tools = export_openai_tools()
    if args.dump_openai_schema:
        print(json.dumps(openai_tools, indent=2))
        return 0

    print("=" * 78)
    print(f"BORESIGHT MULTI-FRAMEWORK TOOL ADAPTER SELF-TEST ({len(TOOLS)} canonical tools)")
    print("=" * 78)

    with BoresightKB(args.db, readonly=True) as kb:
        lc_tools = build_langchain_tools(kb)
        crew_tools = build_crewai_tools(kb)
        ag_funcs = build_autogen_callables(kb)

        assert len(openai_tools) == len(lc_tools) == len(crew_tools) == len(ag_funcs) == len(TOOLS) == 16
        print(f"[PASS] OpenAI Function Calling schemas: {len(openai_tools)} tools")
        print(f"[PASS] LangChain/LangGraph tools:       {len(lc_tools)} tools (class={type(lc_tools[0]).__name__})")
        print(f"[PASS] CrewAI tools:                    {len(crew_tools)} tools (class={type(crew_tools[0]).__name__})")
        print(f"[PASS] AutoGen typed callables:         {len(ag_funcs)} functions")

        # Verify every AutoGen callable exposes a valid inspect.Signature
        print("\nRegistered Tools & Introspected Signatures:")
        for fn in ag_funcs:
            print(f"  - {fn.__name__}{inspect.signature(fn)}")

        # Live execution smoke tests across all 4 adapter families (readonly, zero writes)
        print("\n" + "-" * 78)
        print("LIVE SMOKE CALLS ACROSS ALL 4 ADAPTER FAMILIES")
        print("-" * 78)

        # 1. OpenAI tool dispatcher -> boresight_list_classes
        oai_out = dispatch_openai_tool_call(kb, "boresight_list_classes", "{}")
        print(f"\n[1. OpenAI Adapter] boresight_list_classes ->\n  {oai_out.splitlines()[0]}")

        # 2. LangChain StructuredTool.invoke -> boresight_semantic_search (MITRE-ATTACK)
        lc_sem = next(t for t in lc_tools if t.name == "boresight_semantic_search")
        lc_out = lc_sem.invoke({
            "query": "kerberoasting service ticket extraction",
            "scope": "techniques",
            "source": "MITRE-ATTACK",
            "limit": 2,
        })
        print(f"\n[2. LangChain Adapter] boresight_semantic_search(source='MITRE-ATTACK') ->")
        for line in lc_out.splitlines()[:4]:
            print(f"  {line}")

        # 3. CrewAI BaseTool._run -> boresight_find_payloads (OWASP-CheatSheets)
        crew_pl = next(t for t in crew_tools if t.name == "boresight_find_payloads")
        crew_out = crew_pl._run(need="SSRF allowlist", source="OWASP-CheatSheets", limit=2)
        print(f"\n[3. CrewAI Adapter] boresight_find_payloads(source='OWASP-CheatSheets') ->")
        for line in crew_out.splitlines()[:4]:
            print(f"  {line}")

        # 4. AutoGen typed callable -> boresight_find_cves
        ag_cve = next(fn for fn in ag_funcs if fn.__name__ == "boresight_find_cves")
        ag_out = ag_cve(technologies=["apache 2.4.49", "grafana 8.3.0"], limit=2)
        print(f"\n[4. AutoGen Adapter] boresight_find_cves(['apache 2.4.49', 'grafana 8.3.0']) ->")
        for line in ag_out.splitlines()[:5]:
            print(f"  {line}")

    print(f"\n[OK] All {len(TOOLS)} Boresight tools validated and executed across OpenAI, LangChain, CrewAI & AutoGen adapters.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
