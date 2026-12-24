# 06: Multi-Agent Frameworks & Custom Local Agents

Boresight plugs into **any** Python agent stack **100% locally** with zero cloud API keys. Depending on your architecture, choose one of three integration surfaces:

| Surface | Best For | Latency | Server Required? |
|---|---|---|---|
| **In-Process `BoresightKB` + `AsmieRuntime`** | Custom ReAct loops, CrewAI/LangGraph/AutoGen tools running in the same Python process | `<15 ms` hybrid vector search | **No** |
| **OpenAI-Compatible HTTP (`/v1/*`)** | LangChain `ChatOpenAI`, CrewAI `LLM`, AutoGen `OpenAIChatCompletionClient`, OpenAI Agents SDK | Localhost HTTP/SSE | Yes (`boresight serve`) |
| **Stdio or HTTP MCP (`boresight mcp-stdio` / `/api/mcp`)** | OpenAI Agents SDK `MCPServerStdio`, Claude Agent SDK, IDE/CLI agents | Subprocess pipe / localhost | Optional (none for Stdio) |

---

## Scripts in This Folder

### 1. Self-Contained Bare-Metal ReAct Agent (`01_custom_asmie_react_agent.py`)
A complete, zero-server local ReAct agent built directly on `BoresightKB(readonly=True)` + `AsmieRuntime`:
- **RFC 8259 JSON constrained decoding (`json_mode=True`)** for deterministic tool-selection plans
- **ASMIE v0.4.0 `ASPX` prefix cache (`use_prefix_cache=True`)** so static system prompts are prefilled once and restored across steps
- **`<untrusted_report_content>` prompt-injection fencing** (`fence_untrusted`) around every third-party report and tool observation
- Supports `--dry-run` (instant deterministic smoke test without loading the 1.86 GiB GGUF weights) and `--max-steps 1` for fast live ASMIE runs:

```bash
# Instant dry-run (live BoresightKB tools + fenced prompts, no LLM load)
.venv/bin/python examples/06_agent_frameworks/01_custom_asmie_react_agent.py --dry-run

# Live bare-metal ASMIE v0.4.0 ReAct agent (1 planning step + grounded synthesis)
.venv/bin/python examples/06_agent_frameworks/01_custom_asmie_react_agent.py \
  --max-steps 1 --max-tokens 160 --program Shopify \
  --query "How have researchers bypassed Shopify SSRF or image-fetch filters?"
```

### 2. Universal 16-Tool Framework Adapters (`02_framework_tool_adapters.py`)
A clean, importable module exposing all **16 canonical `boresight_*` tools** (including `boresight_hunt_target` and `boresight_enrich_findings`) for every major framework - **runnable standalone with zero optional framework dependencies installed**:
- **OpenAI Function Calling / OpenAI Agents SDK**: `export_openai_tools()` + `dispatch_openai_tool_call(kb, name, args)`
- **LangChain / LangGraph**: `build_langchain_tools(kb)` (returns real `langchain_core.tools.StructuredTool` when installed, or a drop-in duck-typed shim with Pydantic v2 `args_schema` + `.invoke()`)
- **CrewAI**: `build_crewai_tools(kb)` (returns real `crewai.tools.BaseTool` subclasses when installed, or drop-in shims with `._run()`)
- **AutoGen**: `build_autogen_callables(kb)` (generates real typed Python functions with `inspect.Signature` and `__annotations__` derived directly from Boresight's JSON Schemas)

```bash
# Validate all 16 tool schemas & run live smoke calls across all 4 adapters
.venv/bin/python examples/06_agent_frameworks/02_framework_tool_adapters.py

# Export the complete 16-tool OpenAI JSON schema array
.venv/bin/python examples/06_agent_frameworks/02_framework_tool_adapters.py --dump-openai-schema
```

### 3. Automated Red Team vs Blue Team Tabletop (`03_red_blue_tabletop.py`)
Two-persona purple-team tabletop simulation running directly over `BoresightKB(readonly=True)`:
- **Red Team** hunts a target feature using **HackerOne disclosures** (`plan_tests`, `get_testing_playbook`, `find_bypasses`), **HackTricks**, **MITRE ATT&CK**, and **PayloadsAllTheThings**
- **Blue Team** counters using **OWASP CheatSheets**, **OWASP WSTG**, **SigmaHQ** SIEM detection rules, and **CISA KEV / Nuclei** CVE checks
- Pass `--with-llm` to have local **ASMIE v0.4.0** synthesize a unified Purple-Team Executive Brief:

```bash
# Fast deterministic Red vs Blue tabletop dossier (<2s, zero LLM needed)
.venv/bin/python examples/06_agent_frameworks/03_red_blue_tabletop.py \
  --feature "webhook URL configuration and PDF export" \
  --program Shopify \
  --tech "apache 2.4.49,grafana 8.3.0"

# Include local ASMIE v0.4.0 Executive Purple-Team synthesis
.venv/bin/python examples/06_agent_frameworks/03_red_blue_tabletop.py \
  --feature "webhook URL configuration and PDF export" \
  --program Shopify \
  --with-llm --max-tokens 180
```

---

## Quick Framework Wiring Recipes (100% Local)

### LangChain / LangGraph (pointing at local `boresight serve`)
```python
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from boresight.sdk import BoresightKB
from examples_06_adapters import build_langchain_tools  # from 02_framework_tool_adapters.py

llm = ChatOpenAI(
    base_url="http://127.0.0.1:8787/v1",
    api_key="local-offline",
    model="qwen2.5-coder-3b-instruct",
    temperature=0.1,
)
with BoresightKB("data/boresight.db", readonly=True) as kb:
    agent = create_react_agent(llm, build_langchain_tools(kb))
```

### CrewAI
```python
from crewai import Agent, Crew, LLM, Task
from boresight.sdk import BoresightKB
# Import build_crewai_tools from 02_framework_tool_adapters.py

local_llm = LLM(model="openai/qwen2.5-coder-3b-instruct", base_url="http://127.0.0.1:8787/v1", api_key="local-offline")
with BoresightKB("data/boresight.db", readonly=True) as kb:
    tools = build_crewai_tools(kb)
    red_agent = Agent(role="Red Teamer", goal="Find realistic exploit paths", backstory="Offensive researcher", tools=tools, llm=local_llm)
```

### AutoGen (`autogen-agentchat`)
```python
from autogen_ext.models.openai import OpenAIChatCompletionClient
from autogen_agentchat.agents import AssistantAgent
from boresight.sdk import BoresightKB
# Import build_autogen_callables from 02_framework_tool_adapters.py

model_client = OpenAIChatCompletionClient(
    model="qwen2.5-coder-3b-instruct",
    base_url="http://127.0.0.1:8787/v1",
    api_key="local-offline",
    model_info={"vision": False, "function_calling": True, "json_output": True, "family": "unknown"},
)
with BoresightKB("data/boresight.db", readonly=True) as kb:
    assistant = AssistantAgent("boresight_analyst", model_client=model_client, tools=build_autogen_callables(kb))
```

### OpenAI Agents SDK (via Stdio MCP: zero HTTP server)
```python
from agents import Agent, OpenAIChatCompletionsModel
from agents.mcp import MCPServerStdio
from openai import AsyncOpenAI

client = AsyncOpenAI(base_url="http://127.0.0.1:8787/v1", api_key="local-offline")
mcp = MCPServerStdio(params={
    "command": "/path/to/boresight/.venv/bin/boresight",
    "args": ["mcp-stdio", "--readonly"],
    "env": {"BORESIGHT_DB": "/path/to/boresight/data/boresight.db", "BORESIGHT_OFFLINE": "1"},
})
```
