# 02 — In-Process Python SDK Examples (`BoresightKB`)

All 8 scripts in this directory embed **Boresight** directly in-process via `from boresight.sdk import BoresightKB` — **no HTTP server, no background daemon, no external network calls**.

Every read-only example opens `data/boresight.db` with `readonly=True` and sets `BORESIGHT_OFFLINE=1`. Example `07_private_pentest_notes.py` makes a WAL-safe isolated copy in `/tmp` via `sqlite3.Connection.backup()` and cleans it up automatically so `data/boresight.db` stays completely untouched.

---

## Script Catalog

| # | Script | Key SDK Methods | What It Demonstrates |
|---|---|---|---|
| 1 | [`01_bug_bounty_recon.py`](01_bug_bounty_recon.py) | `get_program_history`, `get_attack_surface`, `plan_tests`, `get_testing_playbook` | Complete target dossier: history, over-/under-represented vuln classes, rejection traps, Chaos attack surface, feature test plan, and reproduction playbooks |
| 2 | [`02_hybrid_semantic_search.py`](02_hybrid_semantic_search.py) | `hybrid_search`, `list_payload_topics` | Side-by-side `lexical` vs `semantic` vs `hybrid` RRF comparison with tunable `alpha` & `rrf_k`, plus source-scoped queries across all **11 lateral infosec sources** |
| 3 | [`03_similar_reports_and_chains.py`](03_similar_reports_and_chains.py) | `similar_reports`, `get_report`, `attack_chains` | Int8 cosine nearest-neighbor reports, duplicate-graph traversal (`original_report_id`), fix-regression bypass chains (`report_refs`), and cross-class attack chains |
| 4 | [`04_defense_bypass_and_payloads.py`](04_defense_bypass_and_payloads.py) | `find_bypasses`, `find_payloads` | Full catalog of all **18 defense categories**, bypass passage & payload extraction, plus targeted lookups in `PayloadsAllTheThings`, `HackTricks`, `GTFOBins`, and `LOLBAS` |
| 5 | [`05_cve_stack_audit.py`](05_cve_stack_audit.py) | `find_cves`, `get_cve`, `hybrid_search` | Auditing a detected software stack (`apache 2.4.49`, `grafana 8.3.0`, `confluence`, `openssl`) against CISA KEV, FIRST EPSS, Nuclei YAML checks, and `Exploit-DB` |
| 6 | [`06_purple_team_remediation.py`](06_purple_team_remediation.py) | `hybrid_search`, `get_testing_playbook`, `find_bypasses` | End-to-end Red-to-Blue dossier: vulnerability -> H1 precedent -> MITRE ATT&CK / CWE / CAPEC -> OWASP CheatSheets remediation -> OWASP WSTG verification -> SigmaHQ SIEM rule |
| 7 | [`07_private_pentest_notes.py`](07_private_pentest_notes.py) | `add_custom_doc`, `list_custom_docs`, `search_custom_docs`, `hybrid_search`, `delete_custom_doc` | WAL-safe `/tmp` DB copy -> ingest private engagement Markdown notes -> instant ONNX Int8 embedding -> hybrid search alongside H1 disclosures -> clean teardown |
| 8 | [`08_ci_security_gate.py`](08_ci_security_gate.py) | `find_cves`, `hybrid_search` | Headless CI/CD stack & finding triage gate emitting machine-readable **JSON** and **SARIF 2.1.0** with configurable policy exit codes (`0` pass, `2` gate failure) |

---

## Quick Copy-Paste Commands

Run from the repository root (`/home/matteo/Development/cyber-asmie`):

```bash
.venv/bin/python examples/02_python_sdk/01_bug_bounty_recon.py --program Shopify
.venv/bin/python examples/02_python_sdk/02_hybrid_semantic_search.py
.venv/bin/python examples/02_python_sdk/03_similar_reports_and_chains.py --report-id 341876
.venv/bin/python examples/02_python_sdk/04_defense_bypass_and_payloads.py
.venv/bin/python examples/02_python_sdk/05_cve_stack_audit.py --tech "apache 2.4.49" "grafana 8.3.0" confluence openssl
.venv/bin/python examples/02_python_sdk/06_purple_team_remediation.py --vuln "SSRF accessing cloud instance metadata"
.venv/bin/python examples/02_python_sdk/07_private_pentest_notes.py
.venv/bin/python examples/02_python_sdk/08_ci_security_gate.py --json-out /tmp/boresight_gate.json --sarif-out /tmp/boresight_gate.sarif
```

Every script supports `--db /path/to/boresight.db` and `--help`.
