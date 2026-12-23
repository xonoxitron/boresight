# 07 — 360° Portable Knowledge Pack Embedding Examples

> Embed Boresight's **372 MiB self-contained Portable Knowledge Pack** (`data/portable/latest/`) into **Node.js, ISO C99, Go, Python, Pandas, DuckDB, or completely air-gapped machines** — with zero running servers, zero cloud calls, and zero vendor lock-in.

---

## Anatomy of `data/portable/latest/`

Every pack produced by `boresight pack export data/portable` is **23/23 SHA-256 verified** and contains four interoperable layers:

```text
data/portable/latest/
├── manifest.json                   # Pack metadata, row/vector counts & SHA-256 of all 23 files
├── boresight.db                    # Clean VACUUM'd SQLite (journal_mode=DELETE, 0 WAL/SHM sidecars)
├── jsonl/                          # Deterministic gzip-compressed JSONL snapshots
│   ├── reports.jsonl.gz            #   15,316 HackerOne disclosures (body + summary + CVSS/CWE/dup graph)
│   ├── sections.jsonl.gz           #   43,082 fence-aware write-up passages (body + summary origins)
│   ├── techniques.jsonl.gz         #   10,088 lateral infosec entries across 11 complementary sources
│   ├── cves.jsonl.gz               #    6,354 Nuclei + CISA KEV + FIRST EPSS CVE records
│   └── bypasses.jsonl.gz           #    1,700 tagged bypass reports & 143 earlier-fix regression chains
└── vectors/                        # 74,840 384-dim symmetric Int8 embeddings (100% coverage)
    ├── {reports,sections,techniques,cves}.i8.bin          # Contiguous row-major int8[N, 384]
    ├── {reports,sections,techniques,cves}.scales.f32.bin  # Contiguous float32[N] dequant scales
    ├── {reports,sections,techniques,cves}.norms.f32.bin   # Contiguous float32[N] L2(q) norms
    ├── {reports,sections,techniques,cves}.ids.json        # Row index -> primary key mapping
    └── asmie_rag_v1.bin            # Single-file 64B-aligned zero-copy binary (`ARAG v1` + SHA-256)
```

---

## `ARAG v1` Binary Specification (`vectors/asmie_rag_v1.bin`)

All integers are **Little-Endian** and all vector arrays are **64-byte aligned** for zero-copy `mmap` and AVX2/NEON loads (matching `backend/boresight/pipeline/pack_exporter.py` and ASMIE `examples/19_local_rag_hybrid_search/local_rag.c`):

| Region | Byte Range | Struct (`struct.Struct`) | Fields |
|---|---|---|---|
| **Header** | `[0 .. 63]` (64 B) | `<4sHHIIIIQQQ16s` | `magic="ARAG"`, `version=1`, `header_size=64`, `dim=384`, `n_scopes=4`, `flags` (`bit0=Int8+scale+norm`, `bit1=trailing SHA-256`), `reserved=0`, `total_vectors=74840`, `dir_offset=64`, `data_offset=320`, `model_tag[16]` |
| **Scope Directory** | `[64 .. 64 + 64*n_scopes)` | `<16sQQQQQQ` (64 B each) | `scope_name[16]`, `count`, `ids_offset` (`uint64[count]`; integer PK or FNV-1a 64-bit hash for string PKs), `q_offset` (`int8[count*dim]`), `scales_offset` (`f32[count]`), `norms_offset` (`f32[count]`), `reserved=0` |
| **Payloads** | `[data_offset .. EOF-32)` | 64-byte aligned | Contiguous `ids`, `q`, `scales`, `norms` per scope (`reports`, `sections`, `techniques`, `cves`) |
| **Integrity Trailer** | `[EOF-32 .. EOF)` (32 B) | raw digest | SHA-256 over `[0 .. EOF-32)` |

### Symmetric Int8 Cosine Math (`<0.001` error vs FP32)

Each L2-normalized FP32 embedding $v$ is quantized as $s = \max_j |v_j| / 127$, $q_j = \mathrm{clamp}(\mathrm{round}(v_j / s), -127, 127)$, $\mathrm{norm} = \|q\|_2$:

$$\cos(v_a, v_b) \approx \frac{\sum_{j=0}^{383} q_{a,j} \cdot q_{b,j}}{\mathrm{norm}_a \cdot \mathrm{norm}_b} \approx s_a \cdot s_b \sum_{j=0}^{383} q_{a,j} \cdot q_{b,j}$$

---

## Runnable Examples in This Folder

| File | Stack & Dependencies | What It Demonstrates |
|---|---|---|
| [`node_sqlite_and_vectors.mjs`](./node_sqlite_and_vectors.mjs) | **Node.js 25** (ZERO npm deps; built-in `node:sqlite`) | Verifies all 23 SHA-256 checksums in `manifest.json`, runs FTS5 BM25 + 11-source lateral queries on standalone `boresight.db`, and runs native JS `Int8Array` cosine top-K search over `vectors/reports.{i8.bin,scales.f32.bin,norms.f32.bin,ids.json}` |
| [`c_arag_vector_search.c`](./c_arag_vector_search.c) + [`Makefile`](./Makefile) | **ISO C99** (`gcc -O3 -std=c99`, ZERO external deps) | Parses `vectors/asmie_rag_v1.bin` (`ARAG v1`), verifies 64B alignment + inline C99 SHA-256 trailer, runs unrolled native C Int8 dot-product top-K similarity search, and reports `µs/query` |
| [`go_arag_reader.go`](./go_arag_reader.go) | **Go 1.27** (standard library only) | Cross-verifies `manifest.json` against `vectors/asmie_rag_v1.bin`, validates trailing SHA-256 and 64B offsets, prints exact scope directory layout, and benchmarks native Go Int8 top-K nearest-neighbor search |
| [`corpus_analytics.py`](./corpus_analytics.py) | **Python 3.12** (stdlib only) | Runs offline analytics directly over `jsonl/*.jsonl.gz` + read-only `boresight.db`: summary-only disclosures recovered, top programs by bounty, CWE/class distribution, KEV vs Nuclei check coverage, 11 lateral sources, and optional `--out-json` |
| [`pack_airgap_transfer.sh`](./pack_airgap_transfer.sh) | **Bash + Boresight CLI/SDK** | Verifies `data/portable/latest`, copies ONLY `boresight.db` to an isolated `/tmp` directory, queries it cleanly with `BoresightKB(readonly=True)` and zero other files, then cleans up `/tmp` |

### Quick Run Commands (from repo root)

```bash
# 1. Node.js 25 zero-dependency SQLite FTS5 + Int8 vector search
node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs

# 2. ISO C99 ARAG v1 binary parser + native Int8 top-K benchmark
make -C examples/07_portable_360_embed run
make -C examples/07_portable_360_embed clean

# 3. Go zero-dependency ARAG v1 reader + Int8 top-K benchmark
go run examples/07_portable_360_embed/go_arag_reader.go

# 4. Offline Python analytics over jsonl/*.jsonl.gz & boresight.db
.venv/bin/python examples/07_portable_360_embed/corpus_analytics.py --out-json /tmp/boresight-example-analytics.json

# 5. End-to-end air-gap single-file transfer verification
bash examples/07_portable_360_embed/pack_airgap_transfer.sh
```

---

## Bonus One-Liners: Pandas, DuckDB & Raw `sqlite3`

### Python + Pandas (over gzipped JSONL)

```python
import pandas as pd

reports = pd.read_json("data/portable/latest/jsonl/reports.jsonl.gz", lines=True)
top_bounties = (
    reports.assign(eff_bounty=reports[["bounty", "bounty_amount"]].max(axis=1).fillna(0))
    .groupby("program_name", as_index=False)["eff_bounty"]
    .agg(total_usd="sum", count="count")
    .sort_values("total_usd", ascending=False)
    .head(10)
)
print(top_bounties.to_string(index=False))
```

### DuckDB (direct SQL over `.jsonl.gz` or `boresight.db` without importing)

```sql
-- Query gzipped JSONL directly
SELECT source, COUNT(*) AS entries, COUNT(DISTINCT topic) AS topics
FROM read_json_auto('data/portable/latest/jsonl/techniques.jsonl.gz')
GROUP BY source
ORDER BY entries DESC;

-- Attach standalone SQLite pack read-only inside DuckDB
ATTACH 'data/portable/latest/boresight.db' AS bs (TYPE sqlite, READ_ONLY);
SELECT id, severity, epss, name FROM bs.cves WHERE kev = 1 ORDER BY epss DESC LIMIT 10;
```

### Raw `sqlite3` CLI

```bash
sqlite3 -readonly -column -header data/portable/latest/boresight.db \
  "SELECT r.id, r.program_name, r.severity, substr(r.title, 1, 64) AS title
   FROM reports_fts JOIN reports r ON r.id = reports_fts.rowid
   WHERE reports_fts MATCH 'SSRF AND metadata'
   ORDER BY bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0) LIMIT 8;"
```
