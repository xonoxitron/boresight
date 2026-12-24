-- =============================================================================
-- Boresight Canonical SQLite Schema
-- 360° Portable & Embeddable Offensive-Security Knowledge Base
-- =============================================================================
-- Engine:   SQLite 3.45+ (WAL at runtime; switchable to DELETE + VACUUM for
--           single-file portable distribution with zero external daemons)
-- Location: data/boresight.db (runtime artifact; never committed to git)
--
-- IMPORTANT FTS5 WRITE CONTRACT:
--   All 6 external-content FTS5 tables below use AFTER INSERT / DELETE / UPDATE
--   triggers. Writers MUST use `INSERT ... ON CONFLICT(...) DO UPDATE SET ...`
--   (never `INSERT OR REPLACE` on FTS-indexed tables unless PRAGMA
--   recursive_triggers = ON is active), OR run
--   `INSERT INTO <tbl>_fts(<tbl>_fts) VALUES ('rebuild')` after bulk loads.
-- =============================================================================

PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 15000;

-- -----------------------------------------------------------------------------
-- 1. Key-Value Metadata & Cache Invalidation
-- -----------------------------------------------------------------------------
-- Updating `meta.data_at` at the end of any ingest/index/embed run invalidates
-- the in-memory radial-dial graph cache, program-dot cache, and vector matrix.
CREATE TABLE IF NOT EXISTS meta (
  k          TEXT PRIMARY KEY,
  v          TEXT,
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- -----------------------------------------------------------------------------
-- 2. Disclosed HackerOne Reports (HexBrainAI-compatible + Extended H1 Fields)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS reports (
  -- HexBrainAI canonical columns (preserved verbatim for full query parity)
  id                 INTEGER PRIMARY KEY,
  title              TEXT NOT NULL,
  program            TEXT,                 -- team.handle (slug, e.g. 'shopify')
  program_name       TEXT,                 -- team.profile.name (display, e.g. 'Shopify')
  severity           TEXT,                 -- none | low | medium | high | critical
  weakness           TEXT,                 -- official H1 weakness.name
  weakness_guess     TEXT,                 -- title-inferred weakness when weakness IS NULL ('' sentinel = unclassifiable)
  cve_ids            TEXT,                 -- JSON array string, e.g. '["CVE-2021-41773"]'
  bounty             REAL,                 -- canonical numeric USD bounty (preserve nonzero CSV bounty via COALESCE)
  votes              INTEGER NOT NULL DEFAULT 0,
  reporter           TEXT,                 -- reporter.username
  substate           TEXT,                 -- resolved | informative | not-applicable | duplicate | spam
  asset_type         TEXT,                 -- structured_scope.asset_type (URL, WILDCARD, ...)
  asset              TEXT,                 -- structured_scope.asset_identifier
  disclosed_at       TEXT,                 -- ISO-8601 UTC timestamp
  submitted_at       TEXT,                 -- ISO-8601 UTC timestamp
  summary            TEXT,                 -- joined non-empty summaries[].content
  body               TEXT,                 -- full Markdown vulnerability_information
  detail_at          TEXT,                 -- ISO-8601 when detail fetch succeeded or terminated (404/410)
  detail_status      INTEGER,              -- HTTP status: 200 | 404 | 410 | transient error code

  -- Extended HackerOne JSON fields (empirically verified against live H1 .json)
  cvss_score         REAL,                 -- severity.score (0.0 - 10.0)
  cvss_vector        TEXT,                 -- synthesized CVSS:3.1 vector from severity.metrics object
  cwe_id             TEXT,                 -- normalized MITRE 'CWE-NNN' (derived via weakness mapping / H1 API; NOT weakness.id!)
  h1_weakness_id     INTEGER,              -- HackerOne internal numeric weakness.id (e.g. 68 for SSRF)
  bounty_amount      REAL,                 -- parsed bounty_amount from detail JSON when disclosed
  has_bounty         INTEGER NOT NULL DEFAULT 0, -- 1 if has_bounty? is true or bounty > 0
  original_report_id INTEGER,              -- duplicate-of parent report ID (duplicate graph & trainset leakage guard)
  visibility         TEXT,                 -- 'full' | 'no-content' | etc.
  activities_count   INTEGER NOT NULL DEFAULT 0, -- 0 on unauthenticated public .json; populated only via authenticated H1 API
  attachments_count  INTEGER NOT NULL DEFAULT 0, -- len(attachments)
  raw_json_gz        BLOB,                 -- gzip-compressed H1 detail JSON (~3.9 KB mean -> ~54 MiB for all 13.8k HTTP 200s)
  raw_json_sha256    TEXT,                 -- SHA-256 hex digest of uncompressed JSON

  -- Resumable fetcher tracking
  detail_error       TEXT,                 -- last error tag (e.g. 'http_429', 'non_json_cf', 'timeout')
  detail_attempts    INTEGER NOT NULL DEFAULT 0,
  updated_at         TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS reports_weakness      ON reports(weakness);
CREATE INDEX IF NOT EXISTS reports_weakness_eff  ON reports(COALESCE(weakness, NULLIF(weakness_guess, '')));
CREATE INDEX IF NOT EXISTS reports_disclosed     ON reports(disclosed_at);
CREATE INDEX IF NOT EXISTS reports_votes         ON reports(votes DESC, id DESC);
CREATE INDEX IF NOT EXISTS reports_bounty        ON reports(bounty DESC, votes DESC);
CREATE INDEX IF NOT EXISTS reports_program       ON reports(COALESCE(program_name, program));
CREATE INDEX IF NOT EXISTS reports_handle        ON reports(lower(program));
CREATE INDEX IF NOT EXISTS reports_substate      ON reports(substate);
CREATE INDEX IF NOT EXISTS reports_severity      ON reports(severity);
CREATE INDEX IF NOT EXISTS reports_cwe           ON reports(cwe_id);
CREATE INDEX IF NOT EXISTS reports_h1_weakness   ON reports(h1_weakness_id);
CREATE INDEX IF NOT EXISTS reports_original      ON reports(original_report_id) WHERE original_report_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS reports_detail_queue  ON reports(detail_at, detail_status, votes DESC, id DESC);

-- Full-text search index over reports (exact 5-column HexBrainAI layout for bm25(10,4,4,2,1) parity)
CREATE VIRTUAL TABLE IF NOT EXISTS reports_fts USING fts5(
  title, program_name, weakness, summary, body,
  content='reports', content_rowid='id', tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS reports_fts_ai AFTER INSERT ON reports BEGIN
  INSERT INTO reports_fts(rowid, title, program_name, weakness, summary, body)
  VALUES (new.id, new.title, new.program_name, new.weakness, new.summary, new.body);
END;

CREATE TRIGGER IF NOT EXISTS reports_fts_ad AFTER DELETE ON reports BEGIN
  INSERT INTO reports_fts(reports_fts, rowid, title, program_name, weakness, summary, body)
  VALUES ('delete', old.id, old.title, old.program_name, old.weakness, old.summary, old.body);
END;

CREATE TRIGGER IF NOT EXISTS reports_fts_au AFTER UPDATE OF title, program_name, weakness, summary, body ON reports BEGIN
  INSERT INTO reports_fts(reports_fts, rowid, title, program_name, weakness, summary, body)
  VALUES ('delete', old.id, old.title, old.program_name, old.weakness, old.summary, old.body);
  INSERT INTO reports_fts(rowid, title, program_name, weakness, summary, body)
  VALUES (new.id, new.title, new.program_name, new.weakness, new.summary, new.body);
END;

-- -----------------------------------------------------------------------------
-- 3. Resumable Ingestion & Sync Run Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS fetch_runs (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  source          TEXT NOT NULL,           -- h1_csv | h1_details | h1_api | index | payloads | cisa_kev | epss | nuclei_cves | cvenow | chaos | logos | embeddings | trainset | portable_pack
  started_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  finished_at     TEXT,
  status          TEXT NOT NULL DEFAULT 'running', -- running | completed | paused_rate_limit | paused_challenge | failed | cancelled
  items_attempted INTEGER NOT NULL DEFAULT 0,
  items_succeeded INTEGER NOT NULL DEFAULT 0,
  items_not_found INTEGER NOT NULL DEFAULT 0,
  items_failed    INTEGER NOT NULL DEFAULT 0,
  last_cursor     TEXT,                    -- last processed report ID, page number, or git SHA
  gap_ms          INTEGER,                 -- inter-request pacing delay in ms
  error_summary   TEXT,
  config_json     TEXT
);

CREATE INDEX IF NOT EXISTS fetch_runs_source_started ON fetch_runs(source, started_at DESC);

-- -----------------------------------------------------------------------------
-- 4. Programs & Attack Surface (ProjectDiscovery Chaos Subdomains)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS programs (
  name       TEXT PRIMARY KEY,
  handle     TEXT,
  logo_url   TEXT,
  logo_file  TEXT,                         -- local filename under data/logos/ (zero runtime hotlinking)
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS programs_handle ON programs(lower(handle));

-- Subdomain lists live as compressed files under data/subdomains/<handle>.txt.gz.
CREATE TABLE IF NOT EXISTS program_assets (
  handle         TEXT PRIMARY KEY,
  total          INTEGER NOT NULL,
  roots          TEXT NOT NULL,            -- JSON: [[root_domain, count], ...]
  branches       TEXT NOT NULL,            -- JSON: [[label, domain_suffix, count], ...]
  source         TEXT NOT NULL,            -- e.g. 'chaos'
  source_updated TEXT,
  updated_at     TEXT NOT NULL
);

-- -----------------------------------------------------------------------------
-- 5. Derived Write-Up Passages, Bypass Tags & Cross-Report Reference Graph
-- -----------------------------------------------------------------------------
-- NOTE: Chunks BOTH `reports.body` AND `reports.summary` (fixing HexBrainAI's
-- summary-only disclosure gap such as #502758 and #489146) using a markdown
-- code-fence-aware chunker.
CREATE TABLE IF NOT EXISTS sections (
  id        INTEGER PRIMARY KEY,
  report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  seq       INTEGER NOT NULL DEFAULT 0,    -- 0-based order within report
  origin    TEXT NOT NULL DEFAULT 'body',  -- 'body' | 'summary'
  heading   TEXT,
  text      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS sections_report ON sections(report_id, seq);
CREATE UNIQUE INDEX IF NOT EXISTS sections_report_seq_uniq ON sections(report_id, seq);

CREATE VIRTUAL TABLE IF NOT EXISTS sections_fts USING fts5(
  heading, text,
  content='sections', content_rowid='id', tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS sections_fts_ai AFTER INSERT ON sections BEGIN
  INSERT INTO sections_fts(rowid, heading, text)
  VALUES (new.id, new.heading, new.text);
END;

CREATE TRIGGER IF NOT EXISTS sections_fts_ad AFTER DELETE ON sections BEGIN
  INSERT INTO sections_fts(sections_fts, rowid, heading, text)
  VALUES ('delete', old.id, old.heading, old.text);
END;

CREATE TRIGGER IF NOT EXISTS sections_fts_au AFTER UPDATE OF heading, text ON sections BEGIN
  INSERT INTO sections_fts(sections_fts, rowid, heading, text)
  VALUES ('delete', old.id, old.heading, old.text);
  INSERT INTO sections_fts(rowid, heading, text)
  VALUES (new.id, new.heading, new.text);
END;

-- 18 protection categories bypassed (waf, csp, filter, ssrf, redirect, 2fa, rate,
-- csrf, cors, access, login, verify, upload, path, token, sandbox, fix, other)
CREATE TABLE IF NOT EXISTS report_tags (
  report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  tag       TEXT NOT NULL,
  PRIMARY KEY (report_id, tag)
);

CREATE INDEX IF NOT EXISTS report_tags_tag ON report_tags(tag);

-- Earlier reports bypassed or referenced by a newer report (#id / reports/<id>)
CREATE TABLE IF NOT EXISTS report_refs (
  report_id INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  ref_id    INTEGER NOT NULL,
  PRIMARY KEY (report_id, ref_id)
);

CREATE INDEX IF NOT EXISTS report_refs_ref ON report_refs(ref_id);

-- -----------------------------------------------------------------------------
-- 6. Reference Payloads & Techniques (PayloadsAllTheThings, MIT)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS techniques (
  id         INTEGER PRIMARY KEY,
  source     TEXT NOT NULL,                -- 'PayloadsAllTheThings', 'MITRE-ATTACK', etc.
  topic      TEXT NOT NULL,
  class_id   TEXT,                         -- maps to one of 17 taxonomy class IDs
  path       TEXT NOT NULL,
  text       TEXT NOT NULL,
  url        TEXT NOT NULL,
  source_key TEXT                          -- deterministic natural key for non-destructive upsert
);

CREATE INDEX IF NOT EXISTS techniques_topic ON techniques(topic);
CREATE INDEX IF NOT EXISTS techniques_class ON techniques(class_id);
CREATE INDEX IF NOT EXISTS techniques_source_lower ON techniques(lower(source));
CREATE UNIQUE INDEX IF NOT EXISTS techniques_source_key ON techniques(source_key) WHERE source_key IS NOT NULL;

CREATE VIRTUAL TABLE IF NOT EXISTS techniques_fts USING fts5(
  topic, path, text,
  content='techniques', content_rowid='id', tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS techniques_fts_ai AFTER INSERT ON techniques BEGIN
  INSERT INTO techniques_fts(rowid, topic, path, text)
  VALUES (new.id, new.topic, new.path, new.text);
END;

CREATE TRIGGER IF NOT EXISTS techniques_fts_ad AFTER DELETE ON techniques BEGIN
  INSERT INTO techniques_fts(techniques_fts, rowid, topic, path, text)
  VALUES ('delete', old.id, old.topic, old.path, old.text);
END;

CREATE TRIGGER IF NOT EXISTS techniques_fts_au AFTER UPDATE OF topic, path, text ON techniques BEGIN
  INSERT INTO techniques_fts(techniques_fts, rowid, topic, path, text)
  VALUES ('delete', old.id, old.topic, old.path, old.text);
  INSERT INTO techniques_fts(rowid, topic, path, text)
  VALUES (new.id, new.topic, new.path, new.text);
END;

-- -----------------------------------------------------------------------------
-- 7. CVE Intelligence (Sparse Nuclei CVE Templates + CISA KEV + FIRST EPSS)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cves (
  id             TEXT PRIMARY KEY,
  name           TEXT,
  severity       TEXT,
  description    TEXT,
  impact         TEXT,
  remediation    TEXT,
  vendor         TEXT,
  product        TEXT,
  cpe            TEXT,
  cvss           REAL,
  cwe            TEXT,
  tags           TEXT,
  verified       INTEGER NOT NULL DEFAULT 0,
  protocol       TEXT,
  refs           TEXT,                     -- JSON array of reference URLs
  template_path  TEXT,                     -- relative path inside sparse nuclei-templates
  template       TEXT,                     -- raw Nuclei YAML check
  check_summary  TEXT,                     -- concise human-readable HTTP/network check summary
  kev            INTEGER NOT NULL DEFAULT 0,
  kev_added      TEXT,
  kev_ransomware INTEGER NOT NULL DEFAULT 0,
  kev_action     TEXT,
  epss           REAL,
  epss_pct       REAL
);

CREATE INDEX IF NOT EXISTS cves_product  ON cves(product);
CREATE INDEX IF NOT EXISTS cves_vendor   ON cves(vendor);
CREATE INDEX IF NOT EXISTS cves_product_lower ON cves(lower(product));
CREATE INDEX IF NOT EXISTS cves_vendor_lower  ON cves(lower(vendor));
CREATE INDEX IF NOT EXISTS cves_kev_epss ON cves(kev DESC, epss DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
  id, name, vendor, product, tags, description,
  content='cves', content_rowid='rowid', tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS cves_fts_ai AFTER INSERT ON cves BEGIN
  INSERT INTO cves_fts(rowid, id, name, vendor, product, tags, description)
  VALUES (new.rowid, new.id, new.name, new.vendor, new.product, new.tags, new.description);
END;

CREATE TRIGGER IF NOT EXISTS cves_fts_ad AFTER DELETE ON cves BEGIN
  INSERT INTO cves_fts(cves_fts, rowid, id, name, vendor, product, tags, description)
  VALUES ('delete', old.rowid, old.id, old.name, old.vendor, old.product, old.tags, old.description);
END;

CREATE TRIGGER IF NOT EXISTS cves_fts_au AFTER UPDATE OF id, name, vendor, product, tags, description ON cves BEGIN
  INSERT INTO cves_fts(cves_fts, rowid, id, name, vendor, product, tags, description)
  VALUES ('delete', old.rowid, old.id, old.name, old.vendor, old.product, old.tags, old.description);
  INSERT INTO cves_fts(rowid, id, name, vendor, product, tags, description)
  VALUES (new.rowid, new.id, new.name, new.vendor, new.product, new.tags, new.description);
END;

-- Lightweight metadata for all CVEs (from cve.now or NVD/EPSS enrichment)
CREATE TABLE IF NOT EXISTS cve_info (
  id        TEXT PRIMARY KEY,
  title     TEXT,
  cvss      REAL,
  product   TEXT,
  fixed     TEXT,
  kev       INTEGER NOT NULL DEFAULT 0,
  published TEXT,
  modified  TEXT
);

CREATE VIRTUAL TABLE IF NOT EXISTS cve_info_fts USING fts5(
  product, title,
  content='cve_info', content_rowid='rowid', tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS cve_info_fts_ai AFTER INSERT ON cve_info BEGIN
  INSERT INTO cve_info_fts(rowid, product, title)
  VALUES (new.rowid, new.product, new.title);
END;

CREATE TRIGGER IF NOT EXISTS cve_info_fts_ad AFTER DELETE ON cve_info BEGIN
  INSERT INTO cve_info_fts(cve_info_fts, rowid, product, title)
  VALUES ('delete', old.rowid, old.product, old.title);
END;

CREATE TRIGGER IF NOT EXISTS cve_info_fts_au AFTER UPDATE OF product, title ON cve_info BEGIN
  INSERT INTO cve_info_fts(cve_info_fts, rowid, product, title)
  VALUES ('delete', old.rowid, old.product, old.title);
  INSERT INTO cve_info_fts(rowid, product, title)
  VALUES (new.rowid, new.product, new.title);
END;

-- Radial CVE map index across all registered CVE IDs (~433k rows from FIRST EPSS)
-- Band: 0 = CISA KEV, 1 = Ready Nuclei check, 2 = EPSS >= 10%, 3 = 1-10%, 4 = < 1%
-- Month: 1..12 publication month, 0 = unknown
CREATE TABLE IF NOT EXISTS cve_map (
  id    TEXT PRIMARY KEY,
  year  INTEGER NOT NULL,
  band  INTEGER NOT NULL,
  pos   INTEGER NOT NULL,
  epss  REAL,
  month INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS cve_map_place ON cve_map(year, band, pos);
CREATE INDEX IF NOT EXISTS cve_map_month ON cve_map(year, month, band, pos);

-- -----------------------------------------------------------------------------
-- 8. Custom Local Documents / Researcher Notes (Portable First-Class Extension)
-- -----------------------------------------------------------------------------
-- Allows users to index their own private pentest notes, internal advisories,
-- and write-ups alongside HackerOne reports inside the same portable SQLite KB
-- without colliding with HackerOne report IDs or skewing H1 statistics.
CREATE TABLE IF NOT EXISTS custom_docs (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  slug           TEXT UNIQUE NOT NULL,
  title          TEXT NOT NULL,
  program        TEXT,
  vuln_class     TEXT,
  severity       TEXT,
  tags           TEXT,                     -- JSON array of freeform/defence tags
  source_path    TEXT,
  content        TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS custom_docs_program ON custom_docs(program);
CREATE INDEX IF NOT EXISTS custom_docs_class   ON custom_docs(vuln_class);

CREATE VIRTUAL TABLE IF NOT EXISTS custom_docs_fts USING fts5(
  title, program, vuln_class, tags, content,
  content='custom_docs', content_rowid='id', tokenize='porter unicode61'
);

CREATE TRIGGER IF NOT EXISTS custom_docs_fts_ai AFTER INSERT ON custom_docs BEGIN
  INSERT INTO custom_docs_fts(rowid, title, program, vuln_class, tags, content)
  VALUES (new.id, new.title, new.program, new.vuln_class, new.tags, new.content);
END;

CREATE TRIGGER IF NOT EXISTS custom_docs_fts_ad AFTER DELETE ON custom_docs BEGIN
  INSERT INTO custom_docs_fts(custom_docs_fts, rowid, title, program, vuln_class, tags, content)
  VALUES ('delete', old.id, old.title, old.program, old.vuln_class, old.tags, old.content);
END;

CREATE TRIGGER IF NOT EXISTS custom_docs_fts_au AFTER UPDATE OF title, program, vuln_class, tags, content ON custom_docs BEGIN
  INSERT INTO custom_docs_fts(custom_docs_fts, rowid, title, program, vuln_class, tags, content)
  VALUES ('delete', old.id, old.title, old.program, old.vuln_class, old.tags, old.content);
  INSERT INTO custom_docs_fts(rowid, title, program, vuln_class, tags, content)
  VALUES (new.id, new.title, new.program, new.vuln_class, new.tags, new.content);
END;

-- -----------------------------------------------------------------------------
-- 9. 360° Portable Dense Vector Index (Symmetric Int8 / FP16 / FP32 Blobs)
-- -----------------------------------------------------------------------------
-- Matches ASMIE v0.4.0 examples/19_local_rag_hybrid_search/local_rag.c:
--   dtype = 'int8': vector BLOB is dim signed int8 bytes (int8_t[384] = 384 B),
--                   symmetric per-vector quantized from L2-normalized FP32:
--                   scale = max(|v|) / 127.0, q[i] = clamp(round(v[i]/scale), -127, 127),
--                   norm  = L2_norm(q). Cosine error vs FP32 < 0.001 at 4x RAM savings.
--   dtype = 'fp16': vector BLOB is dim * 2 bytes IEEE-754 little-endian float16.
--   dtype = 'fp32': vector BLOB is dim * 4 bytes IEEE-754 little-endian float32.
CREATE TABLE IF NOT EXISTS embedding_meta (
  model_id     TEXT PRIMARY KEY,           -- e.g. 'all-MiniLM-L6-v2-int8' | 'bge-small-en-v1.5-int8'
  backend      TEXT NOT NULL,              -- 'onnxruntime' | 'asmie'
  model_path   TEXT,                       -- relative path under data/models/embedders/
  model_sha256 TEXT,
  dim          INTEGER NOT NULL,           -- 384 for default all-MiniLM-L6-v2
  dtype        TEXT NOT NULL,              -- 'int8' | 'fp16' | 'fp32'
  pooling      TEXT NOT NULL DEFAULT 'mean', -- 'mean' | 'cls'
  query_prefix TEXT NOT NULL DEFAULT '',   -- '' for MiniLM; BGE instruction prefix for bge-small
  normalize    INTEGER NOT NULL DEFAULT 1,
  is_default   INTEGER NOT NULL DEFAULT 0,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS report_embeddings (
  report_id    INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  model_id     TEXT NOT NULL REFERENCES embedding_meta(model_id) ON DELETE CASCADE,
  dim          INTEGER NOT NULL,
  dtype        TEXT NOT NULL,
  vector       BLOB NOT NULL,
  scale        REAL NOT NULL DEFAULT 1.0,
  norm         REAL NOT NULL DEFAULT 1.0,
  content_hash TEXT NOT NULL,              -- SHA-256 of canonical input text (incremental skip)
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (report_id, model_id)
);

CREATE INDEX IF NOT EXISTS report_embeddings_model ON report_embeddings(model_id);

CREATE TABLE IF NOT EXISTS section_embeddings (
  section_id   INTEGER NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
  report_id    INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  model_id     TEXT NOT NULL REFERENCES embedding_meta(model_id) ON DELETE CASCADE,
  dim          INTEGER NOT NULL,
  dtype        TEXT NOT NULL,
  vector       BLOB NOT NULL,
  scale        REAL NOT NULL DEFAULT 1.0,
  norm         REAL NOT NULL DEFAULT 1.0,
  content_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (section_id, model_id)
);

CREATE INDEX IF NOT EXISTS section_embeddings_model  ON section_embeddings(model_id);
CREATE INDEX IF NOT EXISTS section_embeddings_report ON section_embeddings(report_id, model_id);

CREATE TABLE IF NOT EXISTS technique_embeddings (
  technique_id INTEGER NOT NULL REFERENCES techniques(id) ON DELETE CASCADE,
  model_id     TEXT NOT NULL REFERENCES embedding_meta(model_id) ON DELETE CASCADE,
  dim          INTEGER NOT NULL,
  dtype        TEXT NOT NULL,
  vector       BLOB NOT NULL,
  scale        REAL NOT NULL DEFAULT 1.0,
  norm         REAL NOT NULL DEFAULT 1.0,
  content_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (technique_id, model_id)
);

CREATE INDEX IF NOT EXISTS technique_embeddings_model ON technique_embeddings(model_id);

CREATE TABLE IF NOT EXISTS cve_embeddings (
  cve_id       TEXT NOT NULL REFERENCES cves(id) ON DELETE CASCADE,
  model_id     TEXT NOT NULL REFERENCES embedding_meta(model_id) ON DELETE CASCADE,
  dim          INTEGER NOT NULL,
  dtype        TEXT NOT NULL,
  vector       BLOB NOT NULL,
  scale        REAL NOT NULL DEFAULT 1.0,
  norm         REAL NOT NULL DEFAULT 1.0,
  content_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (cve_id, model_id)
);

CREATE INDEX IF NOT EXISTS cve_embeddings_model ON cve_embeddings(model_id);

CREATE TABLE IF NOT EXISTS custom_doc_embeddings (
  doc_id       INTEGER NOT NULL REFERENCES custom_docs(id) ON DELETE CASCADE,
  model_id     TEXT NOT NULL REFERENCES embedding_meta(model_id) ON DELETE CASCADE,
  dim          INTEGER NOT NULL,
  dtype        TEXT NOT NULL,
  vector       BLOB NOT NULL,
  scale        REAL NOT NULL DEFAULT 1.0,
  norm         REAL NOT NULL DEFAULT 1.0,
  content_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (doc_id, model_id)
);

CREATE INDEX IF NOT EXISTS custom_doc_embeddings_model ON custom_doc_embeddings(model_id);

-- -----------------------------------------------------------------------------
-- 10. Trainset & Portable Knowledge Pack Provenance Ledger
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS trainset_builds (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  build_id        TEXT UNIQUE NOT NULL,
  output_dir      TEXT NOT NULL,
  seed            INTEGER NOT NULL DEFAULT 42,
  train_ratio     REAL NOT NULL DEFAULT 0.85,
  val_ratio       REAL NOT NULL DEFAULT 0.075,
  test_ratio      REAL NOT NULL DEFAULT 0.075,
  counts_json     TEXT NOT NULL,           -- JSON counts per dataset (sft_chat, tool_use_sft, embedding_triplets, cpt_corpus, dpo_pairs)
  manifest_sha256 TEXT NOT NULL,
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE IF NOT EXISTS portable_packs (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  pack_id         TEXT UNIQUE NOT NULL,
  format_version  TEXT NOT NULL DEFAULT '1.0',
  output_dir      TEXT NOT NULL,
  db_sha256       TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  stats_json      TEXT NOT NULL,
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

-- -----------------------------------------------------------------------------
-- 11. Local ASMIE Agent Memory, Sessions & Cryptographic Tool Receipts
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS agent_sessions (
  id               TEXT PRIMARY KEY,       -- UUIDv4 / ULID
  title            TEXT,
  mode             TEXT NOT NULL DEFAULT 'agent', -- ask | agent | triage | hunt_program | check_finding
  program          TEXT,                   -- optional bound target program
  model_id         TEXT,                   -- ASMIE model filename / ID + quantization
  lora_id          TEXT,                   -- optional attached .asml LoRA identifier
  system_hash      TEXT,                   -- SHA-256 of system prompt / ASPX prefix snapshot
  status           TEXT NOT NULL DEFAULT 'active', -- active | completed | error
  total_tokens_in  INTEGER NOT NULL DEFAULT 0,
  total_tokens_out INTEGER NOT NULL DEFAULT 0,
  created_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at       TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS agent_sessions_updated ON agent_sessions(updated_at DESC);

CREATE TABLE IF NOT EXISTS agent_messages (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  session_id     TEXT NOT NULL REFERENCES agent_sessions(id) ON DELETE CASCADE,
  turn_index     INTEGER NOT NULL,
  role           TEXT NOT NULL,            -- system | user | assistant | tool
  content        TEXT NOT NULL,
  tool_name      TEXT,
  tool_call_id   TEXT,
  citations_json TEXT,                     -- JSON array: [{"type":"report","id":341876}, {"type":"cve","id":"CVE-..."}]
  tokens         INTEGER NOT NULL DEFAULT 0,
  latency_ms     INTEGER,
  tok_per_sec    REAL,
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS agent_messages_session ON agent_messages(session_id, turn_index);

-- Tamper-evident hash-chained SHA-256 / HMAC-SHA256 tool execution receipts
-- Compatible with ASMIE v0.4.0 format_crypto.c (asmie.sha256_hex / hmac_sha256).
CREATE TABLE IF NOT EXISTS tool_receipts (
  id                    INTEGER PRIMARY KEY AUTOINCREMENT,
  receipt_id            TEXT UNIQUE NOT NULL,  -- e.g. 'rcpt_<hex>'
  session_id            TEXT REFERENCES agent_sessions(id) ON DELETE SET NULL,
  message_id            INTEGER REFERENCES agent_messages(id) ON DELETE SET NULL,
  caller                TEXT NOT NULL,         -- agent | mcp_http | mcp_stdio | rest | sdk | cli | ask | triage
  tool_name             TEXT NOT NULL,
  args_json             TEXT NOT NULL,         -- canonical sorted-key JSON arguments
  args_sha256           TEXT NOT NULL,         -- SHA-256 hex of args_json
  result_sha256         TEXT NOT NULL,         -- SHA-256 hex of canonical result payload
  result_summary        TEXT,                  -- compact preview (<= 512 chars) for UI audit drawer
  result_summary_sha256 TEXT,                  -- SHA-256 hex of result_summary (bound into v3 HMAC)
  prev_receipt_hmac     TEXT,                  -- hash-chain pointer to previous receipt in same session (or global chain when session_id IS NULL)
  receipt_hmac          TEXT NOT NULL,         -- HMAC-SHA256 over canonical JSON receipt payload
  hmac_alg              TEXT NOT NULL DEFAULT 'hmac-sha256-v3',
  key_id                TEXT,                  -- keyring identifier (kid) used to sign this receipt
  global_prev_hmac      TEXT,                  -- hash-chain pointer to immediately preceding global receipt
  seq_no                INTEGER,               -- strictly monotonic 1-based global sequence number (bound into v3 HMAC)
  duration_ms           INTEGER NOT NULL DEFAULT 0,
  is_error              INTEGER NOT NULL DEFAULT 0,
  created_at            TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS tool_receipts_session ON tool_receipts(session_id, id);
CREATE INDEX IF NOT EXISTS tool_receipts_tool    ON tool_receipts(tool_name, created_at DESC);
CREATE INDEX IF NOT EXISTS tool_receipts_caller  ON tool_receipts(caller, id DESC);
CREATE INDEX IF NOT EXISTS tool_receipts_key_id  ON tool_receipts(key_id);

-- Persistent local episodic memory across analyst sessions (100% offline)
CREATE TABLE IF NOT EXISTS agent_memory (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  scope             TEXT NOT NULL DEFAULT 'global', -- global | program | class | session
  scope_key         TEXT,                           -- program name, class ID, or session ID
  kind              TEXT NOT NULL DEFAULT 'observation', -- observation | hypothesis | triage_verdict | bypass_note
  content           TEXT NOT NULL,
  source_report_ids TEXT,                           -- JSON array of backing report IDs
  session_id        TEXT REFERENCES agent_sessions(id) ON DELETE SET NULL,
  created_at        TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS agent_memory_scope ON agent_memory(scope, scope_key, created_at DESC);

-- -----------------------------------------------------------------------------
-- 12. Security Knowledge Graph, OSV Advisories & Operator Engagements
-- -----------------------------------------------------------------------------
-- Normalized cross-entity security graph for <2ms 1-hop expansion:
--   report -> cwe, cve -> cwe, cwe <-> capec, capec -> attack,
--   sigma -> attack, exploitdb -> cve
CREATE TABLE IF NOT EXISTS entity_links (
  src_type   TEXT NOT NULL,                -- report | cve | cwe | capec | attack | technique | sigma | exploitdb
  src_id     TEXT NOT NULL,                -- canonical uppercase/numeric identifier
  rel        TEXT NOT NULL,                -- has_cwe | maps_to_capec | maps_to_attack | detects_attack | exploits_cve | related_cwe
  dst_type   TEXT NOT NULL,
  dst_id     TEXT NOT NULL,
  weight     REAL NOT NULL DEFAULT 1.0,
  source     TEXT,                         -- provenance tag (h1 | nvd | mitre-cwe | mitre-capec | sigmahq | exploit-db)
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  PRIMARY KEY (src_type, src_id, rel, dst_type, dst_id)
);

CREATE INDEX IF NOT EXISTS entity_links_src ON entity_links(src_type, src_id);
CREATE INDEX IF NOT EXISTS entity_links_dst ON entity_links(dst_type, dst_id);
CREATE INDEX IF NOT EXISTS entity_links_rel ON entity_links(rel, src_type, dst_type);

-- OSV.dev / GHSA ecosystem vulnerability advisories for PURL & semver matching
CREATE TABLE IF NOT EXISTS osv_advisories (
  id              TEXT PRIMARY KEY,        -- e.g. 'GHSA-xxxx-xxxx-xxxx', 'PYSEC-2023-...'
  ecosystem       TEXT NOT NULL,           -- PyPI | npm | Go | Maven | crates.io | Debian | Alpine
  package         TEXT NOT NULL,           -- package name
  aliases_json    TEXT,                    -- JSON array of CVE/GHSA aliases
  summary         TEXT,
  details         TEXT,
  severity        TEXT,                    -- critical | high | medium | low | none
  cvss            REAL,
  affected_ranges TEXT NOT NULL,           -- JSON array of OSV range objects/events
  fixed_versions  TEXT,                    -- JSON array of fixed version strings
  published       TEXT,
  modified        TEXT,
  refs_json       TEXT,                    -- JSON array of advisory reference URLs
  updated_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS osv_adv_eco_pkg ON osv_advisories(lower(ecosystem), lower(package));
CREATE INDEX IF NOT EXISTS osv_adv_pkg     ON osv_advisories(lower(package));

-- Operator engagement workspaces & saved dossiers/artifacts (routable to state DB)
CREATE TABLE IF NOT EXISTS engagements (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  slug        TEXT UNIQUE NOT NULL,
  name        TEXT NOT NULL,
  target      TEXT,
  program     TEXT,
  scope_json  TEXT,                        -- JSON array/object of scope definitions
  status      TEXT NOT NULL DEFAULT 'active', -- active | paused | completed | archived
  notes       TEXT,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS engagements_status ON engagements(status, updated_at DESC);

CREATE TABLE IF NOT EXISTS engagement_artifacts (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement_slug TEXT NOT NULL REFERENCES engagements(slug) ON DELETE CASCADE,
  kind            TEXT NOT NULL,           -- hunt | enrich | triage | note | session | receipt | report | cve | other
  title           TEXT NOT NULL,
  ref_id          TEXT,                    -- optional link to report/cve/session/doc ID
  payload_json    TEXT,                    -- optional JSON structured payload
  content_md      TEXT,                    -- optional Markdown report/dossier
  content_sha256  TEXT,
  created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX IF NOT EXISTS engagement_artifacts_slug ON engagement_artifacts(engagement_slug, id DESC);
