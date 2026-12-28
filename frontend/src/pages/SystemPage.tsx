import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Bars, { Meter } from "@/components/Bars";
import ReceiptChip from "@/components/ReceiptChip";
import { SkeletonLines } from "@/components/Skeleton";
import {
  getIngestStatus,
  getReceipts,
  getSystemDoctor,
  getSystemHealth,
  getSystemModels,
  rotateReceiptKey,
  verifyPortablePack,
  verifyReceiptsChain,
} from "@/lib/api";
import { num, pct, shortHash } from "@/lib/format";
import { useSystemHealth } from "@/lib/SystemContext";
import type {
  IngestStatus,
  ReceiptRecord,
  ReceiptRotateResponse,
  ReceiptVerifyResponse,
  SystemDoctorResponse,
  SystemHealth,
  SystemModelsResponse,
  VerifyPackResponse,
} from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./SystemPage.module.css";

export default function SystemPage() {
  const { syncHealth, authVersion } = useSystemHealth();
  const [health, setHealth] = useState<SystemHealth | null>(null);
  const [ingest, setIngest] = useState<IngestStatus | null>(null);
  const [receipts, setReceipts] = useState<ReceiptRecord[]>([]);
  const [chainValid, setChainValid] = useState<boolean | undefined>(undefined);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Safe Local Operations state
  const [doctorRes, setDoctorRes] = useState<SystemDoctorResponse | null>(null);
  const [doctorBusy, setDoctorBusy] = useState(false);
  const [packRes, setPackRes] = useState<VerifyPackResponse | null>(null);
  const [packBusy, setPackBusy] = useState(false);
  const [modelsRes, setModelsRes] = useState<SystemModelsResponse | null>(null);
  const [modelsBusy, setModelsBusy] = useState(false);
  const [modelsVerifying, setModelsVerifying] = useState(false);
  const [verifyRcptRes, setVerifyRcptRes] = useState<ReceiptVerifyResponse | null>(null);
  const [verifyRcptBusy, setVerifyRcptBusy] = useState(false);
  const [rotateConfirm, setRotateConfirm] = useState(false);
  const [rotateBusy, setRotateBusy] = useState(false);
  const [rotateRes, setRotateRes] = useState<ReceiptRotateResponse | null>(null);
  const [opError, setOpError] = useState<string | null>(null);

  const loadAll = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [h, ing, rc] = await Promise.all([
          getSystemHealth(signal),
          getIngestStatus(signal),
          getReceipts(40, signal),
        ]);
        if (signal?.aborted) return;
        setHealth(h);
        setIngest(ing);
        setReceipts(rc.receipts);
        setChainValid(rc.chain_valid);
        setError(null);
        // Deduplicate health fetch: push fetched health directly into SystemContext
        syncHealth(h);
      } catch (err) {
        if ((err as Error)?.name === "AbortError") return;
        setError(err instanceof Error ? err.message : "Failed to query system telemetry");
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [syncHealth],
  );

  useEffect(() => {
    const ctrl = new AbortController();
    loadAll(ctrl.signal);
    return () => ctrl.abort();
  }, [loadAll]);

  // Non-destructive retry after TokenModal unlock
  const prevAuthVerRef = useRef(authVersion);
  useEffect(() => {
    if (authVersion === prevAuthVerRef.current) return;
    prevAuthVerRef.current = authVersion;
    loadAll();
  }, [authVersion, loadAll]);

  // Poll every 5s ONLY when tab is visible; refresh once immediately upon tab returning to foreground
  useEffect(() => {
    if (!autoRefresh) return;
    const t = window.setInterval(() => {
      if (typeof document !== "undefined" && document.hidden) return;
      loadAll();
    }, 5000);
    const onVis = () => {
      if (typeof document !== "undefined" && !document.hidden) {
        loadAll();
      }
    };
    document.addEventListener("visibilitychange", onVis);
    return () => {
      window.clearInterval(t);
      document.removeEventListener("visibilitychange", onVis);
    };
  }, [autoRefresh, loadAll]);

  const handleRunDoctor = async () => {
    setDoctorBusy(true);
    setOpError(null);
    try {
      setDoctorRes(await getSystemDoctor({ fast: true }));
    } catch (err) {
      setOpError(err instanceof Error ? err.message : "Doctor check failed");
    } finally {
      setDoctorBusy(false);
    }
  };

  const handleVerifyPack = async () => {
    setPackBusy(true);
    setOpError(null);
    try {
      setPackRes(await verifyPortablePack());
    } catch (err) {
      setOpError(err instanceof Error ? err.message : "Pack verification failed");
    } finally {
      setPackBusy(false);
    }
  };

  const handleInspectModels = async (verifySha256 = false) => {
    if (verifySha256) setModelsVerifying(true);
    else setModelsBusy(true);
    setOpError(null);
    try {
      setModelsRes(await getSystemModels({ verify: verifySha256, fast: !verifySha256 }));
    } catch (err) {
      setOpError(err instanceof Error ? err.message : "Model inspection failed");
    } finally {
      setModelsBusy(false);
      setModelsVerifying(false);
    }
  };

  const handleVerifyReceipts = async () => {
    setVerifyRcptBusy(true);
    setOpError(null);
    try {
      const r = await verifyReceiptsChain();
      setVerifyRcptRes(r);
      setChainValid(r.ok);
    } catch (err) {
      setOpError(err instanceof Error ? err.message : "Receipt chain check failed");
    } finally {
      setVerifyRcptBusy(false);
    }
  };

  const handleRotateReceiptKey = async () => {
    if (readonly || rotateBusy) return;
    setRotateBusy(true);
    setOpError(null);
    try {
      const r = await rotateReceiptKey();
      setRotateRes(r);
      setRotateConfirm(false);
    } catch (err) {
      setOpError(err instanceof Error ? err.message : "Receipt key rotation failed");
    } finally {
      setRotateBusy(false);
    }
  };

  const totalReports = ingest?.reports.total ?? 0;
  const completedReports =
    totalReports > 0
      ? Math.max(0, totalReports - (ingest?.reports.pending_detail ?? 0))
      : 0;
  const syncRatio = totalReports > 0 ? completedReports / totalReports : 0;
  const readonly = Boolean(health?.database?.readonly);
  const sandboxLayers = health?.asmie?.sandbox_layers ?? modelsRes?.sandbox_layers ?? [];

  const embCov = ingest
    ? [
        { label: "Reports", done: ingest.embeddings.reports, total: ingest.reports.total },
        { label: "Sections", done: ingest.embeddings.sections, total: ingest.sections.total },
        { label: "Techniques", done: ingest.embeddings.techniques, total: ingest.techniques },
        { label: "CVEs", done: ingest.embeddings.cves, total: ingest.cves.total },
        { label: "Custom Notes", done: ingest.embeddings.custom_docs, total: ingest.custom_docs },
      ]
    : [];

  return (
    <Sheet here="system" className={`${p.page} ${p.xl}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Bare-Metal, Corpus &amp; Trainset Console
      </p>

      <div className={s.topRow}>
        <div>
          <h1 style={{ marginBottom: 6 }}>Bare-Metal &amp; Corpus Console</h1>
          <p className={p.lede} style={{ margin: 0 }}>
            Real-time telemetry for ASMIE v0.5.0 native inference, HackerOne 15,316-report sync,
            ONNX Int8 embeddings, 5-track trainsets, 360° portable packs, and HMAC-SHA256 receipts.
          </p>
        </div>
        <div className={s.controls}>
          {readonly && (
            <span className={p.badge} data-tone="amber">
              READ-ONLY DB
            </span>
          )}
          <button
            type="button"
            aria-pressed={autoRefresh}
            onClick={() => setAutoRefresh((v) => !v)}
          >
            {autoRefresh ? "● Live Poll (5s)" : "Auto-Refresh Off"}
          </button>
          <button type="button" onClick={() => loadAll()}>
            Refresh Now
          </button>
        </div>
      </div>

      {error && (
        <div className={p.plate} data-hot="" role="alert">
          <p>
            <b>Backend Telemetry Error:</b> {error}
          </p>
        </div>
      )}

      {loading && !health ? (
        <SkeletonLines lines={6} />
      ) : (
        <>
          {readonly && (
            <div className={p.plate} data-amber="" role="status">
              <p>
                <b>Read-Only Database Mode (`--readonly`):</b> SQLite is opened immutable/read-only.
                Search, Command Deck, Hunt, Enrich, and Deterministic Triage remain active while
                custom-note, session, and engagement mutations are safely blocked.
              </p>
            </div>
          )}

          {health?.asmie && !health.asmie.available && (
            <div className={p.plate} data-amber="" role="status">
              <p>
                <b>Embedder-Only Mode (LLM GGUF optional):</b> Hybrid Int8 vector + FTS5 search,
                Command Deck, Target Hunt, Scanner Enricher, and deterministic Triage are active
                offline. Provision a local GGUF model with <code>boresight models pull</code> to
                enable freeform ASMIE synthesis.
              </p>
            </div>
          )}

          {/* 1. ASMIE v0.5.0 Hardware & Engine Telemetry */}
          <h2 data-local="">ASMIE v0.5.0 Bare-Metal Runtime &amp; Storage</h2>
          <div className={s.grid2}>
            <div className={s.panelCard}>
              <h3>Native LLM &amp; ASMIE v0.5.0 Acceleration Matrix</h3>
              <dl className={s.kv}>
                <dt>Runtime Boundary</dt>
                <dd style={{ color: "var(--local)" }}>
                  {health?.offline_mode !== false ? "● 100% LOCAL · 0 CLOUD" : "Hybrid"}
                </dd>
                <dt>ASMIE Engine</dt>
                <dd>
                  {health?.asmie?.version || "v0.5.0"}{" "}
                  {health?.asmie?.available
                    ? health?.asmie?.v5_accel_ready
                      ? "(libasmie v0.5 active)"
                      : "(libasmie active)"
                    : "(standby)"}
                </dd>
                <dt>Host ISA Backend</dt>
                <dd>{health?.asmie?.accel_backend || health?.asmie?.isa || "x86_64-avx2-fma"}</dd>
                <dt>Active Model</dt>
                <dd>{health?.asmie?.model_id || "qwen2.5-coder-3b-instruct-q4_0.gguf"}</dd>
                <dt>Threads / KV Cache</dt>
                <dd>
                  {health?.asmie?.threads ?? 6} physical cores · kv_dtype={health?.asmie?.kv_dtype || "i8"}
                  {health?.asmie?.adaptive_kv ? " · AdaptiveKV" : ""}
                </dd>
                <dt>Kernel Accel Flags</dt>
                <dd>
                  {[
                    health?.asmie?.repack_weights ? "RepackWeights" : null,
                    health?.asmie?.flash_attn_v2 ? "FlashAttn-v2" : null,
                    health?.asmie?.sampler_ext?.supported ? "SamplerExt (DRY/Top-NSigma/DoLa)" : null,
                  ]
                    .filter(Boolean)
                    .join(" · ") || "Standard SIMD path"}
                </dd>
                <dt>Tokenizer / Grammar</dt>
                <dd>
                  {health?.asmie?.tokenizer_backend || "asmie-tok-index"} ·{" "}
                  {health?.asmie?.grammar_backend || "asmie-grammar-cache"}
                </dd>
                <dt>Native Radix Cache</dt>
                <dd
                  style={{
                    color:
                      health?.asmie?.radix_cache?.enabled || health?.asmie?.aspx_prefix_cached
                        ? "var(--local)"
                        : "var(--dim)",
                  }}
                >
                  {health?.asmie?.radix_cache?.enabled
                    ? `${health.asmie.radix_cache.entries} entries · ${(health.asmie.radix_cache.bytes_used / (1024 * 1024)).toFixed(1)} MiB · ${(health.asmie.radix_cache.hit_rate * 100).toFixed(0)}% hit`
                    : health?.asmie?.aspx_prefix_cached
                      ? "ASPX Primed (74.6× TTFT)"
                      : "Lazy on first run"}
                </dd>
                <dt>Speculative Tree</dt>
                <dd>
                  {health?.asmie?.spec_tree?.enabled
                    ? `Enabled (L=${health.asmie.spec_tree.draft_len ?? 5}, W=${health.asmie.spec_tree.tree_width ?? 16})${health.asmie.spec_tree.drafted > 0 ? ` · ${(health.asmie.spec_tree.accept_rate * 100).toFixed(0)}% accept` : ""}`
                    : "Standby (self-speculative ready)"}
                </dd>
                <dt>Hot-Swap .asml LoRA</dt>
                <dd>{health?.asmie?.lora_id || "None attached (0.34 us slot ready)"}</dd>
                <dt>Sandbox Layers</dt>
                <dd>
                  {sandboxLayers.length > 0 ? sandboxLayers.join(", ") : "Standard offline boundary"}
                </dd>
              </dl>
            </div>

            <div className={s.panelCard}>
              <h3>ONNX Int8 Embedder &amp; SQLite Core</h3>
              <dl className={s.kv}>
                <dt>Embedder Model</dt>
                <dd>{health?.embedder?.model_id || ingest?.embeddings.model_id || "all-MiniLM-L6-v2-int8"}</dd>
                <dt>Vector Geometry</dt>
                <dd>
                  {health?.embedder?.dim ?? ingest?.embeddings.dim ?? 384}d ·{" "}
                  {health?.embedder?.dtype || ingest?.embeddings.dtype || "int8"} symmetric
                </dd>
                <dt>In-RAM Matrix</dt>
                <dd>
                  {health?.embedder?.matrix_loaded
                    ? `${num(health.embedder.vectors_in_ram)} vecs (${health.embedder.ram_mb?.toFixed(1) ?? "?"} MiB)`
                    : "Lazy load on semantic query"}
                </dd>
                <dt>SQLite Database</dt>
                <dd>
                  {health?.database?.path || "data/boresight.db"}{" "}
                  {health?.database?.size_mb != null ? `(${health.database.size_mb.toFixed(1)} MiB)` : ""}
                  {readonly ? " [READ-ONLY]" : ""}
                </dd>
                <dt>WAL / FTS5</dt>
                <dd style={{ color: health?.database?.fts_ok !== false ? "var(--local)" : "var(--kev)" }}>
                  {health?.database?.journal_mode || "WAL"} · FTS5{" "}
                  {health?.database?.fts_ok !== false ? "OK" : "Degraded"}
                </dd>
                <dt>Corpus Stamp</dt>
                <dd>{ingest?.data_at || health?.database?.data_at || "-"}</dd>
              </dl>
            </div>
          </div>

          {/* 1b. Safe Offline Local Operations */}
          <h2 data-local="">Safe Offline Local Operations</h2>
          {opError && (
            <div className={p.plate} data-hot="" role="alert">
              <p>
                <b>Local Operation Error:</b> {opError}
              </p>
            </div>
          )}
          <div className={s.opsGrid}>
            <div className={s.panelCard}>
              <div className={s.opHead}>
                <h3>System Doctor</h3>
                <button type="button" className={s.opBtn} disabled={doctorBusy} onClick={handleRunDoctor}>
                  {doctorBusy ? "Running..." : "Run Doctor"}
                </button>
              </div>
              {doctorRes ? (
                <div className={s.opBody}>
                  <span className={p.badge} data-tone={doctorRes.ok ? "local" : "kev"}>
                    {doctorRes.ok ? "ALL CHECKS PASSED" : "ISSUES DETECTED"} ({doctorRes.checks.length})
                  </span>
                  <ul className={s.checkList} tabIndex={0} aria-label="System doctor check results">
                    {doctorRes.checks.map((c) => (
                      <li key={c.name}>
                        <strong
                          style={{
                            color: c.ok ? "var(--local)" : c.severity === "warn" ? "var(--amber)" : "var(--kev)",
                          }}
                        >
                          {c.ok ? "PASS" : c.severity === "warn" ? "WARN" : "FAIL"}
                        </strong>{" "}
                        <code>{c.name}</code>: {c.detail || "ok"}
                        {c.rawDetail !== undefined && (
                          <details className={s.jsonFold}>
                            <summary>JSON</summary>
                            <pre>{JSON.stringify(c.rawDetail, null, 2)}</pre>
                          </details>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className={s.opHint}>Verify libasmie, tokenizer, ONNX embedder, SQLite WAL, and 6x FTS5 offline.</p>
              )}
            </div>

            <div className={s.panelCard}>
              <div className={s.opHead}>
                <h3>Portable Pack Verification</h3>
                <button type="button" className={s.opBtn} disabled={packBusy} onClick={handleVerifyPack}>
                  {packBusy ? "Verifying..." : "Verify Pack"}
                </button>
              </div>
              {packRes ? (
                <div className={s.opBody}>
                  <span className={p.badge} data-tone={packRes.ok ? "local" : "kev"}>
                    {packRes.ok ? "PACK SHA-256 VERIFIED" : "PACK CHECK FAILED"}
                  </span>
                  {packRes.pack_dir && <p className={s.opHint}>Dir: <code>{packRes.pack_dir}</code></p>}
                  {packRes.files_checked != null && (
                    <p className={s.opHint}>Files verified: {num(packRes.files_checked)}</p>
                  )}
                  {packRes.errors.length > 0 && (
                    <ul className={s.checkList} tabIndex={0} aria-label="Portable pack verification errors">
                      {packRes.errors.map((e, idx) => (
                        <li key={idx} style={{ color: "var(--kev)" }}>{e}</li>
                      ))}
                    </ul>
                  )}
                </div>
              ) : (
                <p className={s.opHint}>Validate SHA-256 manifest, SQLite indexes, 6x FTS5, and ARAG v1 vector binary.</p>
              )}
            </div>

            <div className={s.panelCard}>
              <div className={s.opHead}>
                <h3>Installed Models &amp; Sandbox</h3>
                <div className={s.opBtnRow}>
                  <button
                    type="button"
                    className={s.opBtn}
                    disabled={modelsBusy || modelsVerifying}
                    onClick={() => handleInspectModels(false)}
                  >
                    {modelsBusy ? "Inspecting..." : "Inspect Models"}
                  </button>
                  <button
                    type="button"
                    className={s.opBtnGhost}
                    disabled={modelsBusy || modelsVerifying}
                    onClick={() => handleInspectModels(true)}
                  >
                    {modelsVerifying ? "Hashing..." : "Verify SHA-256"}
                  </button>
                </div>
              </div>
              {modelsRes ? (
                <div className={s.opBody}>
                  {modelsRes.verification && (
                    <span className={p.badge} data-tone={modelsRes.verification.ok ? "local" : "kev"}>
                      {modelsRes.verification.ok
                        ? `SHA-256 VERIFIED (${num(modelsRes.verification.checked)} checked)`
                        : `SHA-256 MISMATCH (${num(modelsRes.verification.failed)} failed)`}
                    </span>
                  )}
                  <ul className={s.checkList} tabIndex={0} aria-label="Installed model status">
                    {modelsRes.models.map((m) => (
                      <li key={m.id}>
                        <strong
                          style={{
                            color:
                              m.sha256_match === false
                                ? "var(--kev)"
                                : m.exists
                                  ? "var(--local)"
                                  : "var(--dim)",
                          }}
                        >
                          {m.sha256_match === true
                            ? "SHA256 OK"
                            : m.sha256_match === false
                              ? "MISMATCH"
                              : m.exists
                                ? "OK"
                                : "ABSENT"}
                        </strong>{" "}
                        <code>{m.id}</code> ({m.kind}
                        {m.size_mb != null ? ` · ${m.size_mb.toFixed(1)} MiB` : ""}
                        {m.sha256_prefix ? ` · ${m.sha256_prefix}` : ""})
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p className={s.opHint}>Inspect local GGUF, tokenizer, ONNX Int8 embedder, and active sandbox layers.</p>
              )}
            </div>

            <div className={s.panelCard}>
              <div className={s.opHead}>
                <h3>HMAC Receipt Chain</h3>
                <div className={s.opBtnRow}>
                  <button type="button" className={s.opBtn} disabled={verifyRcptBusy} onClick={handleVerifyReceipts}>
                    {verifyRcptBusy ? "Verifying..." : "Verify Chain"}
                  </button>
                  {!rotateConfirm ? (
                    <button
                      type="button"
                      className={s.opBtnGhost}
                      disabled={readonly || rotateBusy}
                      title={readonly ? "Disabled in --readonly mode" : "Rotate local HMAC-SHA256 receipt signing key"}
                      onClick={() => setRotateConfirm(true)}
                    >
                      Rotate Key
                    </button>
                  ) : (
                    <>
                      <button
                        type="button"
                        className={s.opBtnDanger}
                        disabled={rotateBusy}
                        onClick={handleRotateReceiptKey}
                      >
                        {rotateBusy ? "Rotating..." : "Confirm Rotate"}
                      </button>
                      <button
                        type="button"
                        className={s.opBtnGhost}
                        onClick={() => setRotateConfirm(false)}
                      >
                        Cancel
                      </button>
                    </>
                  )}
                </div>
              </div>
              {rotateRes && (
                <div className={s.opBody} style={{ marginBottom: 6 }}>
                  <span className={p.badge} data-tone="local">
                    KEY ROTATED{rotateRes.key_id ? ` -> ${rotateRes.key_id}` : ""}
                  </span>
                </div>
              )}
              {verifyRcptRes ? (
                <div className={s.opBody}>
                  <span className={p.badge} data-tone={verifyRcptRes.ok ? "local" : "kev"}>
                    {verifyRcptRes.ok
                      ? `CHAIN VERIFIED (${num(verifyRcptRes.checked)} receipts)`
                      : `TAMPER ALERT (${verifyRcptRes.broken_ids.length} broken)`}
                  </span>
                  {verifyRcptRes.key_ids && verifyRcptRes.key_ids.length > 0 && (
                    <p className={s.opHint}>Key IDs: <code>{verifyRcptRes.key_ids.join(", ")}</code></p>
                  )}
                </div>
              ) : (
                <p className={s.opHint}>Cryptographically verify every local HMAC-SHA256 tool execution receipt.</p>
              )}
            </div>
          </div>

          {/* 2. HackerOne 15,316 Corpus Sync Progress */}
          <h2>HackerOne 15,316 Corpus Sync Progress</h2>
          <div className={s.progBox}>
            <div className={s.progHead}>
              <strong>
                {num(completedReports)} / {num(totalReports)} reports processed ({pct(syncRatio, 1)})
              </strong>
              <span className={p.badge} data-tone={ingest?.reports.pending_detail ? "amber" : "local"}>
                {ingest?.reports.pending_detail
                  ? `${num(ingest.reports.pending_detail)} pending backfill`
                  : totalReports > 0
                    ? "100% Backfill Complete ✓"
                    : "Awaiting Seed"}
              </span>
            </div>
            <Meter value={syncRatio} tone={ingest?.reports.pending_detail ? "signal" : "local"} />

            <div className={p.facts} style={{ margin: "18px 0 0", borderBottom: 0, paddingBottom: 0 }}>
              <div>
                <b data-local="">{num(ingest?.reports.with_body)}</b>
                <span>Full Body</span>
              </div>
              <div>
                <b>{num(ingest?.reports.with_summary)}</b>
                <span>With Summary</span>
              </div>
              <div>
                <b>{num(ingest?.reports.not_found_404_410)}</b>
                <span>Terminal 404/410</span>
              </div>
              <div>
                <b>{num(ingest?.reports.with_cvss)}</b>
                <span>CVSS Extracted</span>
              </div>
              <div>
                <b>{num(ingest?.reports.with_raw_json_gz)}</b>
                <span>raw_json_gz</span>
              </div>
              <div>
                <b>{num(ingest?.sections.total)}</b>
                <span>
                  Sections ({num(ingest?.sections.body)}b / {num(ingest?.sections.summary)}s)
                </span>
              </div>
              <div>
                <b>{num(ingest?.techniques)}</b>
                <span>
                  Knowledge &amp; Payloads
                  {ingest?.techniques_by_source.length
                    ? ` (${ingest.techniques_by_source.length} src)`
                    : ""}
                </span>
              </div>
              <div>
                <b data-hot="">{num(ingest?.cves.kev)}</b>
                <span>CISA KEV / {num(ingest?.cves.cve_map)} map</span>
              </div>
              <div>
                <b data-local="">{num(ingest?.custom_docs)}</b>
                <span>Custom Notes</span>
              </div>
            </div>
          </div>

          {/* 2b. Lateral Complementary Infosec Knowledge Sources */}
          {ingest && ingest.techniques_by_source.length > 0 && (
            <>
              <h2 data-local="">Lateral Infosec Knowledge Sources ({ingest.techniques_by_source.length})</h2>
              <div className={s.panelCard}>
                <Bars
                  rows={ingest.techniques_by_source.map((src) => ({
                    name: src.topics > 0 ? `${src.source} (${num(src.topics)} topics)` : src.source,
                    count: src.entries,
                    href: `/payloads?source=${encodeURIComponent(src.source)}`,
                  }))}
                />
              </div>
            </>
          )}

          {/* 3. Int8 Vector Embedding Coverage */}
          <h2 data-local="">Symmetric Int8 Embedding Coverage</h2>
          <div className={s.panelCard}>
            <div className={s.covGrid}>
              {embCov.map((row) => {
                const ratio = row.total > 0 ? Math.min(1, row.done / row.total) : 0;
                return (
                  <div key={row.label} className={s.covRow}>
                    <span>{row.label}</span>
                    <Meter value={ratio} tone={ratio >= 0.99 ? "local" : ratio > 0 ? "signal" : "ink"} />
                    <span style={{ textAlign: "right" }}>
                      {num(row.done)} / {num(row.total)}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>

          {/* 4. 5-Track Trainsets & 360° Portable Packs */}
          <h2>5-Track Trainset &amp; 360° Portable Knowledge Packs</h2>
          <div className={s.grid2}>
            <div className={s.panelCard}>
              <h3>Latest 5-Track ML Trainset Builds</h3>
              {!ingest?.trainset_builds.length ? (
                <p style={{ color: "var(--dim)", fontSize: "0.84rem", margin: 0 }}>
                  No trainset builds recorded yet. Run{" "}
                  <code>python3.12 scripts/boresight_pipeline.py trainset</code>.
                </p>
              ) : (
                ingest.trainset_builds.slice(0, 3).map((tb) => (
                  <div
                    key={tb.build_id}
                    style={{
                      paddingTop: 10,
                      marginTop: 10,
                      borderTop: "1px solid var(--line)",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong className="mono" style={{ fontSize: "0.82rem" }}>
                        {tb.build_id}
                      </strong>
                      <span className={p.badge} data-tone="local">
                        seed={tb.seed}
                      </span>
                    </div>
                    <p style={{ fontSize: "0.75rem", color: "var(--dim)", margin: "4px 0 6px" }}>
                      manifest sha256: <code>{shortHash(tb.manifest_sha256, 10, 6)}</code>
                    </p>
                    <pre
                      style={{
                        margin: 0,
                        padding: 8,
                        background: "var(--bg)",
                        fontSize: "0.72rem",
                        overflowX: "auto",
                      }}
                    >
                      {JSON.stringify(tb.counts, null, 2)}
                    </pre>
                  </div>
                ))
              )}
            </div>

            <div className={s.panelCard}>
              <h3>Latest 360° Portable Packs</h3>
              {!ingest?.portable_packs.length ? (
                <p style={{ color: "var(--dim)", fontSize: "0.84rem", margin: 0 }}>
                  No portable packs exported yet. Run{" "}
                  <code>python3.12 scripts/boresight_pipeline.py pack</code>.
                </p>
              ) : (
                ingest.portable_packs.slice(0, 3).map((pk) => (
                  <div
                    key={pk.pack_id}
                    style={{
                      paddingTop: 10,
                      marginTop: 10,
                      borderTop: "1px solid var(--line)",
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
                      <strong className="mono" style={{ fontSize: "0.82rem" }}>
                        {pk.pack_id}
                      </strong>
                      <span className={p.badge} data-tone="local">
                        v{pk.format_version}
                      </span>
                    </div>
                    <dl className={s.kv} style={{ marginTop: 8, fontSize: "0.75rem" }}>
                      <dt>Output Dir</dt>
                      <dd>{pk.output_dir}</dd>
                      <dt>DB SHA-256</dt>
                      <dd>{shortHash(pk.db_sha256, 10, 6)}</dd>
                      <dt>Manifest SHA-256</dt>
                      <dd>{shortHash(pk.manifest_sha256, 10, 6)}</dd>
                    </dl>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* 5. Recent Ingestion Runs Ledger */}
          {ingest && ingest.fetch_runs.length > 0 && (
            <>
              <h2>Ingestion &amp; Pipeline Ledger (fetch_runs)</h2>
              <div className={s.tableWrap}>
                <table className={s.table}>
                  <thead>
                    <tr>
                      <th>Source</th>
                      <th>Status</th>
                      <th>Succeeded</th>
                      <th>404/410</th>
                      <th>Failed</th>
                      <th>Started</th>
                      <th>Notes</th>
                    </tr>
                  </thead>
                  <tbody>
                    {ingest.fetch_runs.slice(0, 14).map((fr) => (
                      <tr key={fr.id}>
                        <td style={{ color: "var(--ink)" }}>{fr.source}</td>
                        <td>
                          <span
                            className={p.badge}
                            data-tone={
                              fr.status === "completed"
                                ? "local"
                                : fr.status === "running"
                                  ? "signal"
                                  : "amber"
                            }
                          >
                            {fr.status}
                          </span>
                        </td>
                        <td>{num(fr.items_succeeded)}</td>
                        <td>{num(fr.items_not_found)}</td>
                        <td>{num(fr.items_failed)}</td>
                        <td>{fr.started_at?.replace("T", " ").slice(0, 19)}</td>
                        <td className={s.wrap}>{fr.error_summary || "-"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </>
          )}

          {/* 6. Cryptographic HMAC-SHA256 Tool Receipt Audit Log */}
          <h2 data-local="">
            Cryptographic Receipt Audit Log (HMAC-SHA256)
            {chainValid !== undefined && (
              <span
                className={p.badge}
                data-tone={chainValid ? "local" : "kev"}
                style={{ marginLeft: 8 }}
              >
                {chainValid ? "Hash Chain Verified ✓" : "Chain Tamper Warning"}
              </span>
            )}
          </h2>
          {receipts.length === 0 ? (
            <div className={p.emptyState}>
              No tool receipts logged yet. Execute a query in <Link to="/analyst">Analyst</Link>,{" "}
              <Link to="/triage">Triage</Link>, or Hybrid Search to emit verifiable HMAC-SHA256
              receipts.
            </div>
          ) : (
            <div className={s.tableWrap}>
              <table className={s.table}>
                <thead>
                  <tr>
                    <th>Receipt</th>
                    <th>Caller</th>
                    <th>Tool</th>
                    <th>Duration</th>
                    <th>Summary</th>
                    <th>Timestamp</th>
                  </tr>
                </thead>
                <tbody>
                  {receipts.map((rc) => (
                    <tr key={rc.receipt_id}>
                      <td>
                        <ReceiptChip receipt={rc} />
                      </td>
                      <td>{rc.caller || "-"}</td>
                      <td style={{ color: "var(--signal)" }}>{rc.tool_name}</td>
                      <td>{typeof rc.duration_ms === "number" ? `${rc.duration_ms}ms` : "-"}</td>
                      <td className={s.wrap}>{rc.result_summary || "-"}</td>
                      <td>{rc.created_at?.replace("T", " ").slice(0, 19) || "-"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </Sheet>
  );
}
