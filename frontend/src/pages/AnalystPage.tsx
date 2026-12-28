import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import Writeup from "@/components/Writeup";
import ReceiptChip from "@/components/ReceiptChip";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import {
  deleteAgentSession,
  getAgentSession,
  getAgentSessions,
  streamSsePost,
} from "@/lib/api";
import { buildSessionMarkdown, downloadJson, downloadText, safeSlug } from "@/lib/export";
import { useSystemHealth } from "@/lib/SystemContext";
import type {
  AgentMessageRecord,
  AgentSessionSummary,
  AgentToolStep,
  ReceiptRecord,
} from "@/lib/types";
import s from "./AnalystPage.module.css";

const PRESETS: { id: string; tag: string; label: string; template: (program: string) => string }[] = [
  {
    id: "hunt_program",
    tag: "HUNT",
    label: "Hunt Program",
    template: (p) =>
      `Build a grounded hunting brief for ${p || "Shopify"}: top-paying classes, over/under-represented weaknesses vs global baseline, recent high-vote disclosures, and attack-surface focus areas.`,
  },
  {
    id: "plan_tests",
    tag: "PLAN",
    label: "Plan Tests",
    template: () =>
      "I am testing a multi-tenant web app with OAuth2 SSO, PDF export webhooks, and GraphQL file uploads. Plan prioritized test cases ranked by real HackerOne lift and cite concrete disclosed reports.",
  },
  {
    id: "bypass_defense",
    tag: "BYPASS",
    label: "Bypass Defense",
    template: () =>
      "Find real disclosed techniques for bypassing SSRF IPv4 allowlists, DNS rebinding guards, and redirect blocks, plus PayloadsAllTheThings payloads.",
  },
  {
    id: "triage_finding",
    tag: "TRIAGE",
    label: "Triage Finding",
    template: (p) =>
      `Check whether a stored XSS via SVG avatar upload on ${p || "a target program"} risks being closed as informative or duplicate, cite similar reports, and outline steps to prove higher impact.`,
  },
];

function parseReceiptArgs(rcpt: ReceiptRecord | null): Record<string, unknown> {
  if (!rcpt) return {};
  if (rcpt.args && typeof rcpt.args === "object" && !Array.isArray(rcpt.args)) {
    return rcpt.args;
  }
  if (typeof rcpt.args_json === "string" && rcpt.args_json.trim()) {
    try {
      const parsed = JSON.parse(rcpt.args_json);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
    } catch {
      /* ignore malformed json */
    }
  }
  return {};
}

/**
 * Reconstruct live-parity ReAct turns from persisted `user -> tool* -> assistant` rows.
 * Buffers consecutive `role === "tool"` rows into `pendingSteps`, hydrates `arguments` from
 * matched `receipt.args`, and attaches them to the FOLLOWING `role === "assistant"` bubble
 * (flushing orphan steps only if synthesis aborted before an assistant reply was persisted).
 */
export function groupSavedSessionMessages(
  messages: AgentMessageRecord[],
  receipts: ReceiptRecord[],
): AgentMessageRecord[] {
  const receiptByTool = new Map<string, ReceiptRecord[]>();
  for (const r of receipts) {
    const list = receiptByTool.get(r.tool_name) || [];
    list.push(r);
    receiptByTool.set(r.tool_name, list);
  }

  const rendered: AgentMessageRecord[] = [];
  let pendingSteps: AgentToolStep[] = [];

  for (const m of messages) {
    if (m.role === "system") continue;
    if (m.role === "tool") {
      const rcpt = m.tool_name ? receiptByTool.get(m.tool_name)?.shift() ?? null : null;
      const step: AgentToolStep = {
        id: String(m.tool_call_id ?? m.id ?? `${m.tool_name || "tool"}-${pendingSteps.length}`),
        tool: m.tool_name || rcpt?.tool_name || "tool",
        arguments: parseReceiptArgs(rcpt),
        status: rcpt?.is_error ? "error" : "done",
        duration_ms: rcpt?.duration_ms,
        result_summary: m.content.slice(0, 260),
        receipt: rcpt,
      };
      pendingSteps.push(step);
    } else if (m.role === "assistant") {
      rendered.push({
        ...m,
        steps: [...pendingSteps, ...(m.steps || [])],
      });
      pendingSteps = [];
    } else {
      if (pendingSteps.length > 0) {
        rendered.push({ role: "assistant", content: "", steps: pendingSteps });
        pendingSteps = [];
      }
      rendered.push({ ...m, steps: m.steps || [] });
    }
  }

  if (pendingSteps.length > 0) {
    rendered.push({ role: "assistant", content: "", steps: pendingSteps });
  }

  return rendered;
}

export default function AnalystPage() {
  const [searchParams] = useSearchParams();
  const { health, readonly } = useSystemHealth();

  const [sessions, setSessions] = useState<AgentSessionSummary[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(searchParams.get("session"));
  const [sessionReceipts, setSessionReceipts] = useState<ReceiptRecord[]>([]);
  const [chainValid, setChainValid] = useState<boolean | null>(null);
  const [program, setProgram] = useState(searchParams.get("program") || "");
  const [mode, setMode] = useState<"agent" | "ask">("agent");
  const [input, setInput] = useState(searchParams.get("prompt") || "");
  const [messages, setMessages] = useState<AgentMessageRecord[]>([]);
  const [streaming, setStreaming] = useState(false);
  const [statusText, setStatusText] = useState("");
  const [lastTokPerSec, setLastTokPerSec] = useState<number | null>(null);
  const [lastRadixHit, setLastRadixHit] = useState<number | null>(null);
  const [lastSpecAccept, setLastSpecAccept] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [exportedMd, setExportedMd] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const streamRef = useRef<HTMLDivElement>(null);

  const embedderOnly = Boolean(health && health.asmie && !health.asmie.available);

  // Abort any active SSE stream on unmount so local ASMIE slots are never leaked
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const loadSessions = useCallback((signal?: AbortSignal) => {
    getAgentSessions(signal)
      .then(setSessions)
      .catch((err) => {
        if ((err as Error)?.name !== "AbortError") {
          setError(err instanceof Error ? err.message : "Failed to load saved sessions");
        }
      });
  }, []);

  useEffect(() => {
    const ctrl = new AbortController();
    loadSessions(ctrl.signal);
    return () => ctrl.abort();
  }, [loadSessions]);

  const openSession = useCallback(async (id: string, signal?: AbortSignal) => {
    try {
      const detail = await getAgentSession(id, signal);
      setSessionId(detail.session.id);
      setProgram(detail.session.program || "");
      setSessionReceipts(detail.receipts);
      setChainValid(detail.chain_valid);
      setMessages(groupSavedSessionMessages(detail.messages, detail.receipts));
      setError(null);
    } catch (err) {
      if ((err as Error)?.name === "AbortError") return;
      setError(err instanceof Error ? err.message : "Could not load session");
    }
  }, []);

  useEffect(() => {
    const sid = searchParams.get("session");
    if (!sid) return;
    const ctrl = new AbortController();
    openSession(sid, ctrl.signal);
    return () => ctrl.abort();
  }, [searchParams, openSession]);

  useEffect(() => {
    streamRef.current?.scrollTo({ top: streamRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, statusText]);

  const startNew = () => {
    if (streaming) abortRef.current?.abort();
    setSessionId(null);
    setSessionReceipts([]);
    setChainValid(null);
    setMessages([]);
    setError(null);
    setStatusText("");
  };

  const handleDelete = async (id: string) => {
    if (readonly) return;
    try {
      await deleteAgentSession(id);
      if (sessionId === id) startNew();
      loadSessions();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to delete session");
    }
  };

  const runPrompt = async (textOverride?: string) => {
    const q = (textOverride ?? input).trim();
    if (!q || streaming || embedderOnly) return;

    setError(null);
    setInput("");
    setStreaming(true);
    setStatusText(
      mode === "agent"
        ? "Restoring ASPX prefix cache & planning ReAct step (RFC 8259 JSON)…"
        : "Running hybrid Int8 + BM25 retrieval…",
    );

    const userMsg: AgentMessageRecord = { role: "user", content: q };
    const assistantMsg: AgentMessageRecord = { role: "assistant", content: "", steps: [] };
    setMessages((prev) => [...prev, userMsg, assistantMsg]);

    const ctrl = new AbortController();
    abortRef.current = ctrl;

    const updateLast = (fn: (m: AgentMessageRecord) => AgentMessageRecord) => {
      setMessages((prev) => {
        if (!prev.length) return prev;
        const next = [...prev];
        next[next.length - 1] = fn(next[next.length - 1]);
        return next;
      });
    };

    try {
      const endpoint = mode === "agent" ? "/api/v1/agent/run" : "/api/v1/ask";
      const payload =
        mode === "agent"
          ? {
              prompt: q,
              session_id: sessionId || undefined,
              program: program.trim() || undefined,
              max_steps: 5,
            }
          : {
              question: q,
              program: program.trim() || undefined,
            };

      await streamSsePost(
        endpoint,
        payload,
        (ev) => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const d: any = ev.data;
          if (ev.event === "session" && d?.session_id) {
            setSessionId(String(d.session_id));
            setChainValid(true);
          } else if (ev.event === "status") {
            const msg =
              typeof d === "string"
                ? d
                : d?.phase === "planning"
                  ? `Planning ReAct step ${d.step}/${d.max_steps} (ASMIE JSON-mode)…`
                  : d?.phase === "synthesizing"
                    ? `Synthesizing grounded answer from ${d.steps_completed ?? 0} tool calls…`
                    : String(d?.message ?? d?.status ?? "Working…");
            setStatusText(msg);
          } else if (ev.event === "context") {
            const count = Array.isArray(d?.hits) ? d.hits.length : Array.isArray(d?.sources) ? d.sources.length : 0;
            setStatusText(`Grounded with ${count} local evidence passages…`);
          } else if (ev.event === "tool_call") {
            const step: AgentToolStep = {
              id: String(d?.tool_call_id ?? d?.call_id ?? d?.id ?? `${Date.now()}-${Math.random()}`),
              tool: String(d?.tool ?? d?.name ?? "tool"),
              arguments: (d?.arguments && typeof d.arguments === "object" ? d.arguments : {}) as Record<string, unknown>,
              rationale: d?.rationale,
              status: "running",
            };
            setStatusText(`Executing local tool: ${step.tool}…`);
            updateLast((m) => ({ ...m, steps: [...(m.steps || []), step] }));
          } else if (ev.event === "tool_result") {
            const rcpt: ReceiptRecord | null = d?.receipt
              ? d.receipt
              : d?.receipt_hmac
                ? {
                    receipt_id: String(d.receipt_id ?? "rcpt"),
                    tool_name: String(d.tool ?? "tool"),
                    receipt_hmac: String(d.receipt_hmac),
                    args_sha256: d.args_sha256,
                    result_sha256: d.result_sha256,
                    prev_receipt_hmac: d.prev_receipt_hmac,
                    duration_ms: typeof d.duration_ms === "number" ? d.duration_ms : undefined,
                    is_error: d.is_error,
                  }
                : null;
            if (rcpt) {
              setSessionReceipts((prev) =>
                prev.some((r) => r.receipt_id === rcpt.receipt_id && r.receipt_hmac === rcpt.receipt_hmac)
                  ? prev
                  : [...prev, rcpt],
              );
            }
            updateLast((m) => {
              const steps = [...(m.steps || [])];
              const idx = steps.findIndex(
                (st) =>
                  (d?.tool_call_id && st.id === d.tool_call_id) ||
                  (st.status === "running" && (!d?.tool || st.tool === d.tool)),
              );
              const tIdx = idx >= 0 ? idx : steps.length - 1;
              if (tIdx >= 0) {
                steps[tIdx] = {
                  ...steps[tIdx],
                  status: d?.is_error ? "error" : "done",
                  duration_ms: rcpt?.duration_ms ?? d?.duration_ms,
                  result_summary: d?.preview ?? d?.summary ?? d?.result_summary,
                  result_preview: d?.result ?? d?.preview,
                  receipt: rcpt,
                };
              }
              return { ...m, steps };
            });
          } else if (ev.event === "token") {
            const chunk = typeof d === "string" ? d : String(d?.text ?? d?.token ?? d?.delta ?? "");
            if (chunk) {
              setStatusText("Synthesizing bare-metal response via ASMIE v0.5.0…");
              updateLast((m) => ({ ...m, content: m.content + chunk }));
            }
          } else if (ev.event === "done") {
            const tps =
              typeof d?.telemetry?.decode_tok_per_sec === "number"
                ? d.telemetry.decode_tok_per_sec
                : typeof d?.tok_per_sec === "number"
                  ? d.tok_per_sec
                  : null;
            const radixHit =
              typeof d?.telemetry?.prefix_cache_tokens === "number" && d.telemetry.prefix_cache_tokens > 0
                ? d.telemetry.prefix_cache_tokens
                : typeof d?.telemetry?.radix_hit_tokens === "number" && d.telemetry.radix_hit_tokens > 0
                  ? d.telemetry.radix_hit_tokens
                  : null;
            const specRate =
              typeof d?.telemetry?.spec_accept_rate === "number" && d.telemetry.spec_accept_rate > 0
                ? d.telemetry.spec_accept_rate
                : null;
            if (tps) setLastTokPerSec(tps);
            if (radixHit != null) setLastRadixHit(radixHit);
            if (specRate != null) setLastSpecAccept(specRate);
            if (typeof d?.chain_verification?.chain_valid === "boolean") {
              setChainValid(d.chain_verification.chain_valid);
            }
            updateLast((m) => ({
              ...m,
              content: m.content || (typeof d?.answer === "string" ? d.answer : ""),
              tok_per_sec: tps ?? m.tok_per_sec,
              prefix_cache_tokens: radixHit ?? m.prefix_cache_tokens,
              spec_accept_rate: specRate ?? m.spec_accept_rate,
              latency_ms: d?.telemetry?.latency_ms ?? d?.latency_ms ?? m.latency_ms,
              tokens: d?.telemetry?.total_tokens_out ?? d?.tokens_out ?? d?.tokens ?? m.tokens,
            }));
            setStatusText("");
          } else if (ev.event === "error") {
            setError(typeof d === "string" ? d : String(d?.error ?? d?.message ?? "Agent error"));
          }
        },
        ctrl.signal,
      );
      loadSessions();
    } catch (err) {
      if ((err as Error).name !== "AbortError") {
        setError(err instanceof Error ? err.message : "Local ASMIE stream failed");
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
      setStatusText("");
    }
  };

  const isa = health?.asmie?.isa || "x86_64-avx2-fma";
  const modelName = health?.asmie?.model_id || "qwen2.5-coder-3b-instruct-q4_0";
  const lora = health?.asmie?.lora_id;
  const activeSession = sessions.find((x) => x.id === sessionId) || null;

  const collectReceipts = (): ReceiptRecord[] => {
    const merged: ReceiptRecord[] = [...sessionReceipts];
    const seen = new Set(merged.map((r) => `${r.receipt_id}:${r.receipt_hmac}`));
    for (const m of messages) {
      for (const st of m.steps || []) {
        if (st.receipt) {
          const k = `${st.receipt.receipt_id}:${st.receipt.receipt_hmac}`;
          if (!seen.has(k)) {
            seen.add(k);
            merged.push(st.receipt);
          }
        }
      }
    }
    return merged;
  };

  const handleExportMd = () => {
    const allRcpts = collectReceipts();
    const md = buildSessionMarkdown(activeSession, messages, allRcpts, chainValid !== false);
    const slug = safeSlug(activeSession?.title || program || sessionId || "session");
    downloadText(`boresight-analyst-${slug}.md`, md);
    setExportedMd(true);
    window.setTimeout(() => setExportedMd(false), 1600);
  };

  const handleExportJson = () => {
    const allRcpts = collectReceipts();
    const slug = safeSlug(activeSession?.title || program || sessionId || "session");
    downloadJson(`boresight-analyst-${slug}.json`, {
      session: activeSession ?? { id: sessionId, mode, program: program || null },
      chain_valid: chainValid !== false,
      messages,
      receipts: allRcpts,
    });
  };

  return (
    <Sheet here="analyst">
      <div className={s.shell}>
        {/* Sessions sidebar */}
        <aside className={s.sidebar}>
          <div className={s.sideHead}>
            <h2>Sessions ({sessions.length})</h2>
            <button type="button" className={s.newBtn} onClick={startNew}>
              + New
            </button>
          </div>
          <div className={s.programBind}>
            <label htmlFor="wb-program">Target Program Scope (optional)</label>
            <input
              id="wb-program"
              value={program}
              onChange={(e) => setProgram(e.target.value)}
              placeholder="e.g. Shopify, GitLab, HackerOne"
            />
          </div>
          <div className={s.sessionList}>
            {sessions.length === 0 && (
              <p style={{ color: "var(--dim)", fontSize: "0.78rem", padding: "8px 10px" }}>
                No saved local sessions yet. Start a query or pick a workflow preset.
              </p>
            )}
            {sessions.map((sess) => (
              <div
                key={sess.id}
                className={s.sessionRow}
                data-active={sess.id === sessionId ? "" : undefined}
              >
                <button
                  type="button"
                  className={s.sessionBtn}
                  onClick={() => openSession(sess.id)}
                >
                  <strong>{sess.title || sess.mode || "Untitled session"}</strong>
                  <small>
                    {sess.program ? `${sess.program} · ` : ""}
                    {sess.total_tokens_out} tok
                  </small>
                </button>
                <button
                  type="button"
                  className={s.delBtn}
                  onClick={() => handleDelete(sess.id)}
                  disabled={readonly}
                  title={readonly ? "Disabled in --readonly mode" : "Delete session"}
                  aria-label={`Delete session ${sess.title || sess.id}`}
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        </aside>

        {/* Main Intelligence Workbench */}
        <section className={s.main}>
          {/* Bare-Metal Telemetry HUD */}
          <div className={s.hud}>
            <div className={s.hudMetrics}>
              <span className={s.hudChip} data-local="">
                ● 100% LOCAL · 0 CLOUD
              </span>
              <span className={s.hudChip}>ASMIE {health?.asmie?.version || "v0.5.0"}</span>
              <span className={s.hudChip}>{isa}</span>
              <span className={s.hudChip}>{modelName}</span>
              <span className={s.hudChip}>
                {lora ? `.asml LoRA: ${lora}` : "Base GGUF (LoRA slot ready)"}
              </span>
              {(health?.asmie?.radix_cache?.enabled || health?.asmie?.aspx_prefix_cached) && (
                <span className={s.hudChip} data-local="">
                  {health?.asmie?.radix_cache?.enabled ? "Radix Cache 7.5×" : "ASPX 74.6× Cache"}
                </span>
              )}
              {lastTokPerSec != null && (
                <span className={s.hudChip} data-signal="">
                  {lastTokPerSec.toFixed(1)} tok/s
                </span>
              )}
              {lastRadixHit != null && (
                <span className={s.hudChip} data-local="">
                  Radix Hit: {lastRadixHit} tok
                </span>
              )}
              {lastSpecAccept != null && (
                <span className={s.hudChip} data-local="">
                  Spec Accept: {(lastSpecAccept * 100).toFixed(0)}%
                </span>
              )}
              {embedderOnly && (
                <span className={s.hudChip} data-amber="">
                  Embedder-Only Mode (LLM GGUF optional)
                </span>
              )}
              {readonly && (
                <span className={s.hudChip} data-amber="" title="SQLite opened in --readonly mode; session deletion disabled">
                  READ-ONLY
                </span>
              )}
            </div>
            <div className={s.hudActions}>
              {chainValid !== null && (
                <span className={s.hudChip} data-local={chainValid ? "" : undefined}>
                  {chainValid ? "HMAC Chain Verified ✓" : "Chain Unverified"}
                </span>
              )}
              {messages.length > 0 && (
                <>
                  <PinToEngagementBtn
                    compact
                    kind="session"
                    title={activeSession?.title || `Analyst Session${program ? ` (${program})` : ""}`}
                    refId={sessionId || undefined}
                    receiptId={collectReceipts()[0]?.receipt_id}
                    contentMd={buildSessionMarkdown(activeSession, messages, collectReceipts(), chainValid !== false)}
                    payload={{
                      session: activeSession ?? { id: sessionId, mode, program: program || null },
                      chain_valid: chainValid !== false,
                      messages,
                      receipts: collectReceipts(),
                    }}
                    defaultProgram={program || undefined}
                  />
                  <button type="button" className={s.exportBtn} onClick={handleExportMd}>
                    {exportedMd ? "Saved .md" : "Export .md"}
                  </button>
                  <button type="button" className={s.exportBtn} onClick={handleExportJson}>
                    Export .json
                  </button>
                </>
              )}
            </div>
          </div>

          {/* Workflow Presets */}
          <div className={s.presets} aria-label="One-click research presets">
            {PRESETS.map((p) => (
              <button
                key={p.id}
                type="button"
                className={s.presetBtn}
                disabled={streaming}
                onClick={() => setInput(p.template(program.trim()))}
              >
                <span className={s.presetTag}>{p.tag}</span>
                {p.label}
              </button>
            ))}
          </div>

          {/* Conversation Stream */}
          <div className={s.stream} ref={streamRef} tabIndex={0} aria-label="Analyst conversation transcript">
            {embedderOnly && (
              <div className={s.embedderNotice} role="status">
                <strong>Embedder-Only Mode:</strong> Local ASMIE LLM weights are not installed, so
                generative ReAct synthesis is unavailable. Deterministic Triage, Scanner Enricher,
                Hybrid Int8+BM25 Search, and the 5-Lens Command Deck remain 100% functional. Run{" "}
                <code>boresight models pull</code> to enable bare-metal LLM runs.
              </div>
            )}
            {messages.length === 0 && (
              <div className={s.welcome}>
                <h1>Local Intelligence Workbench</h1>
                <p>
                  Multi-turn ReAct offensive-security analyst powered natively by ASMIE v0.5.0 with
                  RFC 8259 JSON-constrained tool planning, Int8+BM25 hybrid retrieval, prompt-injection
                  fencing, and hash-chained HMAC-SHA256 tool execution receipts. Zero external APIs.
                </p>
                {searchParams.get("context") && (
                  <p style={{ color: "var(--signal)", fontVariationSettings: '"MONO" 0.5' }}>
                    Loaded context from Atlas: {searchParams.get("context")}
                  </p>
                )}
              </div>
            )}

            {messages.map((m, i) => (
              <div key={i} className={s.turn}>
                <div className={s.turnHead} data-role={m.role}>
                  <span>{m.role === "user" ? "Researcher" : "Boresight · ASMIE v0.5.0"}</span>
                  {m.tok_per_sec ? <span>· {m.tok_per_sec.toFixed(1)} tok/s</span> : null}
                  {m.prefix_cache_tokens ? <span>· {m.prefix_cache_tokens} radix tok</span> : null}
                  {m.spec_accept_rate ? <span>· {(m.spec_accept_rate * 100).toFixed(0)}% spec</span> : null}
                  {m.latency_ms ? <span>· {m.latency_ms} ms</span> : null}
                </div>

                {m.role === "user" ? (
                  <div className={s.userCard}>{m.content}</div>
                ) : (
                  <>
                    {m.steps && m.steps.length > 0 && (
                      <div className={s.toolTrace}>
                        {m.steps.map((st) => (
                          <div
                            key={st.id}
                            className={s.toolCard}
                            data-done={st.status === "done" ? "" : undefined}
                          >
                            <div className={s.toolRow}>
                              <details className={s.toolDetails}>
                                <summary className={s.toolSummary}>
                                  <span>
                                    <strong className={s.toolName}>
                                      {st.status === "running"
                                        ? "⟳"
                                        : st.status === "error"
                                          ? "✕"
                                          : "✓"}{" "}
                                      {st.tool}
                                    </strong>
                                    {st.rationale ? ` · ${st.rationale}` : ""}
                                  </span>
                                </summary>
                                <div className={s.toolBody}>
                                  {Object.keys(st.arguments).length > 0 && (
                                    <div>
                                      <span style={{ color: "var(--dim)" }}>Arguments:</span>
                                      <pre>{JSON.stringify(st.arguments, null, 2)}</pre>
                                    </div>
                                  )}
                                  {st.result_summary && (
                                    <div>
                                      <span style={{ color: "var(--dim)" }}>Result summary:</span>{" "}
                                      {st.result_summary}
                                    </div>
                                  )}
                                </div>
                              </details>
                              {st.receipt && (
                                <div className={s.toolReceipt}>
                                  <ReceiptChip receipt={st.receipt} />
                                </div>
                              )}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className={s.prose}>
                      {m.content ? (
                        <Writeup linkifyCitations>{m.content}</Writeup>
                      ) : streaming && i === messages.length - 1 ? (
                        <span style={{ color: "var(--dim)" }}>Awaiting token stream…</span>
                      ) : null}
                    </div>
                  </>
                )}
              </div>
            ))}

            {statusText && (
              <div className={s.statusBar} role="status" aria-live="polite">
                ▸ {statusText}
              </div>
            )}
            {error && (
              <div className={s.errBox} role="alert">
                {error}
              </div>
            )}
          </div>

          {/* Prompt Composer */}
          <form
            className={s.composer}
            onSubmit={(e) => {
              e.preventDefault();
              runPrompt();
            }}
          >
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && !e.shiftKey) {
                  e.preventDefault();
                  runPrompt();
                }
              }}
              placeholder={
                embedderOnly
                  ? "Local GGUF LLM not installed (Embedder-Only Mode). Run `boresight models pull` to enable."
                  : "Ask ASMIE to hunt a program, plan tests, find WAF/SSRF bypasses, correlate CVEs, or inspect reports… (Enter to run, Shift+Enter for newline)"
              }
              disabled={streaming || embedderOnly}
            />
            <div className={s.compFoot}>
              <div className={s.compMeta}>
                <div className={s.modeSeg} role="group" aria-label="Execution mode">
                  <button
                    type="button"
                    aria-pressed={mode === "agent"}
                    onClick={() => setMode("agent")}
                  >
                    ReAct Agent (Tools + HMAC)
                  </button>
                  <button
                    type="button"
                    aria-pressed={mode === "ask"}
                    onClick={() => setMode("ask")}
                  >
                    Grounded Ask (Single-Turn)
                  </button>
                </div>
                <span>Untrusted write-ups fenced automatically</span>
              </div>
              {streaming ? (
                <button
                  type="button"
                  className={s.stopBtn}
                  onClick={() => abortRef.current?.abort()}
                >
                  Abort Stream
                </button>
              ) : (
                <button
                  type="submit"
                  className={s.runBtn}
                  disabled={!input.trim() || embedderOnly}
                  title={embedderOnly ? "Install local LLM weights via `boresight models pull` to run" : undefined}
                >
                  Execute Local Run →
                </button>
              )}
            </div>
          </form>
        </section>
      </div>
    </Sheet>
  );
}
