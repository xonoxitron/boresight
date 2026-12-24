import { useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { streamSsePost } from "@/lib/api";
import { buildSessionMarkdown, downloadText, safeSlug } from "@/lib/export";
import { useSystemHealth } from "@/lib/SystemContext";
import type { AgentMessageRecord, AgentToolStep, ReceiptRecord } from "@/lib/types";
import Writeup from "./Writeup";
import ReceiptChip from "./ReceiptChip";
import PinToEngagementBtn from "./PinToEngagementBtn";
import s from "./AnalystDrawer.module.css";

export type AtlasContextSummary = {
  label: string;
  program?: string;
  classId?: string;
  weakness?: string;
  reportId?: number;
  cveId?: string;
};

type DrawerMessage = AgentMessageRecord & {
  receipt?: ReceiptRecord | null;
};

export default function AnalystDrawer({
  open,
  context,
  onClose,
}: {
  open: boolean;
  context: AtlasContextSummary | null;
  onClose: () => void;
}) {
  const { health } = useSystemHealth();
  const [mode, setMode] = useState<"agent" | "ask">("agent");
  const [input, setInput] = useState("");
  const [messages, setMessages] = useState<DrawerMessage[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [boundContextLabel, setBoundContextLabel] = useState<string | null>(null);
  const [streaming, setStreaming] = useState(false);
  const [statusText, setStatusText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [exportedMd, setExportedMd] = useState(false);

  const abortRef = useRef<AbortController | null>(null);
  const feedRef = useRef<HTMLDivElement>(null);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const closeBtnRef = useRef<HTMLButtonElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);

  const llmUnavailable = Boolean(health && health.asmie && !health.asmie.available);

  // Abort any in-flight SSE stream on unmount so local ASMIE slots are never leaked
  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  // Manage keyboard focus cleanly on open/close transitions
  useEffect(() => {
    if (open && !wasOpenRef.current) {
      prevFocusRef.current = document.activeElement as HTMLElement | null;
      window.requestAnimationFrame(() => {
        if (!llmUnavailable && textareaRef.current) {
          textareaRef.current.focus();
        } else {
          closeBtnRef.current?.focus();
        }
      });
    } else if (!open && wasOpenRef.current) {
      const prev = prevFocusRef.current;
      prevFocusRef.current = null;
      if (prev && typeof prev.focus === "function" && document.contains(prev)) {
        prev.focus();
      }
    }
    wasOpenRef.current = open;
  }, [open, llmUnavailable]);

  useEffect(() => {
    feedRef.current?.scrollTo({ top: feedRef.current.scrollHeight, behavior: "smooth" });
  }, [messages, statusText]);

  const quickPrompts = useMemo(() => {
    if (context?.reportId) {
      return [
        `Analyze report #${context.reportId}, extract the core bypass technique, and find similar disclosures.`,
        `What remediation mistake enabled #${context.reportId} and how could a patch be bypassed?`,
      ];
    }
    if (context?.cveId) {
      return [`Explain ${context.cveId}, verification steps, and related attack patterns.`];
    }
    if (context?.program) {
      return [
        `Build a hunting brief for ${context.program}: top paying classes, blind spots, and subdomains.`,
        `What defenses have researchers bypassed on ${context.program}?`,
      ];
    }
    if (context?.classId) {
      return [
        `Build a testing playbook for ${context.label} with real HTTP steps and bypasses.`,
        `Which vulnerability classes chain most frequently with ${context.label}?`,
      ];
    }
    return [
      "What are the highest-impact SSRF allowlist bypass patterns in disclosed reports?",
      "Suggest vulnerability classes to test on an OAuth2 + webhook integration.",
    ];
  }, [context]);

  const resetThread = (lockToCurrent = true) => {
    abortRef.current?.abort();
    abortRef.current = null;
    setStreaming(false);
    setSessionId(null);
    setMessages([]);
    setStatusText("");
    setError(null);
    setBoundContextLabel(lockToCurrent && context ? context.label : null);
  };

  const contextSwitched = Boolean(
    context?.label && boundContextLabel && context.label !== boundContextLabel && messages.length > 0,
  );

  const send = async (promptText: string) => {
    const q = promptText.trim();
    if (!q || streaming) return;
    if (llmUnavailable) {
      setError(
        "Embedder-Only Mode active: local GGUF LLM is not loaded. Provision with `boresight models pull` or use Deterministic Triage / Hybrid Search.",
      );
      return;
    }
    setError(null);
    setInput("");
    setStreaming(true);
    if (!boundContextLabel && context?.label) {
      setBoundContextLabel(context.label);
    }
    setStatusText(
      mode === "agent" ? "Initializing ASMIE v0.4.0 ReAct planner..." : "Retrieving hybrid RRF context...",
    );

    const contextualPrompt = context ? `[Atlas Context: ${context.label}] ${q}` : q;

    const userMsg: DrawerMessage = { role: "user", content: q };
    const assistantMsg: DrawerMessage = { role: "assistant", content: "", steps: [] };
    setMessages((prev) => [...prev, userMsg, assistantMsg]);

    const ctrl = new AbortController();
    abortRef.current = ctrl;

    const updateLast = (fn: (m: DrawerMessage) => DrawerMessage) => {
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
              prompt: contextualPrompt,
              session_id: sessionId || undefined,
              program: context?.program || undefined,
              max_steps: 4,
            }
          : {
              question: contextualPrompt,
              program: context?.program || undefined,
            };

      await streamSsePost(
        endpoint,
        payload,
        (ev) => {
          // eslint-disable-next-line @typescript-eslint/no-explicit-any
          const d: any = ev.data;
          if (ev.event === "session" && d?.session_id) {
            setSessionId(String(d.session_id));
          } else if (ev.event === "status") {
            const msg =
              typeof d === "string"
                ? d
                : d?.phase === "planning"
                  ? `Planning step ${d.step}/${d.max_steps}...`
                  : d?.phase === "synthesizing"
                    ? `Synthesizing from ${d.steps_completed ?? 0} tool calls...`
                    : String(d?.message ?? d?.status ?? "Working...");
            setStatusText(msg);
          } else if (ev.event === "context") {
            setStatusText(`Grounded with ${Array.isArray(d?.hits) ? d.hits.length : "local"} corpus passages...`);
            if (d?.receipt) {
              updateLast((m) => ({ ...m, receipt: d.receipt as ReceiptRecord }));
            }
          } else if (ev.event === "tool_call") {
            const step: AgentToolStep = {
              id: String(d?.tool_call_id ?? d?.call_id ?? d?.id ?? `${Date.now()}-${Math.random()}`),
              tool: String(d?.tool ?? d?.name ?? "tool"),
              arguments: (d?.arguments && typeof d.arguments === "object" ? d.arguments : {}) as Record<
                string,
                unknown
              >,
              rationale: d?.rationale,
              status: "running",
            };
            setStatusText(`Calling ${step.tool}...`);
            updateLast((m) => ({ ...m, steps: [...(m.steps || []), step] }));
          } else if (ev.event === "tool_result") {
            const rcpt: ReceiptRecord | null = d?.receipt
              ? d.receipt
              : d?.receipt_hmac
                ? {
                    receipt_id: String(d.receipt_id ?? "rcpt"),
                    tool_name: String(d.tool ?? "tool"),
                    receipt_hmac: String(d.receipt_hmac),
                    duration_ms: typeof d.duration_ms === "number" ? d.duration_ms : undefined,
                  }
                : null;
            updateLast((m) => {
              const steps = [...(m.steps || [])];
              const idx = steps.findIndex(
                (st) =>
                  (d?.tool_call_id && st.id === d.tool_call_id) ||
                  (st.status === "running" && (!d?.tool || st.tool === d.tool)),
              );
              const targetIdx = idx >= 0 ? idx : steps.length - 1;
              if (targetIdx >= 0) {
                steps[targetIdx] = {
                  ...steps[targetIdx],
                  status: d?.is_error ? "error" : "done",
                  duration_ms: rcpt?.duration_ms ?? d?.duration_ms,
                  result_summary: d?.preview ?? d?.summary ?? d?.result_summary,
                  receipt: rcpt,
                };
              }
              return { ...m, steps };
            });
          } else if (ev.event === "token") {
            const chunk = typeof d === "string" ? d : String(d?.text ?? d?.token ?? d?.delta ?? "");
            if (chunk) {
              setStatusText("Streaming from ASMIE v0.4.0...");
              updateLast((m) => ({ ...m, content: m.content + chunk }));
            }
          } else if (ev.event === "done") {
            const tps = d?.telemetry?.decode_tok_per_sec ?? d?.tok_per_sec;
            const lat = d?.telemetry?.latency_ms ?? d?.latency_ms;
            const askReceipt: ReceiptRecord | null =
              d?.receipt && typeof d.receipt === "object" ? (d.receipt as ReceiptRecord) : null;
            updateLast((m) => ({
              ...m,
              content: m.content || (typeof d?.answer === "string" ? d.answer : ""),
              tok_per_sec: typeof tps === "number" ? tps : m.tok_per_sec,
              latency_ms: typeof lat === "number" ? lat : m.latency_ms,
              receipt: askReceipt ?? m.receipt ?? null,
            }));
            setStatusText("");
          } else if (ev.event === "error") {
            setError(typeof d === "string" ? d : String(d?.error ?? d?.message ?? "Inference error"));
          }
        },
        ctrl.signal,
      );
    } catch (err) {
      if ((err as Error).name !== "AbortError") {
        setError(err instanceof Error ? err.message : "Failed to reach local ASMIE backend");
      }
    } finally {
      abortRef.current = null;
      setStreaming(false);
      setStatusText("");
    }
  };

  const collectedReceipts = useMemo<ReceiptRecord[]>(() => {
    const out: ReceiptRecord[] = [];
    const seen = new Set<string>();
    const push = (r?: ReceiptRecord | null) => {
      if (!r) return;
      const k = `${r.receipt_id}:${r.receipt_hmac}`;
      if (!seen.has(k)) {
        seen.add(k);
        out.push(r);
      }
    };
    for (const m of messages) {
      push(m.receipt);
      for (const st of m.steps || []) push(st.receipt);
    }
    return out;
  }, [messages]);

  const exportMarkdown = useMemo(() => {
    if (messages.length === 0) return "";
    return buildSessionMarkdown(null, messages, collectedReceipts, true);
  }, [messages, collectedReceipts]);

  const handleExportMd = () => {
    if (!exportMarkdown) return;
    downloadText(`boresight-drawer-${safeSlug(context?.label || sessionId || "session")}.md`, exportMarkdown);
    setExportedMd(true);
    window.setTimeout(() => setExportedMd(false), 1500);
  };

  const workbenchUrl = useMemo(() => {
    const sp = new URLSearchParams();
    if (sessionId) sp.set("session", sessionId);
    if (context?.program) sp.set("program", context.program);
    if (context?.label) sp.set("context", context.label);
    return `/analyst${sp.size ? `?${sp.toString()}` : ""}`;
  }, [sessionId, context]);

  return (
    <aside
      className={`${s.drawer} ${open ? s.open : ""}`}
      aria-label="Local ASMIE Analyst Drawer"
      aria-hidden={!open}
      inert={!open}
    >
      <div className={s.header}>
        <div className={s.titleGroup}>
          <strong>Local Analyst</strong>
          {llmUnavailable ? (
            <small className={s.amberTelemetry}>
              ▲ Embedder-Only · Local GGUF unavailable (0 CLOUD)
            </small>
          ) : (
            <small>
              ● {health?.asmie?.model_id || "ASMIE v0.4.0"} · {health?.asmie?.isa || "AVX2-FMA"} · 0 CLOUD
            </small>
          )}
        </div>
        <div className={s.headBtns}>
          <Link to={workbenchUrl}>Workbench →</Link>
          <button ref={closeBtnRef} type="button" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      {messages.length > 0 && (
        <div className={s.drawerTools}>
          <button type="button" onClick={() => resetThread(true)}>
            Clear / New
          </button>
          <button type="button" onClick={handleExportMd}>
            {exportedMd ? "Saved .md" : "Export .md"}
          </button>
          <PinToEngagementBtn
            compact
            kind="session"
            title={`Analyst Thread: ${boundContextLabel || context?.label || "Command Deck"}`}
            refId={sessionId || undefined}
            receiptId={collectedReceipts[0]?.receipt_id}
            contentMd={exportMarkdown}
            payload={{ session_id: sessionId, context, messages, receipts: collectedReceipts }}
            defaultProgram={context?.program}
          />
        </div>
      )}

      {llmUnavailable && (
        <div className={s.degradedBar} role="status">
          Freeform LLM chat requires a local GGUF model (<code>boresight models pull</code>). Hybrid
          search, <Link to="/triage">Deterministic Triage</Link>, and <Link to="/enrich">Scanner Enricher</Link>{" "}
          remain 100% active offline.
        </div>
      )}

      {context && (
        <div className={s.ctxBar}>
          <span>
            Locked on <b>{context.label}</b>
          </span>
          {contextSwitched && (
            <button
              type="button"
              className={s.switchCtxBtn}
              onClick={() => resetThread(true)}
            >
              Switch thread to {context.label.slice(0, 22)}
            </button>
          )}
        </div>
      )}

      <div className={s.quickChips}>
        {quickPrompts.map((p) => (
          <button key={p} type="button" onClick={() => send(p)} disabled={streaming || llmUnavailable}>
            {p}
          </button>
        ))}
      </div>

      <div className={s.feed} ref={feedRef} tabIndex={0} aria-label="Analyst drawer messages">
        {messages.length === 0 && (
          <p style={{ color: "var(--dim)", fontSize: "0.85rem", margin: 0 }}>
            Ask ASMIE anything about the currently selected node without leaving the Command Deck. Every tool
            invocation executes against local SQLite + Int8 vectors and emits a verifiable HMAC-SHA256 receipt.
          </p>
        )}
        {messages.map((m, idx) => (
          <div key={idx} className={s.msg}>
            <span className={s.role} data-role={m.role}>
              {m.role === "user" ? "Researcher" : "Boresight · ASMIE"}
              {m.tok_per_sec ? ` · ${m.tok_per_sec.toFixed(1)} tok/s` : ""}
            </span>
            {m.role === "user" ? (
              <div className={s.userBubble}>{m.content}</div>
            ) : (
              <>
                {m.steps && m.steps.length > 0 && (
                  <div className={s.steps}>
                    {m.steps.map((st) => (
                      <div key={st.id} className={s.step}>
                        <div className={s.stepHead}>
                          <span className={s.stepTool}>
                            {st.status === "running" ? "⟳" : st.status === "error" ? "✕" : "✓"} {st.tool}
                          </span>
                          {st.receipt && <ReceiptChip receipt={st.receipt} />}
                        </div>
                        {st.result_summary && (
                          <div style={{ color: "var(--dim)", marginTop: 4 }}>{st.result_summary}</div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
                {m.receipt && (
                  <div style={{ marginBottom: 4 }}>
                    <ReceiptChip receipt={m.receipt} />
                  </div>
                )}
                <div className={s.assistantBubble}>
                  {m.content ? (
                    <Writeup linkifyCitations>{m.content}</Writeup>
                  ) : streaming && idx === messages.length - 1 ? (
                    "..."
                  ) : null}
                </div>
              </>
            )}
          </div>
        ))}
        {statusText && (
          <div className={s.statusLine} aria-live="polite">
            ▸ {statusText}
          </div>
        )}
        {error && (
          <div className={s.errLine} role="alert">
            {error}
          </div>
        )}
      </div>

      <form
        className={s.composer}
        onSubmit={(e) => {
          e.preventDefault();
          send(input);
        }}
      >
        <textarea
          ref={textareaRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && !e.shiftKey) {
              e.preventDefault();
              send(input);
            }
          }}
          placeholder={
            llmUnavailable
              ? "Local GGUF model not loaded (Embedder-Only Mode)..."
              : "Ask ASMIE about this target... (Enter to send)"
          }
          disabled={streaming || llmUnavailable}
          aria-label="Prompt for local ASMIE analyst"
        />
        <div className={s.compBar}>
          <div className={s.modeToggle} role="group" aria-label="Inference mode">
            <button
              type="button"
              aria-pressed={mode === "agent"}
              onClick={() => setMode("agent")}
            >
              ReAct Agent
            </button>
            <button
              type="button"
              aria-pressed={mode === "ask"}
              onClick={() => setMode("ask")}
            >
              Quick Ask
            </button>
          </div>
          {streaming ? (
            <button
              type="button"
              className={s.stopBtn}
              onClick={() => abortRef.current?.abort()}
            >
              Stop
            </button>
          ) : (
            <button type="submit" className={s.sendBtn} disabled={!input.trim() || llmUnavailable}>
              Send
            </button>
          )}
        </div>
      </form>
    </aside>
  );
}
