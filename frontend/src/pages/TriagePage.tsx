import { useState } from "react";
import { Link } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { Meter, Sev } from "@/components/Bars";
import ReceiptChip from "@/components/ReceiptChip";
import { SkeletonLines } from "@/components/Skeleton";
import Writeup from "@/components/Writeup";
import { runTriage } from "@/lib/api";
import {
  buildTriageDraftFallback,
  copyText,
  downloadJson,
  downloadText,
  safeSlug,
} from "@/lib/export";
import { money, pct } from "@/lib/format";
import { CLASSES, SEVERITIES } from "@/lib/taxonomy";
import type { TriageResponse } from "@/lib/types";
import p from "@/styles/plain.module.css";
import s from "./TriagePage.module.css";

const EXAMPLE = {
  title: "SSRF via webhook avatar URL bypasses private IPv4 filter using 302 redirect to 169.254.169.254",
  description:
    "The /api/v2/webhooks/test endpoint resolves the initial hostname against an IPv4 allowlist, but follows HTTP 302 redirects without re-validating the destination IP. Redirecting to http://169.254.169.254/latest/meta-data/iam/security-credentials/ returns temporary AWS IAM credentials in the webhook delivery preview.",
  program: "Shopify",
  weakness: "Server-Side Request Forgery (SSRF)",
  severity_claim: "high",
};

function riskTone(v: number): "hot" | "amber" | "local" {
  if (v >= 0.65) return "hot";
  if (v >= 0.35) return "amber";
  return "local";
}

function riskColor(v: number): string {
  if (v >= 0.65) return "var(--kev)";
  if (v >= 0.35) return "var(--amber)";
  return "var(--local)";
}

function formatBountyRange(b: TriageResponse["estimated_bounty_usd"]): string {
  if (b == null) return "-";
  if (typeof b === "number") return money(b) || "-";
  const lo = b.min ?? b.median;
  const hi = b.p75 ?? b.max ?? b.median;
  if (lo && hi && lo !== hi) return `${money(lo)} - ${money(hi)}`;
  return money(b.median ?? lo ?? hi) || "-";
}

export default function TriagePage() {
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [program, setProgram] = useState("");
  const [weakness, setWeakness] = useState("");
  const [severityClaim, setSeverityClaim] = useState("high");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<TriageResponse | null>(null);
  const [activeTab, setActiveTab] = useState<"verdict" | "draft">("verdict");
  const [rawDraftMode, setRawDraftMode] = useState(false);
  const [copiedDraft, setCopiedDraft] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim() || !description.trim() || loading) return;
    setLoading(true);
    setError(null);
    setActiveTab("verdict");
    try {
      const res = await runTriage({
        title: title.trim(),
        description: description.trim(),
        program: program.trim() || undefined,
        weakness: weakness.trim() || undefined,
        severity_claim: severityClaim || undefined,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Triage request failed");
    } finally {
      setLoading(false);
    }
  };

  const draftMd = result
    ? result.finding_draft_md?.trim() ||
      buildTriageDraftFallback(
        { title, description, program, weakness, severity_claim: severityClaim },
        result,
      )
    : "";

  const handleCopyDraft = async () => {
    if (!draftMd) return;
    const ok = await copyText(draftMd);
    if (ok) {
      setCopiedDraft(true);
      window.setTimeout(() => setCopiedDraft(false), 1600);
    }
  };

  const handleDownloadDraft = () => {
    if (!draftMd) return;
    downloadText(`boresight-finding-${safeSlug(program || title)}.md`, draftMd);
  };

  const handleDownloadJson = () => {
    if (!result) return;
    downloadJson(`boresight-triage-${safeSlug(program || title)}.json`, {
      input: { title, description, program, weakness, severity_claim: severityClaim },
      result,
    });
  };

  return (
    <Sheet here="triage" className={`${p.page} ${p.xl}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / Pre-Report Triage Instrument
      </p>
      <h1>Pre-Report Triage Instrument</h1>
      <p className={p.lede}>
        Score duplicate &amp; informative risk before submitting. Combines local Int8 + BM25 nearest
        neighbors, historical program rejection rates, bounty quartiles, submission-ready Markdown
        draft generation, and ASMIE v0.4.0 RFC 8259 JSON-constrained impact analysis.
      </p>
      <div className={p.acts}>
        <button
          type="button"
          onClick={() => {
            setTitle(EXAMPLE.title);
            setDescription(EXAMPLE.description);
            setProgram(EXAMPLE.program);
            setWeakness(EXAMPLE.weakness);
            setSeverityClaim(EXAMPLE.severity_claim);
          }}
        >
          Load Example SSRF Finding
        </button>
      </div>

      <div className={s.layout}>
        <form className={s.form} onSubmit={handleSubmit}>
          <div className={s.field}>
            <label htmlFor="t-title">Finding Title *</label>
            <input
              id="t-title"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Concise title describing vulnerability + vector + impact"
            />
          </div>

          <div className={s.field}>
            <label htmlFor="t-desc">Technical Description &amp; PoC Summary *</label>
            <textarea
              id="t-desc"
              required
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder="Paste vulnerable endpoint, reproduction steps, HTTP request/response excerpt, and concrete security impact..."
            />
          </div>

          <div className={s.row2}>
            <div className={s.field}>
              <label htmlFor="t-prog">Target Program</label>
              <input
                id="t-prog"
                value={program}
                onChange={(e) => setProgram(e.target.value)}
                placeholder="e.g. Shopify, GitLab, Uber"
              />
            </div>
            <div className={s.field}>
              <label htmlFor="t-sev">Severity Claim</label>
              <select
                id="t-sev"
                value={severityClaim}
                onChange={(e) => setSeverityClaim(e.target.value)}
              >
                {SEVERITIES.filter((x) => x !== "none").map((sv) => (
                  <option key={sv} value={sv}>
                    {sv.toUpperCase()}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className={s.field}>
            <label htmlFor="t-weak">Weakness / Class (optional)</label>
            <input
              id="t-weak"
              list="boresight-classes"
              value={weakness}
              onChange={(e) => setWeakness(e.target.value)}
              placeholder="e.g. Server-Side Request Forgery (SSRF)"
            />
            <datalist id="boresight-classes">
              {CLASSES.map((c) => (
                <option key={c.id} value={c.name} />
              ))}
            </datalist>
          </div>

          <button type="submit" className={s.submitBtn} disabled={loading || !title.trim() || !description.trim()}>
            {loading ? "Evaluating via Local ASMIE + Hybrid Retrieval..." : "Run Pre-Report Triage →"}
          </button>

          {error && (
            <div className={p.plate} data-hot="">
              <p>
                <b>Triage Error:</b> {error}
              </p>
            </div>
          )}
        </form>

        <div className={s.resultPane}>
          {!result && !loading && (
            <div className={p.emptyState}>
              <b>Awaiting finding telemetry.</b> Enter a draft finding title and technical summary on
              the left to compute duplicate risk, informative/N/A risk, estimated bounty range,
              nearest historical disclosures, and a submission-ready Markdown finding draft.
            </div>
          )}

          {loading && (
            <div className={p.emptyState}>
              <b>Zeroing finding against local corpus...</b>
              <SkeletonLines lines={5} compact />
            </div>
          )}

          {result && (
            <>
              <div className={s.resultBar}>
                <div className={s.tabSeg} role="tablist" aria-label="Triage output views">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "verdict"}
                    onClick={() => setActiveTab("verdict")}
                  >
                    Verdict &amp; Risk
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === "draft"}
                    onClick={() => setActiveTab("draft")}
                  >
                    Submission-Ready Draft (.md)
                  </button>
                </div>
                <div className={s.exportActions}>
                  <button type="button" className={s.exportBtn} onClick={handleCopyDraft}>
                    {copiedDraft ? "Copied .md" : "Copy Draft .md"}
                  </button>
                  <button type="button" className={s.exportBtn} onClick={handleDownloadDraft}>
                    Download .md
                  </button>
                  <button type="button" className={s.exportBtn} onClick={handleDownloadJson}>
                    Download .json
                  </button>
                </div>
              </div>

              {activeTab === "draft" ? (
                <section className={s.draftBox}>
                  <div className={s.draftHead}>
                    <span>SUBMISSION-READY MARKDOWN FINDING DRAFT</span>
                    <button
                      type="button"
                      className={s.exportBtn}
                      onClick={() => setRawDraftMode((v) => !v)}
                    >
                      {rawDraftMode ? "Rendered Preview" : "Raw Markdown"}
                    </button>
                  </div>
                  {rawDraftMode ? (
                    <pre className={s.rawDraft}>{draftMd}</pre>
                  ) : (
                    <div className={s.draftProse}>
                      <Writeup linkifyCitations>{draftMd}</Writeup>
                    </div>
                  )}
                </section>
              ) : (
                <>
                  <div className={s.gauges}>
                    <div className={s.gaugeCard}>
                      <span>Duplicate Risk</span>
                      <div className={s.gaugeVal} style={{ color: riskColor(result.duplicate_risk) }}>
                        {pct(result.duplicate_risk, 0)}
                      </div>
                      <Meter value={result.duplicate_risk} tone={riskTone(result.duplicate_risk)} />
                    </div>

                    <div className={s.gaugeCard}>
                      <span>Informative / N/A Risk</span>
                      <div className={s.gaugeVal} style={{ color: riskColor(result.informative_risk) }}>
                        {pct(result.informative_risk, 0)}
                      </div>
                      <Meter value={result.informative_risk} tone={riskTone(result.informative_risk)} />
                    </div>
                  </div>

                  <div className={p.facts}>
                    <div>
                      <b>{result.predicted_class}</b>
                      <span>Predicted Class</span>
                    </div>
                    {result.predicted_cwe && (
                      <div>
                        <b>{result.predicted_cwe}</b>
                        <span>CWE</span>
                      </div>
                    )}
                    <div>
                      <b>
                        <Sev level={result.predicted_severity} /> {result.predicted_severity}
                      </b>
                      <span>Predicted Severity</span>
                    </div>
                    <div>
                      <b data-signal="">{formatBountyRange(result.estimated_bounty_usd)}</b>
                      <span>Est. Bounty Range</span>
                    </div>
                  </div>

                  {result.receipt && (
                    <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                      <ReceiptChip receipt={result.receipt} />
                      {result.tok_per_sec && (
                        <span className={p.badge}>{result.tok_per_sec.toFixed(1)} tok/s</span>
                      )}
                      <Link
                        to={`/analyst?prompt=${encodeURIComponent(`Deep-dive triage & exploitation strengthening plan for: ${title}\n\n${description}`)}${program ? `&program=${encodeURIComponent(program)}` : ""}`}
                        className={p.badge}
                        data-tone="signal"
                        style={{ textDecoration: "none" }}
                      >
                        Deep-Dive in Local Workbench →
                      </Link>
                    </div>
                  )}

                  {(result.verdict_summary || result.rationale) && (
                    <div className={p.plate} data-local="">
                      <p>{result.verdict_summary || result.rationale}</p>
                    </div>
                  )}

                  {result.impact_strengthening_steps.length > 0 && (
                    <section>
                      <h2 style={{ marginTop: 12 }}>Impact-Strengthening Plan</h2>
                      <ol className={s.stepsList}>
                        {result.impact_strengthening_steps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ol>
                    </section>
                  )}

                  {result.program_profile && (
                    <section>
                      <h2 style={{ marginTop: 20 }}>Program Historical Profile · {result.program_profile.program}</h2>
                      <div className={p.facts} style={{ margin: "8px 0" }}>
                        <div>
                          <b>{result.program_profile.total_reports}</b>
                          <span>Disclosed</span>
                        </div>
                        {result.program_profile.valid_rate != null && (
                          <div>
                            <b data-local="">{pct(result.program_profile.valid_rate, 0)}</b>
                            <span>Valid</span>
                          </div>
                        )}
                        {result.program_profile.informative_rate != null && (
                          <div>
                            <b data-amber="">{pct(result.program_profile.informative_rate, 0)}</b>
                            <span>Informative</span>
                          </div>
                        )}
                        {result.program_profile.na_rate != null && (
                          <div>
                            <b data-amber="">{pct(result.program_profile.na_rate, 0)}</b>
                            <span>N/A</span>
                          </div>
                        )}
                        {result.program_profile.duplicate_rate != null && (
                          <div>
                            <b data-hot="">{pct(result.program_profile.duplicate_rate, 0)}</b>
                            <span>Duplicate</span>
                          </div>
                        )}
                      </div>
                    </section>
                  )}

                  {result.nearest_neighbors.length > 0 && (
                    <section>
                      <h2 style={{ marginTop: 20 }}>Hybrid Nearest-Neighbor Disclosures</h2>
                      {result.nearest_neighbors.map((nb) => (
                        <Link key={nb.id} to={`/report/${nb.id}`} className={s.neighborRow}>
                          <div>
                            <span>
                              #{nb.id} {nb.title}
                            </span>
                            <div style={{ marginTop: 2 }}>
                              <small>
                                {[nb.program, nb.weakness, nb.substate, money(nb.bounty)]
                                  .filter(Boolean)
                                  .join(" · ")}
                              </small>
                            </div>
                          </div>
                          <small style={{ color: "var(--signal)", whiteSpace: "nowrap" }}>
                            {typeof nb.similarity === "number" ? `${(nb.similarity * 100).toFixed(1)}%` : ""}
                          </small>
                        </Link>
                      ))}
                    </section>
                  )}
                </>
              )}
            </>
          )}
        </div>
      </div>
    </Sheet>
  );
}
