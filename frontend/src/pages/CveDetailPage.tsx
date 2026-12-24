import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import Sheet from "@/components/Sheet";
import { Meter, Sev } from "@/components/Bars";
import PinToEngagementBtn from "@/components/PinToEngagementBtn";
import { SkeletonLines } from "@/components/Skeleton";
import { getCveDetail } from "@/lib/api";
import { copyText } from "@/lib/export";
import type { CveDetail } from "@/lib/types";
import p from "@/styles/plain.module.css";
import r from "./ReportPage.module.css";

export default function CveDetailPage() {
  const { id } = useParams();
  const cveId = decodeURIComponent(id || "").toUpperCase();
  const [cve, setCve] = useState<CveDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    const ctrl = new AbortController();
    setLoading(true);
    setError(null);
    getCveDetail(cveId, ctrl.signal)
      .then((res) => {
        if (!ctrl.signal.aborted) setCve(res);
      })
      .catch((err) => {
        if (!ctrl.signal.aborted && (err as Error)?.name !== "AbortError") {
          setError(err instanceof Error ? err.message : "CVE not found");
        }
      })
      .finally(() => {
        if (!ctrl.signal.aborted) setLoading(false);
      });
    return () => ctrl.abort();
  }, [cveId]);

  if (loading) {
    return (
      <Sheet here="cves" className={`${p.page} ${p.wide}`}>
        <SkeletonLines lines={5} />
      </Sheet>
    );
  }

  if (error || !cve) {
    return (
      <Sheet here="cves" className={`${p.page} ${p.wide}`}>
        <div className={p.plate} data-hot="">
          <p>
            <b>{cveId} not found:</b> {error || "Not present in local CVE database."}
          </p>
        </div>
        <p className={p.acts}>
          <Link to="/cves">Back to CVE Library</Link>
        </p>
      </Sheet>
    );
  }

  let refs: string[] = [];
  if (Array.isArray(cve.refs)) {
    refs = cve.refs.filter((u) => /^https?:\/\//i.test(u));
  } else if (typeof cve.refs === "string" && cve.refs.trim()) {
    try {
      const parsed = JSON.parse(cve.refs);
      if (Array.isArray(parsed)) refs = parsed.filter((u): u is string => typeof u === "string" && /^https?:\/\//i.test(u));
    } catch {
      /* ignore */
    }
  }

  const product = [cve.vendor, cve.product].filter(Boolean).join(" / ").replace(/_/g, " ");
  const nucleiCmd = `nuclei -id ${cve.id} -u <target>`;

  return (
    <Sheet here="cves" className={`${p.page} ${p.wide}`}>
      <p className={p.crumbs}>
        <Link to="/">Atlas</Link> / <Link to="/cves">CVEs</Link> / {cve.id}
        {product ? ` · ${product}` : ""}
        {cve.cwe ? ` · ${cve.cwe}` : ""}
      </p>
      <h1>{cve.name || cve.title || cve.id}</h1>

      {cve.kev ? (
        <div className={p.plate} data-hot="">
          <p>
            <b>CISA KEV: Exploited in the Wild.</b>
            {cve.kev_added ? ` Added ${cve.kev_added}.` : ""}
            {cve.kev_ransomware ? " Known to be used in ransomware campaigns." : ""}
            {cve.kev_action ? ` Required action: ${cve.kev_action}` : ""}
          </p>
        </div>
      ) : null}

      <div className={p.facts}>
        {cve.severity && (
          <div>
            <b>
              <Sev level={cve.severity} /> {cve.severity}
            </b>
            <span>severity</span>
          </div>
        )}
        {cve.cvss != null && (
          <div>
            <b>{cve.cvss}</b>
            <span>CVSS</span>
          </div>
        )}
        {cve.epss != null && (
          <div className={p.wideFact}>
            <Meter value={cve.epss} tone={cve.epss >= 0.1 ? "hot" : "amber"} />
            <b>{Math.round(cve.epss * 1000) / 10}%</b>
            <span>30-day EPSS exploitation probability</span>
          </div>
        )}
        {cve.epss_pct != null && (
          <div>
            <b>{Math.round(cve.epss_pct * 100)}%</b>
            <span>EPSS percentile</span>
          </div>
        )}
        <div>
          <b data-local={cve.template ? "" : undefined}>{cve.template ? "Ready" : "Manual"}</b>
          <span>Nuclei check</span>
        </div>
      </div>

      <div className={p.acts}>
        <Link
          className={p.signal}
          to={`/analyst?prompt=${encodeURIComponent(`Explain ${cve.id} (${cve.name || cve.title || product}), how to safely verify it, and any related disclosed HackerOne reports.`)}`}
        >
          Analyze {cve.id} in Workbench →
        </Link>
        <PinToEngagementBtn
          kind="cve"
          title={`${cve.id}: ${cve.name || cve.title || product || "CVE Record"}`}
          refId={cve.id}
          contentMd={[
            `# ${cve.id}: ${cve.name || cve.title || ""}`,
            "",
            `- **Severity**: ${cve.severity || "unknown"}${cve.cvss != null ? ` (CVSS ${cve.cvss})` : ""}`,
            cve.epss != null ? `- **EPSS**: ${(cve.epss * 100).toFixed(2)}%` : null,
            cve.kev ? "- **CISA KEV**: Exploited in the wild" : null,
            cve.description ? `\n## Description\n\n${cve.description}` : null,
            cve.template ? `\n## Verification\n\n\`\`\`bash\n${nucleiCmd}\n\`\`\`` : null,
          ]
            .filter((x): x is string => x !== null)
            .join("\n")}
          payload={{ id: cve.id, cvss: cve.cvss, epss: cve.epss, kev: Boolean(cve.kev), product }}
        />
        <Link to={`/?lens=cves&cve=${encodeURIComponent(cve.id)}`}>Open on CVE Risk Matrix</Link>
        <a
          href={`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.id)}`}
          target="_blank"
          rel="noopener noreferrer"
        >
          NVD Record ↗
        </a>
      </div>

      {cve.description && <p>{cve.description}</p>}
      {cve.impact && (
        <>
          <h2>Impact</h2>
          <p>{cve.impact}</p>
        </>
      )}
      {cve.remediation && (
        <>
          <h2>Remediation</h2>
          <p>{cve.remediation}</p>
        </>
      )}

      {cve.template ? (
        <>
          <h2 data-local="">Verification Check (Nuclei)</h2>
          {cve.check_summary && (
            <div className={r.body}>
              <pre>
                <code>{cve.check_summary}</code>
              </pre>
            </div>
          )}
          <p style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <code>{nucleiCmd}</code>
            <button
              type="button"
              onClick={() => {
                copyText(nucleiCmd)
                  .then((ok) => {
                    if (ok) {
                      setCopied(true);
                      setTimeout(() => setCopied(false), 1600);
                    }
                  })
                  .catch(() => {});
              }}
              className={p.badge}
              data-tone="signal"
            >
              {copied ? "Copied ✓" : "Copy command"}
            </button>
          </p>
          <details className={p.fold}>
            <summary>Raw Nuclei YAML Template ({cve.template_path || cve.id})</summary>
            <div className={r.body}>
              <pre>
                <code>{cve.template}</code>
              </pre>
            </div>
          </details>
        </>
      ) : (
        <p className={p.lede}>
          No automated Nuclei template is bundled for {cve.id}. Verify manually against authorized
          targets using vendor advisories.
        </p>
      )}

      {refs.length > 0 && (
        <>
          <h2>References</h2>
          <ul>
            {refs.map((u) => (
              <li key={u}>
                <a href={u} target="_blank" rel="noopener noreferrer nofollow">
                  {u}
                </a>
              </li>
            ))}
          </ul>
        </>
      )}

      <p className={p.small}>
        Verify checks strictly on systems you are explicitly authorized to test.
      </p>
    </Sheet>
  );
}
