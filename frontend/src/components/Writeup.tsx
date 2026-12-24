import { isValidElement, useEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Link } from "react-router-dom";
import { getCitationPreview } from "@/lib/api";
import type { CitationPreview } from "@/lib/api";
import { copyText } from "@/lib/export";
import ErrorBoundary from "./ErrorBoundary";
import s from "./Writeup.module.css";

/**
 * Safe third-party Markdown renderer:
 * - Raw HTML is strictly disabled (react-markdown default without rehype-raw).
 * - Remote <img> tags are neutralized into safe outbound links so viewing a report NEVER leaks a request to an external server.
 * - Optional linkifyCitations turns `#123456`, `CVE-YYYY-NNNN`, `CWE-NNN`, and MITRE `T####(.###)` into internal Boresight links
 *   with keyboard-accessible hover/focus citation preview popovers backed by `clientCache`.
 * - Every fenced <pre><code> block includes a 1-click Copy button.
 * - Wrapped in a compact <ErrorBoundary> so malformed corpus text never white-screens the page.
 */
export function preprocessWriteup(text: string, linkifyCitations: boolean): string {
  // Fix "##Heading" authored without a space after hashes
  let out = text.replace(/^(#{2,6})(?=[A-Za-z])/gm, "$1 ");
  if (linkifyCitations) {
    // Only linkify outside fenced code blocks and inline code spans
    const parts = out.split(/(```[\s\S]*?```|`[^`]+`)/g);
    out = parts
      .map((part, idx) => {
        if (idx % 2 === 1) return part;
        return part
          .replace(/(?<![\w/\[=])#(\d{4,8})\b(?!\])/g, "[#$1](/report/$1)")
          .replace(/(?<![\w/\[=])(CVE-\d{4}-\d{4,7})\b(?!\])/gi, (m) => {
            const up = m.toUpperCase();
            return `[${up}](/cve/${up})`;
          })
          .replace(/(?<![\w/\[=])(CWE-\d{1,5})\b(?!\])/gi, (m) => {
            const up = m.toUpperCase();
            return `[${up}](/browse?q=${encodeURIComponent(up)})`;
          })
          .replace(/(?<![\w/\[\-:=\d])(T\d{4}(?:\.\d{3})?)\b(?!\])/g, (m) => {
            return `[${m}](/payloads?source=MITRE-ATTACK&q=${encodeURIComponent(m)})`;
          });
      })
      .join("");
  }
  return out;
}

function parseCitationTarget(href: string): { kind: CitationPreview["kind"]; id: string } | null {
  const rep = href.match(/^\/report\/(\d{4,8})$/);
  if (rep) return { kind: "report", id: rep[1] };
  const cve = href.match(/^\/cve\/(CVE-\d{4}-\d{4,7})$/i);
  if (cve) return { kind: "cve", id: cve[1].toUpperCase() };
  const cwe = href.match(/^\/browse\?q=(CWE-\d{1,5})$/i);
  if (cwe) return { kind: "cwe", id: decodeURIComponent(cwe[1]).toUpperCase() };
  const att = href.match(/^\/payloads\?source=MITRE-ATTACK&q=(T\d{4}(?:\.\d{3})?)$/i);
  if (att) return { kind: "attack", id: decodeURIComponent(att[1]).toUpperCase() };
  return null;
}

function CitationLink({
  href,
  children,
}: {
  href: string;
  children?: ReactNode;
}) {
  const target = parseCitationTarget(href);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState<CitationPreview | null>(null);
  const hoverTimerRef = useRef<number | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      if (hoverTimerRef.current !== null) window.clearTimeout(hoverTimerRef.current);
      if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
      abortRef.current?.abort();
    };
  }, []);

  if (!target) {
    return <Link to={href}>{children}</Link>;
  }

  const triggerLoad = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    if (open) return;
    hoverTimerRef.current = window.setTimeout(() => {
      setOpen(true);
      if (preview) return;
      abortRef.current?.abort();
      const ctrl = new AbortController();
      abortRef.current = ctrl;
      setLoading(true);
      getCitationPreview(target.kind, target.id, ctrl.signal)
        .then((res) => {
          if (!ctrl.signal.aborted) setPreview(res);
        })
        .catch(() => {})
        .finally(() => {
          if (!ctrl.signal.aborted) setLoading(false);
        });
    }, 160);
  };

  const scheduleClose = () => {
    if (hoverTimerRef.current !== null) {
      window.clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
    closeTimerRef.current = window.setTimeout(() => {
      setOpen(false);
    }, 140);
  };

  return (
    <span
      className={s.citeWrap}
      onMouseEnter={triggerLoad}
      onMouseLeave={scheduleClose}
      onKeyDown={(e) => {
        if (e.key === "Escape" && open) {
          e.stopPropagation();
          setOpen(false);
        }
      }}
    >
      <Link
        to={href}
        className={s.citeLink}
        onFocus={triggerLoad}
        onBlur={scheduleClose}
      >
        {children}
      </Link>
      {open && (
        <span
          role="tooltip"
          className={s.citeCard}
          onMouseEnter={() => {
            if (closeTimerRef.current !== null) {
              window.clearTimeout(closeTimerRef.current);
              closeTimerRef.current = null;
            }
          }}
          onMouseLeave={scheduleClose}
        >
          {loading ? (
            <span className={s.citeLoading}>Loading {target.id}...</span>
          ) : preview ? (
            <>
              <span className={s.citeTop}>
                <strong>{preview.id}</strong>
                {preview.badge && <span className={s.citeBadge}>{preview.badge}</span>}
              </span>
              <span className={s.citeTitle}>{preview.title}</span>
              {preview.meta && <span className={s.citeMeta}>{preview.meta}</span>}
              {preview.excerpt && <span className={s.citeExcerpt}>{preview.excerpt}</span>}
              <span className={s.citeFoot}>
                <Link to={preview.href}>Open Record</Link>
                {preview.starburstHref && <Link to={preview.starburstHref}>Starburst</Link>}
              </span>
            </>
          ) : (
            <span className={s.citeMeta}>Open {target.id} in local corpus</span>
          )}
        </span>
      )}
    </span>
  );
}

function extractNodeText(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(extractNodeText).join("");
  if (isValidElement<{ children?: ReactNode }>(node)) {
    return extractNodeText(node.props.children);
  }
  return "";
}

function CopyablePre({ children }: { children?: ReactNode }) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    const raw = extractNodeText(children).replace(/\n$/, "");
    if (!raw) return;
    const ok = await copyText(raw);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    }
  };

  return (
    <div className={s.preWrap}>
      <button
        type="button"
        className={s.copyBtn}
        data-copied={copied ? "" : undefined}
        onClick={onCopy}
        aria-label="Copy code block"
      >
        {copied ? "Copied" : "Copy"}
      </button>
      <pre>{children}</pre>
    </div>
  );
}

export default function Writeup({
  children,
  linkifyCitations = false,
}: {
  children: string;
  linkifyCitations?: boolean;
}) {
  const raw = typeof children === "string" ? children : "";
  return (
    <ErrorBoundary name="Markdown Writeup" compact resetKeys={[raw]}>
      <Markdown
        remarkPlugins={[remarkGfm]}
        components={{
          pre: ({ children: kids }) => <CopyablePre>{kids}</CopyablePre>,
          input: ({ type, checked, ...rest }) => {
            if (type === "checkbox") {
              return (
                <input
                  type="checkbox"
                  checked={Boolean(checked)}
                  disabled
                  readOnly
                  aria-label={checked ? "Completed checklist item" : "Checklist item"}
                />
              );
            }
            return <input type={type} {...rest} />;
          },
          img: ({ src, alt }) =>
            typeof src === "string" && /^https?:/i.test(src) ? (
              <a href={src} target="_blank" rel="noopener noreferrer nofollow">
                [external image{alt ? `: ${alt}` : ""}]
              </a>
            ) : (
              <span>[image{alt ? `: ${alt}` : ""}]</span>
            ),
          a: ({ href, children: kids }) => {
            if (typeof href === "string" && href.startsWith("/")) {
              if (linkifyCitations) {
                return <CitationLink href={href}>{kids}</CitationLink>;
              }
              return <Link to={href}>{kids}</Link>;
            }
            if (typeof href === "string" && /^https?:/i.test(href)) {
              return (
                <a href={href} target="_blank" rel="noopener noreferrer nofollow">
                  {kids}
                </a>
              );
            }
            return <span>{kids}</span>;
          },
        }}
      >
        {preprocessWriteup(raw, linkifyCitations)}
      </Markdown>
    </ErrorBoundary>
  );
}
