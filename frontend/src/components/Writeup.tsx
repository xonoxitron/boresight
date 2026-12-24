import { isValidElement, useState } from "react";
import type { ReactNode } from "react";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Link } from "react-router-dom";
import { copyText } from "@/lib/export";
import ErrorBoundary from "./ErrorBoundary";
import s from "./Writeup.module.css";

/**
 * Safe third-party Markdown renderer:
 * - Raw HTML is strictly disabled (react-markdown default without rehype-raw).
 * - Remote <img> tags are neutralized into safe outbound links so viewing a report NEVER leaks a request to an external server.
 * - Optional linkifyCitations turns `#123456` and `CVE-YYYY-NNNN` in local analyst prose into internal Boresight links.
 * - Every fenced <pre><code> block includes a 1-click Copy button.
 * - Wrapped in a compact <ErrorBoundary> so malformed corpus text never white-screens the page.
 */
export function preprocessWriteup(text: string, linkifyCitations: boolean): string {
  // Fix "##Heading" authored without a space after hashes
  let out = text.replace(/^(#{2,6})(?=[A-Za-z])/gm, "$1 ");
  if (linkifyCitations) {
    // Only linkify outside fenced code blocks
    const parts = out.split(/(```[\s\S]*?```|`[^`]+`)/g);
    out = parts
      .map((part, idx) => {
        if (idx % 2 === 1) return part;
        return part
          .replace(/(?<![\w/\[])#(\d{4,8})\b(?!\])/g, "[#$1](/report/$1)")
          .replace(/(?<![\w/\[])(CVE-\d{4}-\d{4,7})\b(?!\])/gi, (m) => `[${m.toUpperCase()}](/cve/${m.toUpperCase()})`);
      })
      .join("");
  }
  return out;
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
