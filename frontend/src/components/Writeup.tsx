import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { Link } from "react-router-dom";

/**
 * Safe third-party Markdown renderer:
 * - Raw HTML is strictly disabled (react-markdown default without rehype-raw).
 * - Remote <img> tags are neutralized into safe outbound links so viewing a report NEVER leaks a request to an external server.
 * - Optional linkifyCitations turns `#123456` and `CVE-YYYY-NNNN` in local analyst prose into internal Boresight links.
 */
function preprocess(text: string, linkifyCitations: boolean): string {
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

export default function Writeup({
  children,
  linkifyCitations = false,
}: {
  children: string;
  linkifyCitations?: boolean;
}) {
  return (
    <Markdown
      remarkPlugins={[remarkGfm]}
      components={{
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
      {preprocess(children || "", linkifyCitations)}
    </Markdown>
  );
}
