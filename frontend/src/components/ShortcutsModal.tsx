import { useRef } from "react";
import { useFocusTrap } from "@/lib/useFocusTrap";
import s from "./ShortcutsModal.module.css";

const GROUPS: { title: string; items: { keys: string[]; label: string }[] }[] = [
  {
    title: "Command Deck Lenses",
    items: [
      { keys: ["1"], label: "Semantic Vector Atlas (2D Int8 cosine projection)" },
      { keys: ["2"], label: "Optical Polar Dial (18-class radial taxonomy)" },
      { keys: ["3"], label: "Attack Chains & Bypass Regressions" },
      { keys: ["4"], label: "Programs Matrix (bounties, hit rates, Chaos surfaces)" },
      { keys: ["5"], label: "CVE / KEV / EPSS Risk Landscape" },
    ],
  },
  {
    title: "Global Operator Controls",
    items: [
      { keys: ["Cmd+K", "F", "/"], label: "Open Hybrid Int8 + FTS5 Search modal (works everywhere)" },
      { keys: ["A"], label: "Toggle Local ASMIE Analyst Drawer (on Command Deck)" },
      { keys: ["T"], label: "Toggle Dark Obsidian / Light Archival Vellum optical theme" },
      { keys: ["?"], label: "Open or close this Keyboard Shortcuts cheat-sheet" },
      { keys: ["Esc"], label: "Close modal / drawer / intelligence rail, or step out of focused class" },
    ],
  },
  {
    title: "Optical Viewport Zoom & Selection",
    items: [
      { keys: ["+"], label: "Zoom in on Semantic, Chains, or CVE Risk lens" },
      { keys: ["-"], label: "Zoom out on Semantic, Chains, or CVE Risk lens" },
      { keys: ["0"], label: "Reset viewport zoom and pan to optical zero" },
      { keys: ["Shift+Drag"], label: "Lasso multi-select semantic neighborhood on Semantic Atlas" },
    ],
  },
];

export default function ShortcutsModal({ onClose }: { onClose: () => void }) {
  const boxRef = useRef<HTMLDivElement>(null);
  useFocusTrap(boxRef, true, onClose);

  return (
    <div
      className={s.backdrop}
      role="dialog"
      aria-modal="true"
      aria-label="Keyboard Shortcuts"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={s.box} ref={boxRef} tabIndex={-1}>
        <header className={s.head}>
          <div>
            <p className={s.eyebrow}>OPTICAL INSTRUMENT CONTROLS</p>
            <h2>Keyboard Shortcuts</h2>
          </div>
          <button type="button" className={s.close} onClick={onClose} aria-label="Esc: Close shortcuts">
            Esc
          </button>
        </header>

        <div className={s.body} tabIndex={0}>
          {GROUPS.map((g) => (
            <section key={g.title} className={s.group}>
              <h3>{g.title}</h3>
              <ul className={s.list}>
                {g.items.map((item) => (
                  <li key={item.label} className={s.row}>
                    <span className={s.keys}>
                      {item.keys.map((k, idx) => (
                        <span key={k} className={s.keyWrap}>
                          {idx > 0 && <span className={s.or}>/</span>}
                          <kbd>{k}</kbd>
                        </span>
                      ))}
                    </span>
                    <span className={s.desc}>{item.label}</span>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>

        <footer className={s.foot}>
          <span>Deep-link Command Deck state via ?lens= &middot; ?class= &middot; ?program= &middot; ?report= &middot; ?cve=</span>
          <span>100% offline</span>
        </footer>
      </div>
    </div>
  );
}
