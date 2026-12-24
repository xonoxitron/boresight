/** Canonical Boresight optical-calibration reticle mark (docs/BRANDING.md §3.3). */
export default function BoresightMark({ size = 24 }: { size?: number }) {
  return (
    <svg
      viewBox="0 0 32 32"
      width={size}
      height={size}
      fill="none"
      aria-hidden="true"
      focusable="false"
      style={{ flex: "none", display: "block" }}
    >
      <circle cx="16" cy="16" r="13" stroke="currentColor" strokeOpacity="0.35" strokeWidth="1" />
      <circle
        cx="16"
        cy="16"
        r="6.5"
        stroke="currentColor"
        strokeWidth="1.25"
        strokeDasharray="6.2 4.01"
        strokeDashoffset="3.1"
      />
      <path
        d="M16 1.5V6.5M16 25.5V30.5M1.5 16H6.5M25.5 16H30.5"
        stroke="currentColor"
        strokeWidth="1.25"
      />
      <circle cx="16" cy="16" r="2" fill="var(--signal)" />
    </svg>
  );
}
