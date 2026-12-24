import { describe, expect, it } from "vitest";
import {
  CLASS_PALETTE,
  LIGHT_CLASS_OVERRIDES,
  LIGHT_SEV_COLORS,
  SEV_COLORS,
  bountyColor,
  classColor,
  compactMoney,
  getOpticalCanvasColors,
  hexToRgba,
  sevColor,
  sourceColor,
} from "@/components/deck/palette";

function relativeLuminance(hex: string): number {
  const h = hex.replace("#", "");
  const r = parseInt(h.slice(0, 2), 16) / 255;
  const g = parseInt(h.slice(2, 4), 16) / 255;
  const b = parseInt(h.slice(4, 6), 16) / 255;
  const lin = (c: number) => (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function contrastRatio(hexA: string, hexB: string): number {
  const la = relativeLuminance(hexA);
  const lb = relativeLuminance(hexB);
  const hi = Math.max(la, lb);
  const lo = Math.min(la, lb);
  return (hi + 0.05) / (lo + 0.05);
}

describe("palette WCAG 2.1 AA contrast & optical utilities", () => {
  const lightSurfaces = ["#F6F4ED", "#EFECE2", "#E5E0D2"];
  const darkSurfaces = ["#11110E", "#171612", "#201E18"];

  it("ensures every Light Archival Vellum class color meets >= 4.5:1 on bg, panel, and raise", () => {
    const classKeys = Object.keys(CLASS_PALETTE);
    expect(classKeys.length).toBe(18);
    for (const key of classKeys) {
      const hex = LIGHT_CLASS_OVERRIDES[key];
      expect(hex, `missing light override for ${key}`).toBeDefined();
      for (const surface of lightSurfaces) {
        expect(
          contrastRatio(hex, surface),
          `Light class ${key} (${hex}) on ${surface}`,
        ).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("ensures every Dark and Light severity color meets >= 4.5:1 on respective surfaces", () => {
    for (const hex of LIGHT_SEV_COLORS) {
      for (const surface of lightSurfaces) {
        expect(contrastRatio(hex, surface)).toBeGreaterThanOrEqual(4.5);
      }
    }
    for (const hex of SEV_COLORS) {
      for (const surface of darkSurfaces) {
        expect(contrastRatio(hex, surface)).toBeGreaterThanOrEqual(4.5);
      }
    }
  });

  it("ensures semantic canvas tokens (ink, dim, signal, kev, local, amber) and CTA ink pass AA", () => {
    for (const theme of ["light", "dark"] as const) {
      const pal = getOpticalCanvasColors(theme);
      const surfaces = theme === "light" ? lightSurfaces : darkSurfaces;
      for (const key of ["ink", "dim", "signal", "kev", "local", "amber"] as const) {
        for (const surface of surfaces) {
          expect(
            contrastRatio(pal[key], surface),
            `${theme}.${key} (${pal[key]}) on ${surface}`,
          ).toBeGreaterThanOrEqual(4.5);
        }
      }
      // Primary CTA button contrast (signalInk on signal)
      expect(contrastRatio(pal.signalInk, pal.signal)).toBeGreaterThanOrEqual(4.5);
    }
  });

  it("returns theme-aware class, severity, bounty, and source colors", () => {
    expect(classColor("SSRF", "light")).toBe(LIGHT_CLASS_OVERRIDES.SSRF);
    expect(classColor("SSRF", "dark")).toBe(CLASS_PALETTE.SSRF.color);
    expect(classColor(null, "light")).toBe(LIGHT_CLASS_OVERRIDES.OTHER);
    expect(sevColor(4, "light")).toBe(LIGHT_SEV_COLORS[4]);
    expect(sevColor(99, "dark")).toBe(SEV_COLORS[4]);
    expect(bountyColor(25000, "light")).toBe("#A41C16");
    expect(bountyColor(0, "dark")).toBe("#766F5E");
    expect(sourceColor("CISA-KEV", 2, "light")).toBe("#A41C16");
    expect(sourceColor("MITRE-ATTACK", 1, "dark")).toBe("#5EC98B");
  });

  it("formats compact money and converts hex to rgba", () => {
    expect(compactMoney(0)).toBe("$0");
    expect(compactMoney(750)).toBe("$750");
    expect(compactMoney(2500)).toBe("$2.50k");
    expect(compactMoney(45000)).toBe("$45.0k");
    expect(compactMoney(1_500_000)).toBe("$1.50M");
    expect(hexToRgba("#FF622E", 0.5)).toBe("rgba(255,98,46,0.5)");
    expect(hexToRgba("bad", 0.3)).toBe("rgba(239,230,208,0.3)");
  });
});
