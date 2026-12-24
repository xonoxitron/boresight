import { describe, expect, it } from "vitest";
import { squarifyLayout } from "@/components/deck/ProgramsLens";

describe("ProgramsLens squarifyLayout treemap math", () => {
  it("conserves total area and keeps every tile strictly inside bounds", () => {
    const items = [
      { row: { name: "Shopify" }, value: 500 },
      { row: { name: "GitLab" }, value: 320 },
      { row: { name: "Uber" }, value: 210 },
      { row: { name: "HackerOne" }, value: 140 },
      { row: { name: "Twitter" }, value: 90 },
      { row: { name: "ZeroVal" }, value: 0 },
      { row: { name: "NegVal" }, value: -10 },
    ];
    const bounds = { x: 10, y: 20, w: 800, h: 500 };
    const tiles = squarifyLayout(items, bounds);

    expect(tiles).toHaveLength(5);
    let areaSum = 0;
    for (const t of tiles) {
      expect(t.w).toBeGreaterThan(0);
      expect(t.h).toBeGreaterThan(0);
      expect(t.x).toBeGreaterThanOrEqual(bounds.x - 1e-6);
      expect(t.y).toBeGreaterThanOrEqual(bounds.y - 1e-6);
      expect(t.x + t.w).toBeLessThanOrEqual(bounds.x + bounds.w + 1e-6);
      expect(t.y + t.h).toBeLessThanOrEqual(bounds.y + bounds.h + 1e-6);
      areaSum += t.w * t.h;
    }
    expect(areaSum).toBeCloseTo(bounds.w * bounds.h, 3);
  });

  it("returns empty array when bounds or values are non-positive", () => {
    expect(squarifyLayout([], { x: 0, y: 0, w: 400, h: 300 })).toEqual([]);
    expect(squarifyLayout([{ row: { name: "A" }, value: 10 }], { x: 0, y: 0, w: 0, h: 300 })).toEqual([]);
    expect(squarifyLayout([{ row: { name: "A" }, value: 0 }], { x: 0, y: 0, w: 400, h: 300 })).toEqual([]);
  });
});
