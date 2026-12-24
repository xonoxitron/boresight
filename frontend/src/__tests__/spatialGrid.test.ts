import { describe, expect, it } from "vitest";
import { SpatialGrid, semanticHitPriority } from "@/lib/spatialGrid";

describe("SpatialGrid O(1) 2D uniform-grid hit-test & lasso range queries", () => {
  it("finds points inside a world window and rectangular lasso accurately", () => {
    const pts = [
      { x: -0.8, y: -0.5, item: { id: "a", kind: 0, votes: 10, bounty: 500 } },
      { x: 0.1, y: 0.15, item: { id: "b", kind: 0, votes: 50, bounty: 2000 } },
      { x: 0.11, y: 0.16, item: { id: "c", kind: 2, votes: 0, bounty: 0 } },
      { x: 0.9, y: 0.85, item: { id: "d", kind: 1, votes: 0, bounty: 0 } },
    ];
    const grid = new SpatialGrid(pts, { minX: -1.1, maxX: 1.1, minY: -1.1, maxY: 1.1 }, 32, 32);

    const near = grid.queryWindow(0.105, 0.155, 0.05, 0.05);
    expect(near.map((p) => p.item.id).sort()).toEqual(["b", "c"]);

    // Reversed lasso coordinates (drag right-to-left, bottom-to-top) still work
    const lasso = grid.queryRect(0.95, 0.9, 0.05, 0.1);
    expect(lasso.map((p) => p.item.id).sort()).toEqual(["b", "c", "d"]);

    // Completely out of bounds returns empty without throwing
    expect(grid.queryRect(5, 5, 6, 6)).toEqual([]);
  });

  it("handles empty datasets and auto-computed bounds", () => {
    const empty = new SpatialGrid<{ id: string }>([]);
    expect(empty.queryWindow(0, 0, 1, 1)).toEqual([]);

    const single = new SpatialGrid([{ x: 42, y: -7, item: { id: "solo" } }]);
    const hits = single.queryWindow(42, -7, 0.5, 0.5);
    expect(hits).toHaveLength(1);
    expect(hits[0].item.id).toBe("solo");
  });

  it("enforces deterministic KEV > Lateral > higher votes/bounty tie-breaking", () => {
    const kev = { kind: 2, votes: 0, bounty: 0 };
    const lateral = { kind: 1, votes: 0, bounty: 0 };
    const highVotes = { kind: 0, votes: 120, bounty: 500 };
    const highBounty = { kind: 0, votes: 120, bounty: 15000 };
    const lowReport = { kind: 0, votes: 5, bounty: 100 };

    expect(semanticHitPriority(kev)).toBeGreaterThan(semanticHitPriority(lateral));
    expect(semanticHitPriority(lateral)).toBeGreaterThan(semanticHitPriority(highBounty));
    expect(semanticHitPriority(highBounty)).toBeGreaterThan(semanticHitPriority(highVotes));
    expect(semanticHitPriority(highVotes)).toBeGreaterThan(semanticHitPriority(lowReport));
  });
});
