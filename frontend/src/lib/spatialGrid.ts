/**
 * Deterministic O(1) 2D uniform-grid spatial index for high-density canvas lenses.
 * Replaces O(N) per-pointermove linear scans over 10K-20K points with instant cell lookups
 * and fast rectangular lasso range queries.
 */

export type SpatialPoint<T> = {
  x: number;
  y: number;
  item: T;
};

export class SpatialGrid<T> {
  readonly minX: number;
  readonly maxX: number;
  readonly minY: number;
  readonly maxY: number;
  readonly cols: number;
  readonly rows: number;
  private readonly invW: number;
  private readonly invH: number;
  private readonly buckets: SpatialPoint<T>[][];

  constructor(
    points: SpatialPoint<T>[],
    bounds?: { minX: number; maxX: number; minY: number; maxY: number },
    cols = 64,
    rows = 64,
  ) {
    this.cols = Math.max(4, cols);
    this.rows = Math.max(4, rows);

    if (bounds) {
      this.minX = bounds.minX;
      this.maxX = bounds.maxX > bounds.minX ? bounds.maxX : bounds.minX + 1;
      this.minY = bounds.minY;
      this.maxY = bounds.maxY > bounds.minY ? bounds.maxY : bounds.minY + 1;
    } else if (points.length > 0) {
      let loX = Infinity;
      let hiX = -Infinity;
      let loY = Infinity;
      let hiY = -Infinity;
      for (let i = 0; i < points.length; i++) {
        const pt = points[i];
        if (pt.x < loX) loX = pt.x;
        if (pt.x > hiX) hiX = pt.x;
        if (pt.y < loY) loY = pt.y;
        if (pt.y > hiY) hiY = pt.y;
      }
      this.minX = loX - 1e-6;
      this.maxX = hiX > loX ? hiX + 1e-6 : loX + 1;
      this.minY = loY - 1e-6;
      this.maxY = hiY > loY ? hiY + 1e-6 : loY + 1;
    } else {
      this.minX = -1;
      this.maxX = 1;
      this.minY = -1;
      this.maxY = 1;
    }

    this.invW = this.cols / (this.maxX - this.minX);
    this.invH = this.rows / (this.maxY - this.minY);
    this.buckets = new Array(this.cols * this.rows);

    for (let i = 0; i < points.length; i++) {
      const pt = points[i];
      const idx = this.cellIndex(pt.x, pt.y);
      const bucket = this.buckets[idx];
      if (bucket) bucket.push(pt);
      else this.buckets[idx] = [pt];
    }
  }

  private colOf(x: number): number {
    const c = Math.floor((x - this.minX) * this.invW);
    return c < 0 ? 0 : c >= this.cols ? this.cols - 1 : c;
  }

  private rowOf(y: number): number {
    const r = Math.floor((y - this.minY) * this.invH);
    return r < 0 ? 0 : r >= this.rows ? this.rows - 1 : r;
  }

  private cellIndex(x: number, y: number): number {
    return this.rowOf(y) * this.cols + this.colOf(x);
  }

  /** Return all items inside world-space axis-aligned bounding box [x0..x1] x [y0..y1]. */
  queryRect(x0: number, y0: number, x1: number, y1: number): SpatialPoint<T>[] {
    const loX = Math.min(x0, x1);
    const hiX = Math.max(x0, x1);
    const loY = Math.min(y0, y1);
    const hiY = Math.max(y0, y1);

    if (hiX < this.minX || loX > this.maxX || hiY < this.minY || loY > this.maxY) {
      return [];
    }

    const c0 = this.colOf(loX);
    const c1 = this.colOf(hiX);
    const r0 = this.rowOf(loY);
    const r1 = this.rowOf(hiY);

    const out: SpatialPoint<T>[] = [];
    for (let r = r0; r <= r1; r++) {
      const rowOff = r * this.cols;
      for (let c = c0; c <= c1; c++) {
        const bucket = this.buckets[rowOff + c];
        if (!bucket) continue;
        for (let i = 0; i < bucket.length; i++) {
          const pt = bucket[i];
          if (pt.x >= loX && pt.x <= hiX && pt.y >= loY && pt.y <= hiY) {
            out.push(pt);
          }
        }
      }
    }
    return out;
  }

  /** Return all candidate items within world-space half-extents (rx, ry) around (wx, wy). */
  queryWindow(wx: number, wy: number, rx: number, ry: number): SpatialPoint<T>[] {
    return this.queryRect(wx - rx, wy - ry, wx + rx, wy + ry);
  }
}

/**
 * Deterministic priority rank for SemanticMapPoint tie-breaking when overlapping points
 * sit within the same hit tolerance:
 * CISA KEV (kind === 2) > Lateral intel (kind === 1) > higher votes/bounty H1 reports (kind === 0).
 */
export function semanticHitPriority(pt: { kind: number; votes?: number; bounty?: number }): number {
  if (pt.kind === 2) return 1_000_000_000;
  if (pt.kind === 1) return 500_000_000;
  return (pt.votes ?? 0) * 1000 + Math.min(999, Math.round((pt.bounty ?? 0) / 100));
}
