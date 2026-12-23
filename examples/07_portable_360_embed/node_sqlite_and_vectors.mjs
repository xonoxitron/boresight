#!/usr/bin/env node
/**
 * 07 / Node.js 25 Zero-Dependency Portable Pack Consumer
 *
 * Uses ONLY Node.js built-ins (`node:sqlite`, `node:fs`, `node:crypto`,
 * `node:path`, `node:perf_hooks`) — ZERO npm dependencies!
 *
 * Demonstrates:
 *   1. Reading `manifest.json` and verifying SHA-256 checksums of pack files
 *   2. Querying standalone `data/portable/latest/boresight.db` via `node:sqlite`:
 *      - FTS5 BM25 search across 15,316 HackerOne disclosures
 *      - 11-source lateral infosec breakdown + source-filtered FTS5 search
 *   3. Loading raw symmetric Int8 matrices (`vectors/reports.i8.bin`,
 *      `reports.scales.f32.bin`, `reports.norms.f32.bin`, `reports.ids.json`)
 *      and running native JS Int8 cosine nearest-neighbor search, enriched from SQLite.
 *
 * Usage:
 *   node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs
 *   node examples/07_portable_360_embed/node_sqlite_and_vectors.mjs --report-id 341876 --top-k 8 --source MITRE-ATTACK
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { DatabaseSync } from "node:sqlite";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");

function parseArgs(argv) {
  const opts = {
    packDir: path.join(REPO_ROOT, "data", "portable", "latest"),
    query: "SSRF metadata 169.254",
    source: "OWASP-CheatSheets",
    sourceQuery: "SSRF allowlist",
    reportId: 341876,
    topK: 6,
    fastVerify: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--pack" && argv[i + 1]) opts.packDir = path.resolve(argv[++i]);
    else if (a === "--query" && argv[i + 1]) opts.query = argv[++i];
    else if (a === "--source" && argv[i + 1]) opts.source = argv[++i];
    else if (a === "--source-query" && argv[i + 1]) opts.sourceQuery = argv[++i];
    else if (a === "--report-id" && argv[i + 1]) opts.reportId = Number(argv[++i]);
    else if (a === "--top-k" && argv[i + 1]) opts.topK = Math.max(1, Number(argv[++i]));
    else if (a === "--fast") opts.fastVerify = true;
    else if (a === "-h" || a === "--help") {
      console.log(
        "Usage: node node_sqlite_and_vectors.mjs [--pack DIR] [--query TEXT] " +
          "[--source NAME] [--source-query TEXT] [--report-id ID] [--top-k N] [--fast]"
      );
      process.exit(0);
    }
  }
  return opts;
}

function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const fd = fs.openSync(filePath, "r");
  const buf = Buffer.allocUnsafe(1 << 20);
  try {
    while (true) {
      const n = fs.readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      hash.update(buf.subarray(0, n));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest("hex");
}

function bufferToFloat32Array(buf) {
  if (buf.byteLength % 4 !== 0) {
    throw new Error(`Float32 buffer length ${buf.byteLength} is not a multiple of 4`);
  }
  if (buf.byteOffset % 4 === 0) {
    return new Float32Array(buf.buffer, buf.byteOffset, buf.byteLength / 4);
  }
  const copy = new Uint8Array(buf.byteLength);
  copy.set(buf);
  return new Float32Array(copy.buffer);
}

function buildFtsExpr(raw) {
  const tokens = raw
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, " ")
    .trim()
    .split(/\s+/)
    .filter((w) => w.length >= 2);
  if (tokens.length === 0) return "";
  return tokens.map((w) => `"${w}"`).join(" AND ");
}

function trunc(s, n) {
  if (!s) return "";
  const clean = String(s).replace(/\s+/g, " ").trim();
  return clean.length > n ? `${clean.slice(0, n - 1)}…` : clean;
}

function main() {
  const opts = parseArgs(process.argv.slice(2));
  const manifestPath = path.join(opts.packDir, "manifest.json");
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`manifest.json not found under ${opts.packDir}`);
  }

  console.log("=== Boresight 360° Portable Pack — Node.js 25 Zero-Dep Demo ===");
  console.log(`Node runtime : ${process.version} (built-in node:sqlite, 0 npm deps)`);
  console.log(`Pack path    : ${opts.packDir}`);

  // -------------------------------------------------------------------------
  // 1. Verify manifest.json & SHA-256 checksums
  // -------------------------------------------------------------------------
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  const filesMap = manifest.files || {};
  const entries = Object.entries(filesMap);
  const tVerify0 = performance.now();
  let verified = 0;
  let skippedLarge = 0;

  for (const [rel, meta] of entries) {
    const abs = path.join(opts.packDir, rel);
    if (!fs.existsSync(abs)) {
      throw new Error(`Missing pack file: ${rel}`);
    }
    const stat = fs.statSync(abs);
    if (stat.size !== meta.bytes) {
      throw new Error(`Size mismatch for ${rel}: expected ${meta.bytes}, got ${stat.size}`);
    }
    if (opts.fastVerify && rel === "boresight.db") {
      skippedLarge++;
      continue;
    }
    const digest = sha256File(abs);
    if (digest !== meta.sha256) {
      throw new Error(`SHA-256 mismatch for ${rel}: expected ${meta.sha256}, got ${digest}`);
    }
    verified++;
  }
  const verifyMs = (performance.now() - tVerify0).toFixed(1);
  console.log(
    `\n[1/3] Manifest verified : pack_id=${manifest.pack_id} | schema=${manifest.schema}\n` +
      `      SHA-256 checked   : ${verified}/${entries.length} files OK` +
      (skippedLarge ? ` (${skippedLarge} skipped via --fast)` : " (ALL files verified)") +
      ` in ${verifyMs} ms`
  );
  console.log(
    `      Embedder          : ${manifest.embedder?.model_id} (${manifest.embedder?.dim}d, ${manifest.embedder?.dtype})`
  );

  // -------------------------------------------------------------------------
  // 2. Query standalone boresight.db via built-in node:sqlite (read-only)
  // -------------------------------------------------------------------------
  const dbPath = path.join(opts.packDir, "boresight.db");
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const counts = db
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM reports) AS reports,
           (SELECT COUNT(*) FROM sections) AS sections,
           (SELECT COUNT(*) FROM techniques) AS techniques,
           (SELECT COUNT(*) FROM cves) AS cves,
           (SELECT COUNT(*) FROM report_embeddings) AS report_vecs`
      )
      .get();

    console.log(
      `\n[2/3] Standalone SQLite (node:sqlite read-only): ` +
        `${counts.reports} reports | ${counts.sections} sections | ` +
        `${counts.techniques} lateral entries | ${counts.cves} CVEs | ${counts.report_vecs} report Int8 vecs`
    );

    // 2a. FTS5 BM25 query over HackerOne reports
    const ftsExpr = buildFtsExpr(opts.query);
    const tFts0 = performance.now();
    const ftsHits = db
      .prepare(
        `SELECT r.id, COALESCE(r.program_name, r.program, 'Unknown') AS program,
                COALESCE(r.severity, '-') AS severity,
                COALESCE(r.bounty, r.bounty_amount, 0) AS bounty,
                r.title,
                ROUND(-bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0), 2) AS bm25_score
         FROM reports_fts
         JOIN reports r ON r.id = reports_fts.rowid
         WHERE reports_fts MATCH ?
         ORDER BY bm25(reports_fts, 10.0, 4.0, 4.0, 2.0, 1.0)
         LIMIT 5`
      )
      .all(ftsExpr);
    const ftsMs = (performance.now() - tFts0).toFixed(2);

    console.log(`\n  FTS5 BM25 search (${ftsExpr}) — ${ftsHits.length} hits in ${ftsMs} ms:`);
    for (const h of ftsHits) {
      const bountyStr = h.bounty > 0 ? `$${Number(h.bounty).toLocaleString("en-US")}` : "-";
      console.log(
        `    #${String(h.id).padEnd(7)} | ${trunc(h.program, 16).padEnd(16)} | ` +
          `${String(h.severity).padEnd(8)} | ${bountyStr.padStart(8)} | ` +
          `bm25=${String(h.bm25_score).padStart(6)} | ${trunc(h.title, 52)}`
      );
    }

    // 2b. 11 lateral infosec sources summary + source-filtered FTS5 search
    const sources = db
      .prepare(
        `SELECT source, COUNT(*) AS entries, COUNT(DISTINCT topic) AS topics
         FROM techniques
         GROUP BY source
         ORDER BY entries DESC, source`
      )
      .all();

    console.log(`\n  Lateral Infosec Sources (${sources.length} sources in techniques table):`);
    console.log(
      "    " +
        sources.map((s) => `${s.source}:${s.entries}`).join(" | ")
    );

    const techExpr = buildFtsExpr(opts.sourceQuery);
    const techHits = db
      .prepare(
        `SELECT t.id, t.source, t.topic, t.path, COALESCE(t.class_id, '-') AS class_id,
                ROUND(-bm25(techniques_fts, 4.0, 2.0, 1.0), 2) AS bm25_score
         FROM techniques_fts
         JOIN techniques t ON t.id = techniques_fts.rowid
         WHERE techniques_fts MATCH ? AND t.source = ?
         ORDER BY bm25(techniques_fts, 4.0, 2.0, 1.0)
         LIMIT 5`
      )
      .all(techExpr, opts.source);

    console.log(
      `\n  Lateral FTS5 search (source=${opts.source}, query=${techExpr}) — ${techHits.length} hits:`
    );
    for (const t of techHits) {
      console.log(
        `    tech:${String(t.id).padEnd(5)} | ${String(t.class_id).padEnd(6)} | ` +
          `bm25=${String(t.bm25_score).padStart(6)} | ${trunc(t.topic, 26)} -> ${trunc(t.path, 48)}`
      );
    }

    // -----------------------------------------------------------------------
    // 3. Native JS Int8 vector nearest-neighbor search (reports.i8.bin + scales)
    // -----------------------------------------------------------------------
    const vecDir = path.join(opts.packDir, "vectors");
    const idsMeta = JSON.parse(fs.readFileSync(path.join(vecDir, "reports.ids.json"), "utf8"));
    const i8Buf = fs.readFileSync(path.join(vecDir, "reports.i8.bin"));
    const scalesBuf = fs.readFileSync(path.join(vecDir, "reports.scales.f32.bin"));
    const normsBuf = fs.readFileSync(path.join(vecDir, "reports.norms.f32.bin"));

    const dim = Number(idsMeta.dim);
    const count = Number(idsMeta.count);
    const ids = idsMeta.ids;
    const mat = new Int8Array(i8Buf.buffer, i8Buf.byteOffset, i8Buf.byteLength);
    const scales = bufferToFloat32Array(scalesBuf);
    const norms = bufferToFloat32Array(normsBuf);

    if (mat.length !== count * dim || scales.length !== count || norms.length !== count) {
      throw new Error(
        `Vector file dimension mismatch: mat=${mat.length} scales=${scales.length} norms=${norms.length} expected=${count}x${dim}`
      );
    }

    let qIdx = ids.indexOf(opts.reportId);
    if (qIdx < 0) {
      console.warn(`  [warn] Report #${opts.reportId} not in reports.ids.json; falling back to row 0`);
      qIdx = 0;
    }
    const resolvedReportId = ids[qIdx];
    const qOff = qIdx * dim;
    const qScale = scales[qIdx];
    const qNorm = norms[qIdx];

    // Copy query vector to a small tight TypedArray for fast inner loop
    const qVec = new Int8Array(dim);
    for (let d = 0; d < dim; d++) qVec[d] = mat[qOff + d];

    // Warm up JIT once, then time 10 full scans over all 15,316 x 384 Int8 vectors
    const scoresNorm = new Float32Array(count);
    const scoresScale = new Float32Array(count);

    function scanOnce() {
      const invQNorm = 1.0 / qNorm;
      for (let i = 0; i < count; i++) {
        const base = i * dim;
        let dot = 0;
        for (let d = 0; d < dim; d += 8) {
          dot +=
            mat[base + d] * qVec[d] +
            mat[base + d + 1] * qVec[d + 1] +
            mat[base + d + 2] * qVec[d + 2] +
            mat[base + d + 3] * qVec[d + 3] +
            mat[base + d + 4] * qVec[d + 4] +
            mat[base + d + 5] * qVec[d + 5] +
            mat[base + d + 6] * qVec[d + 6] +
            mat[base + d + 7] * qVec[d + 7];
        }
        scoresNorm[i] = (dot * invQNorm) / norms[i];
        scoresScale[i] = dot * qScale * scales[i];
      }
    }

    scanOnce(); // warmup
    const ITERS = 10;
    const tVec0 = performance.now();
    for (let it = 0; it < ITERS; it++) scanOnce();
    const avgMs = (performance.now() - tVec0) / ITERS;

    // Extract top-K indices (including query itself at rank 0 so self-cosine = 1.0000 is visible)
    const topK = [];
    for (let i = 0; i < count; i++) {
      const s = scoresNorm[i];
      if (topK.length < opts.topK) {
        topK.push({ idx: i, cosNorm: s, cosScale: scoresScale[i] });
        if (topK.length === opts.topK) topK.sort((a, b) => b.cosNorm - a.cosNorm);
      } else if (s > topK[topK.length - 1].cosNorm) {
        topK[topK.length - 1] = { idx: i, cosNorm: s, cosScale: scoresScale[i] };
        for (let j = topK.length - 1; j > 0 && topK[j].cosNorm > topK[j - 1].cosNorm; j--) {
          const tmp = topK[j - 1];
          topK[j - 1] = topK[j];
          topK[j] = tmp;
        }
      }
    }
    topK.sort((a, b) => b.cosNorm - a.cosNorm);

    let maxQuantDelta = 0;
    for (let i = 0; i < count; i++) {
      const diff = Math.abs(scoresNorm[i] - scoresScale[i]);
      if (diff > maxQuantDelta) maxQuantDelta = diff;
    }

    const fetchRep = db.prepare(
      `SELECT id, COALESCE(program_name, program, 'Unknown') AS program,
              COALESCE(severity, '-') AS severity,
              COALESCE(weakness, weakness_guess, '-') AS weakness,
              title
       FROM reports WHERE id = ?`
    );

    const anchor = fetchRep.get(resolvedReportId);
    console.log(
      `\n[3/3] Native JS Int8 Cosine Search (${count.toLocaleString("en-US")} x ${dim}d reports.i8.bin):`
    );
    console.log(
      `      Anchor report : #${resolvedReportId} (${anchor?.program}) — ${trunc(anchor?.title, 66)}`
    );
    console.log(
      `      Latency       : ${avgMs.toFixed(2)} ms/query (${Math.round((count / avgMs) * 1000).toLocaleString("en-US")} vec/s) | max |cos_norm - cos_scale| = ${maxQuantDelta.toFixed(5)}`
    );
    console.log("\n  Rank | Report   | cos(norm) | cos(scale) | Program          | Severity | Title");
    console.log("  -----+----------+-----------+------------+------------------+----------+-------------------------------------------");
    topK.forEach((hit, rank) => {
      const rid = ids[hit.idx];
      const row = fetchRep.get(rid);
      console.log(
        `  ${String(rank + 1).padStart(4)} | #${String(rid).padEnd(7)} | ` +
          `${hit.cosNorm.toFixed(4).padStart(9)} | ${hit.cosScale.toFixed(4).padStart(10)} | ` +
          `${trunc(row?.program || "-", 16).padEnd(16)} | ${String(row?.severity || "-").padEnd(8)} | ` +
          `${trunc(row?.title || "-", 48)}`
      );
    });
  } finally {
    db.close();
  }
}

main();
