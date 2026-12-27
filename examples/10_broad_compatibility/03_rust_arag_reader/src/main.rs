//! 10 / Pure Rust Zero-Crate `ARAG v1` Reader, SHA-256 Verifier & Int8 Top-K Search
//!
//! Zero external crates (100% Rust stdlib, compiles and runs 100% offline).
//! Parses Boresight's 64-byte-aligned `data/portable/latest/vectors/asmie_rag_v1.bin`:
//!   - [0..64)                    Header (64 B, Little-Endian)
//!   - [64..64+64*n_scopes)       Scope directory (64 B per entry)
//!   - [data_offset..EOF-32)      64-byte-aligned ids(u64), q(i8), scales(f32), norms(f32)
//!   - [EOF-32..EOF)              Trailing 32-byte FIPS 180-4 SHA-256 over [0..EOF-32)
//!
//! Build & run (keeps repo tree clean of build artifacts):
//!   cargo run --release --manifest-path examples/10_broad_compatibility/03_rust_arag_reader/Cargo.toml \
//!     --target-dir /tmp/boresight-rust-arag -- --scope reports --query-id 341876 --top-k 8 --iters 50

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process;
use std::time::Instant;

const ARAG_HEADER_SIZE: usize = 64;
const ARAG_DIR_ENTRY_SIZE: usize = 64;
const ARAG_FLAG_HAS_SHA256: u32 = 1 << 1;
const MAX_SCOPES: u32 = 16;

// ---------------- Pure-Rust FIPS 180-4 SHA-256 (zero external crates) ----------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (slot, chunk) in w.iter_mut().take(16).zip(block.chunks_exact(4)) {
        *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;

    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

fn sha256_compute(data: &[u8]) -> [u8; 32] {
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        let block: &[u8; 64] = chunk.try_into().expect("64-byte chunk");
        sha256_compress(&mut state, block);
    }

    let rem = chunks.remainder();
    let mut tail = [0u8; 64];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;

    if rem.len() >= 56 {
        sha256_compress(&mut state, &tail);
        tail = [0u8; 64];
    }

    let bit_len = (data.len() as u64).wrapping_mul(8);
    tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &tail);

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hex_prefix(bytes: &[u8], count: usize) -> String {
    let n = count.min(bytes.len());
    let mut s = String::with_capacity(n * 2);
    for b in &bytes[..n] {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

// ---------------- Little-Endian Binary Helpers & ARAG Structs ----------------

fn rd_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn rd_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn rd_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn rd_f32_le(buf: &[u8], off: usize) -> f32 {
    f32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn c_string(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

struct AragHeader {
    magic: String,
    version: u16,
    header_size: u16,
    dim: u32,
    n_scopes: u32,
    flags: u32,
    total_vectors: u64,
    dir_offset: u64,
    data_offset: u64,
    model_tag: String,
}

struct AragScope {
    name: String,
    count: u64,
    ids_offset: u64,
    q_offset: u64,
    scales_offset: u64,
    norms_offset: u64,
}

#[derive(Clone, Copy)]
struct TopKHit {
    row: usize,
    id_u64: u64,
    cos_norm: f32,
    cos_scale: f32,
}

#[inline(always)]
fn dot_i8_vec(a: &[i8], b: &[i8]) -> i32 {
    let mut acc0: i32 = 0;
    let mut acc1: i32 = 0;
    let mut acc2: i32 = 0;
    let mut acc3: i32 = 0;

    let a_chunks = a.chunks_exact(8);
    let b_chunks = b.chunks_exact(8);
    let a_rem = a_chunks.remainder();
    let b_rem = b_chunks.remainder();

    for (ac, bc) in a_chunks.zip(b_chunks) {
        acc0 += (ac[0] as i32) * (bc[0] as i32);
        acc1 += (ac[1] as i32) * (bc[1] as i32);
        acc2 += (ac[2] as i32) * (bc[2] as i32);
        acc3 += (ac[3] as i32) * (bc[3] as i32);
        acc0 += (ac[4] as i32) * (bc[4] as i32);
        acc1 += (ac[5] as i32) * (bc[5] as i32);
        acc2 += (ac[6] as i32) * (bc[6] as i32);
        acc3 += (ac[7] as i32) * (bc[7] as i32);
    }

    let mut acc = (acc0 + acc1) + (acc2 + acc3);
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        acc += (x as i32) * (y as i32);
    }
    acc
}

fn insert_topk(hits: &mut Vec<TopKHit>, k: usize, cand: TopKHit) {
    if hits.len() < k {
        hits.push(cand);
        let mut pos = hits.len() - 1;
        while pos > 0 && hits[pos].cos_norm > hits[pos - 1].cos_norm {
            hits.swap(pos, pos - 1);
            pos -= 1;
        }
    } else if cand.cos_norm > hits[k - 1].cos_norm {
        hits[k - 1] = cand;
        let mut pos = k - 1;
        while pos > 0 && hits[pos].cos_norm > hits[pos - 1].cos_norm {
            hits.swap(pos, pos - 1);
            pos -= 1;
        }
    }
}

fn resolve_default_arag() -> Option<PathBuf> {
    let candidates = [
        "data/portable/latest/vectors/asmie_rag_v1.bin",
        "../../data/portable/latest/vectors/asmie_rag_v1.bin",
        "../../../data/portable/latest/vectors/asmie_rag_v1.bin",
    ];
    for c in candidates {
        let p = Path::new(c);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    None
}

struct CliOpts {
    arag_path: Option<PathBuf>,
    scope: String,
    query_id: u64,
    row_override: Option<usize>,
    top_k: usize,
    iters: usize,
}

fn parse_args() -> CliOpts {
    let mut opts = CliOpts {
        arag_path: None,
        scope: "reports".to_string(),
        query_id: 341876,
        row_override: None,
        top_k: 8,
        iters: 50,
    };

    let args: Vec<String> = env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                println!(
                    "Usage: boresight-arag-reader [--arag PATH] [--scope NAME] [--query-id U64] [--row IDX] [--top-k K] [--iters N]"
                );
                process::exit(0);
            }
            "--arag" if i + 1 < args.len() => {
                opts.arag_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--scope" if i + 1 < args.len() => {
                opts.scope = args[i + 1].clone();
                i += 2;
            }
            "--query-id" if i + 1 < args.len() => {
                opts.query_id = args[i + 1].parse().unwrap_or_else(|_| {
                    eprintln!("Error: invalid --query-id: {}", args[i + 1]);
                    process::exit(2);
                });
                i += 2;
            }
            "--row" if i + 1 < args.len() => {
                opts.row_override = Some(args[i + 1].parse().unwrap_or_else(|_| {
                    eprintln!("Error: invalid --row: {}", args[i + 1]);
                    process::exit(2);
                }));
                i += 2;
            }
            "--top-k" if i + 1 < args.len() => {
                opts.top_k = args[i + 1].parse::<usize>().unwrap_or(8).clamp(1, 64);
                i += 2;
            }
            "--iters" if i + 1 < args.len() => {
                opts.iters = args[i + 1].parse::<usize>().unwrap_or(50).max(1);
                i += 2;
            }
            other if !other.starts_with('-') && opts.arag_path.is_none() => {
                opts.arag_path = Some(PathBuf::from(other));
                i += 1;
            }
            other => {
                eprintln!("Error: unknown option '{}'", other);
                process::exit(2);
            }
        }
    }
    opts
}

fn main() {
    let opts = parse_args();
    let arag_path = opts.arag_path.or_else(resolve_default_arag).unwrap_or_else(|| {
        eprintln!("Error: could not locate data/portable/latest/vectors/asmie_rag_v1.bin; pass --arag PATH.");
        process::exit(1);
    });

    let raw = fs::read(&arag_path).unwrap_or_else(|e| {
        eprintln!("Error reading {}: {}", arag_path.display(), e);
        process::exit(1);
    });
    if raw.len() < ARAG_HEADER_SIZE + 32 {
        eprintln!("Error: ARAG file too small ({} bytes)", raw.len());
        process::exit(1);
    }

    // 1. Parse 64-byte ARAG v1 header
    let hdr = AragHeader {
        magic: String::from_utf8_lossy(&raw[0..4]).into_owned(),
        version: rd_u16_le(&raw, 4),
        header_size: rd_u16_le(&raw, 6),
        dim: rd_u32_le(&raw, 8),
        n_scopes: rd_u32_le(&raw, 12),
        flags: rd_u32_le(&raw, 16),
        total_vectors: rd_u64_le(&raw, 24),
        dir_offset: rd_u64_le(&raw, 32),
        data_offset: rd_u64_le(&raw, 40),
        model_tag: c_string(&raw[48..64]),
    };

    if hdr.magic != "ARAG" || hdr.version != 1 || hdr.header_size as usize != ARAG_HEADER_SIZE {
        eprintln!(
            "Error: invalid ARAG header (magic={} ver={} hdr_sz={})",
            hdr.magic, hdr.version, hdr.header_size
        );
        process::exit(1);
    }
    if hdr.n_scopes == 0 || hdr.n_scopes > MAX_SCOPES {
        eprintln!("Error: unsupported n_scopes={}", hdr.n_scopes);
        process::exit(1);
    }

    println!("=== Boresight ARAG v1 Native Rust Reader & Int8 Vector Search ===");
    println!(
        "File          : {} ({:.2} MiB)",
        arag_path.display(),
        raw.len() as f64 / (1024.0 * 1024.0)
    );
    println!(
        "Header        : magic={} v{} | header={} B | dim={} | scopes={} | flags=0x{:x}",
        hdr.magic, hdr.version, hdr.header_size, hdr.dim, hdr.n_scopes, hdr.flags
    );
    println!(
        "Model tag     : \"{}\" | total_vectors={} | dir_off={} | data_off={}",
        hdr.model_tag, hdr.total_vectors, hdr.dir_offset, hdr.data_offset
    );

    // 2. Verify trailing 32-byte FIPS 180-4 SHA-256 checksum
    let end_payload = if (hdr.flags & ARAG_FLAG_HAS_SHA256) != 0 {
        let payload_len = raw.len() - 32;
        let t0 = Instant::now();
        let digest = sha256_compute(&raw[..payload_len]);
        let sha_ms = t0.elapsed().as_secs_f64() * 1000.0;
        if digest != raw[payload_len..] {
            eprintln!("Error: trailing SHA-256 mismatch!");
            process::exit(1);
        }
        println!(
            "SHA-256 check : PASS ({}... verified in {:.1} ms, pure Rust FIPS 180-4)",
            hex_prefix(&digest, 8),
            sha_ms
        );
        payload_len as u64
    } else {
        raw.len() as u64
    };

    // 3. Parse scope directory & verify 64-byte alignment + bounds
    let mut scopes = Vec::with_capacity(hdr.n_scopes as usize);
    let mut sum_vecs: u64 = 0;
    let mut chosen_idx: Option<usize> = None;

    println!("\nScope Directory (all offsets verified 64-byte aligned):");
    println!(
        "  {:<12} {:>8} {:>10} {:>10} {:>10} {:>10}",
        "Scope", "Count", "ids_off", "q_off", "scales_off", "norms_off"
    );
    println!(
        "  {:<12} {:>8} {:>10} {:>10} {:>10} {:>10}",
        "------------", "--------", "----------", "----------", "----------", "----------"
    );

    for i in 0..hdr.n_scopes as usize {
        let off = hdr.dir_offset as usize + i * ARAG_DIR_ENTRY_SIZE;
        if off + ARAG_DIR_ENTRY_SIZE > end_payload as usize {
            eprintln!("Error: scope directory entry {} out of bounds", i);
            process::exit(1);
        }
        let sc = AragScope {
            name: c_string(&raw[off..off + 16]),
            count: rd_u64_le(&raw, off + 16),
            ids_offset: rd_u64_le(&raw, off + 24),
            q_offset: rd_u64_le(&raw, off + 32),
            scales_offset: rd_u64_le(&raw, off + 40),
            norms_offset: rd_u64_le(&raw, off + 48),
        };
        let spans = [
            (sc.ids_offset, sc.count * 8),
            (sc.q_offset, sc.count * hdr.dim as u64),
            (sc.scales_offset, sc.count * 4),
            (sc.norms_offset, sc.count * 4),
        ];
        for (arr_idx, (a_off, a_len)) in spans.iter().enumerate() {
            if (*a_off & 63) != 0 {
                eprintln!(
                    "Error: scope '{}' array {} offset {} not 64B aligned!",
                    sc.name, arr_idx, a_off
                );
                process::exit(1);
            }
            if *a_off < hdr.data_offset || *a_off + *a_len > end_payload {
                eprintln!("Error: scope '{}' array {} out of bounds!", sc.name, arr_idx);
                process::exit(1);
            }
        }
        sum_vecs += sc.count;
        if sc.name == opts.scope {
            chosen_idx = Some(i);
        }
        println!(
            "  {:<12} {:>8} {:>10} {:>10} {:>10} {:>10}",
            sc.name, sc.count, sc.ids_offset, sc.q_offset, sc.scales_offset, sc.norms_offset
        );
        scopes.push(sc);
    }

    if sum_vecs != hdr.total_vectors {
        eprintln!(
            "Error: sum(scope.count)={} != total_vectors={}",
            sum_vecs, hdr.total_vectors
        );
        process::exit(1);
    }
    let sc = &scopes[chosen_idx.unwrap_or_else(|| {
        eprintln!("Error: scope '{}' not found in ARAG directory.", opts.scope);
        process::exit(1);
    })];

    // 4. Decode typed slices for chosen scope (100% safe Rust)
    let n = sc.count as usize;
    let dim = hdr.dim as usize;
    let mut ids_u64 = Vec::with_capacity(n);
    let mut scales = Vec::with_capacity(n);
    let mut norms = Vec::with_capacity(n);

    for i in 0..n {
        ids_u64.push(rd_u64_le(&raw, sc.ids_offset as usize + i * 8));
        scales.push(rd_f32_le(&raw, sc.scales_offset as usize + i * 4));
        norms.push(rd_f32_le(&raw, sc.norms_offset as usize + i * 4));
    }

    let q_bytes = &raw[sc.q_offset as usize..sc.q_offset as usize + n * dim];
    let q_mat: Vec<i8> = q_bytes.iter().map(|&b| b as i8).collect();

    // Locate anchor row
    let q_row = if let Some(r) = opts.row_override {
        r.min(n.saturating_sub(1))
    } else {
        ids_u64
            .iter()
            .position(|&id| id == opts.query_id)
            .unwrap_or_else(|| (opts.query_id as usize).min(n.saturating_sub(1)))
    };

    let q_vec = &q_mat[q_row * dim..(q_row + 1) * dim];
    let q_norm = norms[q_row];
    let q_scale = scales[q_row];
    let inv_q_norm = if q_norm > 1e-12_f32 {
        1.0_f32 / q_norm
    } else {
        0.0_f32
    };

    // 5. Benchmark native Rust Int8 dot-product top-K search
    let k = opts.top_k.min(n);
    let mut hits: Vec<TopKHit> = Vec::with_capacity(k);
    let mut checksum: f32 = 0.0;

    let t0 = Instant::now();
    for _ in 0..opts.iters {
        hits.clear();
        for i in 0..n {
            let row_slice = &q_mat[i * dim..(i + 1) * dim];
            let dot = dot_i8_vec(row_slice, q_vec);
            let cos_norm = ((dot as f32) * inv_q_norm) / norms[i];
            if hits.len() < k || cos_norm > hits[k - 1].cos_norm {
                let cos_scale = (dot as f32) * q_scale * scales[i];
                insert_topk(
                    &mut hits,
                    k,
                    TopKHit {
                        row: i,
                        id_u64: ids_u64[i],
                        cos_norm,
                        cos_scale,
                    },
                );
            }
        }
        if let Some(first) = hits.first() {
            checksum += first.cos_norm;
        }
    }
    let total_us = t0.elapsed().as_secs_f64() * 1e6;
    black_box(checksum);

    let avg_us = total_us / opts.iters as f64;
    let vec_per_sec = (n as f64) / (avg_us * 1e-6);
    let mvec_per_sec = vec_per_sec / 1e6;

    println!(
        "\nTop-{} Int8 Nearest Neighbors in scope '{}' (anchor id={}, row={}):",
        k, sc.name, ids_u64[q_row], q_row
    );
    println!(
        "  Benchmark : {:.1} us/query ({:.2} ms) across {} iters | {:.2} M vec/s ({:.0} vectors/sec, {} x {}d)\n",
        avg_us,
        avg_us / 1000.0,
        opts.iters,
        mvec_per_sec,
        vec_per_sec,
        n,
        dim
    );

    println!("  Rank | Row     | ID (u64)   | cos(norm) | cos(scale) | |delta|");
    println!("  -----+---------+------------+-----------+------------+---------");
    for (rank, h) in hits.iter().enumerate() {
        let delta = (h.cos_norm - h.cos_scale).abs();
        println!(
            "  {:>4} | {:>7} | {:>10} | {:>9.6} | {:>10.6} | {:.6}",
            rank + 1,
            h.row,
            h.id_u64,
            h.cos_norm,
            h.cos_scale,
            delta
        );
    }
}
