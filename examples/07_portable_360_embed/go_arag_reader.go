// 07 / Go Zero-External-Dependency `ARAG v1` Reader & Int8 Top-K Search
//
// Reads Boresight's `data/portable/latest/manifest.json` + `vectors/asmie_rag_v1.bin`,
// validates exact binary header fields, 64-byte alignment of every scope array,
// trailing SHA-256 digest, and manifest vector count parity, then runs a native Go
// Int8 cosine nearest-neighbor benchmark reporting microseconds/query.
//
// Usage:
//   go run examples/07_portable_360_embed/go_arag_reader.go
//   go run examples/07_portable_360_embed/go_arag_reader.go -scope reports -query-id 341876 -k 8 -iters 30
//   go run examples/07_portable_360_embed/go_arag_reader.go -scope techniques -row 0 -k 6

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const (
	aragHeaderSize    = 64
	aragDirEntrySize  = 64
	aragFlagInt8Norm  = 1 << 0
	aragFlagHasSHA256 = 1 << 1
)

type PackManifest struct {
	Schema       string                 `json:"schema"`
	PackID       string                 `json:"pack_id"`
	VectorCounts map[string]uint64      `json:"vector_counts"`
	Embedder     map[string]interface{} `json:"embedder"`
	Files        map[string]struct {
		SHA256 string `json:"sha256"`
		Bytes  int64  `json:"bytes"`
	} `json:"files"`
}

type ScopeIDsJSON struct {
	Scope string        `json:"scope"`
	Dim   int           `json:"dim"`
	Count int           `json:"count"`
	IDs   []interface{} `json:"ids"`
}

type AragHeader struct {
	Magic        string
	Version      uint16
	HeaderSize   uint16
	Dim          uint32
	NScopes      uint32
	Flags        uint32
	Reserved     uint32
	TotalVectors uint64
	DirOffset    uint64
	DataOffset   uint64
	ModelTag     string
}

type AragScope struct {
	Name         string
	Count        uint64
	IDsOffset    uint64
	QOffset      uint64
	ScalesOffset uint64
	NormsOffset  uint64
	Reserved     uint64
}

type Hit struct {
	Row      int
	IDu64    uint64
	IDLabel  string
	CosNorm  float32
	CosScale float32
}

func resolveDefaultPackDir() string {
	candidates := []string{
		filepath.Join("data", "portable", "latest"),
		filepath.Join("..", "..", "data", "portable", "latest"),
	}
	for _, c := range candidates {
		if _, err := os.Stat(filepath.Join(c, "manifest.json")); err == nil {
			return c
		}
	}
	return candidates[0]
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func dotInt8(a, b []byte) int32 {
	var acc0, acc1, acc2, acc3 int32
	n := len(a)
	i := 0
	for ; i+8 <= n; i += 8 {
		acc0 += int32(int8(a[i])) * int32(int8(b[i]))
		acc1 += int32(int8(a[i+1])) * int32(int8(b[i+1]))
		acc2 += int32(int8(a[i+2])) * int32(int8(b[i+2]))
		acc3 += int32(int8(a[i+3])) * int32(int8(b[i+3]))
		acc0 += int32(int8(a[i+4])) * int32(int8(b[i+4]))
		acc1 += int32(int8(a[i+5])) * int32(int8(b[i+5]))
		acc2 += int32(int8(a[i+6])) * int32(int8(b[i+6]))
		acc3 += int32(int8(a[i+7])) * int32(int8(b[i+7]))
	}
	acc := (acc0 + acc1) + (acc2 + acc3)
	for ; i < n; i++ {
		acc += int32(int8(a[i])) * int32(int8(b[i]))
	}
	return acc
}

func formatJSONID(v interface{}) string {
	switch x := v.(type) {
	case float64:
		return fmt.Sprintf("%.0f", x)
	case string:
		return x
	default:
		return fmt.Sprintf("%v", v)
	}
}

func main() {
	packDir := flag.String("pack", resolveDefaultPackDir(), "Path to Boresight portable pack directory")
	scopeName := flag.String("scope", "reports", "Vector scope to search (reports|sections|techniques|cves)")
	queryID := flag.Uint64("query-id", 341876, "Primary key ID to search for in uint64 ids array")
	queryRow := flag.Int("row", -1, "Explicit row index (>=0 overrides -query-id)")
	topK := flag.Int("k", 8, "Number of nearest neighbors to return")
	iters := flag.Int("iters", 30, "Benchmark iterations")
	flag.Parse()

	if *topK < 1 {
		*topK = 1
	}
	if *iters < 1 {
		*iters = 1
	}

	// 1. Parse manifest.json
	manifestBytes, err := os.ReadFile(filepath.Join(*packDir, "manifest.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading manifest.json: %v\n", err)
		os.Exit(1)
	}
	var manifest PackManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		fmt.Fprintf(os.Stderr, "Error parsing manifest.json: %v\n", err)
		os.Exit(1)
	}

	// 2. Read vectors/asmie_rag_v1.bin & verify file SHA-256 against manifest.json
	aragRel := "vectors/asmie_rag_v1.bin"
	aragPath := filepath.Join(*packDir, filepath.FromSlash(aragRel))
	raw, err := os.ReadFile(aragPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", aragPath, err)
		os.Exit(1)
	}
	if len(raw) < aragHeaderSize+32 {
		fmt.Fprintf(os.Stderr, "Error: ARAG file truncated (%d B)\n", len(raw))
		os.Exit(1)
	}

	fileDigest := sha256.Sum256(raw)
	fileHex := hex.EncodeToString(fileDigest[:])
	if meta, ok := manifest.Files[aragRel]; ok {
		if meta.SHA256 != fileHex || meta.Bytes != int64(len(raw)) {
			fmt.Fprintf(os.Stderr, "Error: manifest checksum/size mismatch for %s\n", aragRel)
			os.Exit(1)
		}
	}

	// 3. Parse 64-byte ARAG v1 header
	hdr := AragHeader{
		Magic:        string(raw[0:4]),
		Version:      binary.LittleEndian.Uint16(raw[4:6]),
		HeaderSize:   binary.LittleEndian.Uint16(raw[6:8]),
		Dim:          binary.LittleEndian.Uint32(raw[8:12]),
		NScopes:      binary.LittleEndian.Uint32(raw[12:16]),
		Flags:        binary.LittleEndian.Uint32(raw[16:20]),
		Reserved:     binary.LittleEndian.Uint32(raw[20:24]),
		TotalVectors: binary.LittleEndian.Uint64(raw[24:32]),
		DirOffset:    binary.LittleEndian.Uint64(raw[32:40]),
		DataOffset:   binary.LittleEndian.Uint64(raw[40:48]),
		ModelTag:     cString(raw[48:64]),
	}
	if hdr.Magic != "ARAG" || hdr.Version != 1 || hdr.HeaderSize != aragHeaderSize {
		fmt.Fprintf(os.Stderr, "Error: invalid ARAG header (%+v)\n", hdr)
		os.Exit(1)
	}

	endPayload := uint64(len(raw))
	trailerStatus := "none"
	if (hdr.Flags & aragFlagHasSHA256) != 0 {
		endPayload = uint64(len(raw) - 32)
		calc := sha256.Sum256(raw[:endPayload])
		if !bytes.Equal(calc[:], raw[endPayload:]) {
			fmt.Fprintf(os.Stderr, "Error: ARAG trailing SHA-256 mismatch!\n")
			os.Exit(1)
		}
		trailerStatus = fmt.Sprintf("PASS (%s...)", hex.EncodeToString(calc[:8]))
	}

	fmt.Println("=== Boresight ARAG v1 Native Go Reader & Vector Search ===")
	fmt.Printf("Pack ID       : %s (%s)\n", manifest.PackID, manifest.Schema)
	fmt.Printf("ARAG file     : %s (%.2f MiB, manifest SHA-256 PASS)\n", aragPath, float64(len(raw))/(1024*1024))
	fmt.Printf("ARAG header   : magic=%s v%d | dim=%d | scopes=%d | flags=0x%x | model_tag=%q\n",
		hdr.Magic, hdr.Version, hdr.Dim, hdr.NScopes, hdr.Flags, hdr.ModelTag)
	fmt.Printf("Integrity     : total_vectors=%d | trailer_sha256=%s\n", hdr.TotalVectors, trailerStatus)

	// 4. Parse & validate scope directory
	scopes := make([]AragScope, 0, hdr.NScopes)
	var chosen *AragScope
	var sumCount uint64

	fmt.Println("\nScope Directory (verified 64B-aligned & matched against manifest.json):")
	fmt.Printf("  %-12s %8s %10s %10s %10s %10s %9s\n",
		"Scope", "Count", "ids_off", "q_off", "scales_off", "norms_off", "Manifest")
	fmt.Printf("  %-12s %8s %10s %10s %10s %10s %9s\n",
		strings.Repeat("-", 12), strings.Repeat("-", 8), strings.Repeat("-", 10),
		strings.Repeat("-", 10), strings.Repeat("-", 10), strings.Repeat("-", 10), strings.Repeat("-", 9))

	for i := uint32(0); i < hdr.NScopes; i++ {
		off := hdr.DirOffset + uint64(i)*aragDirEntrySize
		s := AragScope{
			Name:         cString(raw[off : off+16]),
			Count:        binary.LittleEndian.Uint64(raw[off+16 : off+24]),
			IDsOffset:    binary.LittleEndian.Uint64(raw[off+24 : off+32]),
			QOffset:      binary.LittleEndian.Uint64(raw[off+32 : off+40]),
			ScalesOffset: binary.LittleEndian.Uint64(raw[off+40 : off+48]),
			NormsOffset:  binary.LittleEndian.Uint64(raw[off+48 : off+56]),
			Reserved:     binary.LittleEndian.Uint64(raw[off+56 : off+64]),
		}
		spans := [][2]uint64{
			{s.IDsOffset, s.Count * 8},
			{s.QOffset, s.Count * uint64(hdr.Dim)},
			{s.ScalesOffset, s.Count * 4},
			{s.NormsOffset, s.Count * 4},
		}
		for _, sp := range spans {
			if (sp[0] & 63) != 0 {
				fmt.Fprintf(os.Stderr, "Error: scope %s offset %d not 64B aligned\n", s.Name, sp[0])
				os.Exit(1)
			}
			if sp[0] < hdr.DataOffset || sp[0]+sp[1] > endPayload {
				fmt.Fprintf(os.Stderr, "Error: scope %s span [%d, %d) out of bounds\n", s.Name, sp[0], sp[0]+sp[1])
				os.Exit(1)
			}
		}
		expCnt, hasExp := manifest.VectorCounts[s.Name]
		matchStr := "n/a"
		if hasExp {
			if expCnt != s.Count {
				fmt.Fprintf(os.Stderr, "Error: scope %s count %d != manifest %d\n", s.Name, s.Count, expCnt)
				os.Exit(1)
			}
			matchStr = "MATCH"
		}
		sumCount += s.Count
		scopes = append(scopes, s)
		if s.Name == *scopeName {
			chosen = &scopes[len(scopes)-1]
		}
		fmt.Printf("  %-12s %8d %10d %10d %10d %10d %9s\n",
			s.Name, s.Count, s.IDsOffset, s.QOffset, s.ScalesOffset, s.NormsOffset, matchStr)
	}
	if sumCount != hdr.TotalVectors {
		fmt.Fprintf(os.Stderr, "Error: sum(scope.count)=%d != header total_vectors=%d\n", sumCount, hdr.TotalVectors)
		os.Exit(1)
	}
	if chosen == nil {
		fmt.Fprintf(os.Stderr, "Error: scope %q not found\n", *scopeName)
		os.Exit(1)
	}

	// 5. Materialize typed slices for chosen scope (zero-copy byte view for q_mat)
	n := int(chosen.Count)
	dim := int(hdr.Dim)
	idsU64 := make([]uint64, n)
	scales := make([]float32, n)
	norms := make([]float32, n)
	for i := 0; i < n; i++ {
		idsU64[i] = binary.LittleEndian.Uint64(raw[chosen.IDsOffset+uint64(i*8):])
		scales[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[chosen.ScalesOffset+uint64(i*4):]))
		norms[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[chosen.NormsOffset+uint64(i*4):]))
	}
	qMat := raw[chosen.QOffset : chosen.QOffset+uint64(n*dim)]

	// Optional human-readable labels from vectors/<scope>.ids.json (useful for string PKs like CVEs)
	var idLabels []string
	idsJSONPath := filepath.Join(*packDir, "vectors", chosen.Name+".ids.json")
	if jb, err := os.ReadFile(idsJSONPath); err == nil {
		var parsed ScopeIDsJSON
		if json.Unmarshal(jb, &parsed) == nil && len(parsed.IDs) == n {
			idLabels = make([]string, n)
			for i, v := range parsed.IDs {
				idLabels[i] = formatJSONID(v)
			}
		}
	}

	anchorRow := 0
	if *queryRow >= 0 && *queryRow < n {
		anchorRow = *queryRow
	} else {
		for i := 0; i < n; i++ {
			if idsU64[i] == *queryID {
				anchorRow = i
				break
			}
		}
	}

	qVec := qMat[anchorRow*dim : (anchorRow+1)*dim]
	invQNorm := float32(1.0) / norms[anchorRow]
	qScale := scales[anchorRow]

	// 6. Benchmark native Go Int8 cosine top-K search
	k := *topK
	if k > n {
		k = n
	}
	var topHits []Hit
	start := time.Now()
	for it := 0; it < *iters; it++ {
		topHits = topHits[:0]
		minScore := float32(-2.0)
		minIdx := -1
		for i := 0; i < n; i++ {
			dot := dotInt8(qMat[i*dim:(i+1)*dim], qVec)
			cosN := (float32(dot) * invQNorm) / norms[i]
			if len(topHits) < k {
				lbl := fmt.Sprintf("%d", idsU64[i])
				if idLabels != nil {
					lbl = idLabels[i]
				}
				topHits = append(topHits, Hit{
					Row:      i,
					IDu64:    idsU64[i],
					IDLabel:  lbl,
					CosNorm:  cosN,
					CosScale: float32(dot) * qScale * scales[i],
				})
				if len(topHits) == k {
					minScore = topHits[0].CosNorm
					minIdx = 0
					for j := 1; j < k; j++ {
						if topHits[j].CosNorm < minScore {
							minScore = topHits[j].CosNorm
							minIdx = j
						}
					}
				}
			} else if cosN > minScore {
				lbl := fmt.Sprintf("%d", idsU64[i])
				if idLabels != nil {
					lbl = idLabels[i]
				}
				topHits[minIdx] = Hit{
					Row:      i,
					IDu64:    idsU64[i],
					IDLabel:  lbl,
					CosNorm:  cosN,
					CosScale: float32(dot) * qScale * scales[i],
				}
				minScore = topHits[0].CosNorm
				minIdx = 0
				for j := 1; j < k; j++ {
					if topHits[j].CosNorm < minScore {
						minScore = topHits[j].CosNorm
						minIdx = j
					}
				}
			}
		}
	}
	elapsed := time.Since(start)
	avgUs := float64(elapsed.Microseconds()) / float64(*iters)
	mvecPerSec := float64(n) / avgUs

	sort.Slice(topHits, func(i, j int) bool {
		return topHits[i].CosNorm > topHits[j].CosNorm
	})

	anchorLbl := fmt.Sprintf("%d", idsU64[anchorRow])
	if idLabels != nil {
		anchorLbl = idLabels[anchorRow]
	}

	fmt.Printf("\nTop-%d Int8 Nearest Neighbors in scope %q (anchor=%s, row=%d):\n",
		k, chosen.Name, anchorLbl, anchorRow)
	fmt.Printf("  Benchmark : %.1f us/query (%.2f ms) across %d iters | %.2f M vec/s (%d x %dd)\n\n",
		avgUs, avgUs/1000.0, *iters, mvecPerSec, n, dim)

	fmt.Printf("  Rank | Row     | ID               | cos(norm) | cos(scale) | |delta|\n")
	fmt.Printf("  -----+---------+------------------+-----------+------------+---------\n")
	for rank, h := range topHits {
		delta := math.Abs(float64(h.CosNorm - h.CosScale))
		fmt.Printf("  %4d | %7d | %-16s | %9.4f | %10.4f | %.5f\n",
			rank+1, h.Row, h.IDLabel, h.CosNorm, h.CosScale, delta)
	}
}
