package store

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"io"
	"log"
	"os"
	"strconv"
	"sync"
	"time"
)

// Live Browser bodies are stored gzip-compressed: a captured HTML page
// shrinks ~5-10x, and live_requests had grown to 23 GB (2M rows) and
// filled the disk. A packed body starts with bodyMagic; anything else is
// an old, uncompressed row and is returned as-is, so no migration is
// required for reading.
var bodyMagic = []byte("\x00bbz1")

const (
	minPackBytes   = 256      // smaller bodies are not worth compressing
	maxUnpackBytes = 64 << 20 // never inflate a stored body beyond this
)

func packBody(b []byte) []byte {
	forced := bytes.HasPrefix(b, bodyMagic) // a raw body that happens to look packed must be packed
	if len(b) < minPackBytes && !forced {
		return nonNil(b)
	}
	var buf bytes.Buffer
	buf.Write(bodyMagic)
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	_, _ = zw.Write(b)
	if err := zw.Close(); err != nil {
		return nonNil(b)
	}
	if buf.Len() >= len(b) && !forced {
		return b // incompressible (images, already-gzipped bytes)
	}
	return buf.Bytes()
}

func unpackBody(b []byte) []byte {
	if !bytes.HasPrefix(b, bodyMagic) {
		return b
	}
	zr, err := gzip.NewReader(bytes.NewReader(b[len(bodyMagic):]))
	if err != nil {
		return b
	}
	out, err := io.ReadAll(io.LimitReader(zr, maxUnpackBytes))
	if err != nil && len(out) == 0 {
		return b
	}
	return out
}

// lowDiskFreeBytes: below this much free space on the database's own
// drive, live requests are still recorded (the list keeps working) but
// without their bodies -- a full disk breaks MySQL ("table is full") and
// every tool the scan runs ("not enough space on the disk").
const lowDiskFreeBytes = 5 << 30

// diskGuard caches the free-space check (one syscall per 30s, not per batch).
type diskGuard struct {
	mu      sync.Mutex
	dir     string // database datadir; "" = not a local path, never guard
	checked time.Time
	low     bool
	warned  bool
}

func (g *diskGuard) isLow() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.dir == "" {
		return false
	}
	if time.Since(g.checked) < 30*time.Second {
		return g.low
	}
	g.checked = time.Now()
	free, ok := diskFree(g.dir)
	was := g.low
	g.low = ok && free < lowDiskFreeBytes
	if g.low && !was {
		log.Printf("WARNING: only %.1f GB free on the database drive (%s) -- Live Browser now records requests WITHOUT bodies until space is freed", float64(free)/(1<<30), g.dir)
	} else if was && !g.low {
		log.Printf("database drive has free space again -- Live Browser records request bodies again")
	}
	return g.low
}

// defaultLiveBodyBudget caps how many bytes of request/response BODIES
// one scan may store in live_requests (override: BBTOOL_LIVE_BODY_BUDGET_MB,
// 0 = unlimited). Measured: one globe.gov scan alone stored 3.7 GB of
// bodies over 558k requests (the responses are already gzip/br, so
// compressing them again saves nothing). Past the budget every request
// is still recorded -- list, status, headers, sizes, timing -- only its
// body is left out (marked truncated).
const defaultLiveBodyBudget = 1 << 30

func liveBodyBudget() int64 {
	if v := os.Getenv("BBTOOL_LIVE_BODY_BUDGET_MB"); v != "" {
		if mb, err := strconv.ParseInt(v, 10, 64); err == nil && mb >= 0 {
			return mb << 20
		}
	}
	return defaultLiveBodyBudget
}

// liveBodyUsageDDL keeps each scan's stored body bytes as one counter row,
// so the budget is known instantly after a restart instead of summing
// gigabytes of stored bodies (that SUM took ~1 minute on a 4.6 GB scan
// and blocked every save behind it -- requests captured meanwhile were
// lost).
const liveBodyUsageDDL = `CREATE TABLE IF NOT EXISTS live_body_usage (
	scan_id VARCHAR(40) PRIMARY KEY,
	bytes   BIGINT NOT NULL,
	CONSTRAINT fk_live_body_usage_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

// addBodyUsage adds n stored body bytes to scanID's counter row.
func (s *Store) addBodyUsage(ctx context.Context, scanID string, n int64) error {
	if n <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO live_body_usage (scan_id, bytes) VALUES (?, ?)
ON DUPLICATE KEY UPDATE bytes = bytes + VALUES(bytes)`, scanID, n)
	return err
}

// bodyBudget tracks body bytes stored per scan. Nothing here ever blocks
// a save on a slow query: a scan's usage comes from its counter row (a
// primary-key lookup); a scan from before the counter existed is summed
// once in the background (bounded to the rows already stored, so bytes
// saved meanwhile are not counted twice) while saving carries on.
type bodyBudget struct {
	mu     sync.Mutex
	limit  int64
	used   map[string]int64
	known  map[string]bool
	warned map[string]bool
}

// allow reports whether n more body bytes may be stored for scanID, and
// if so counts them.
func (b *bodyBudget) allow(ctx context.Context, s *Store, scanID string, n int64) bool {
	if b.limit <= 0 || n == 0 {
		return true
	}
	b.load(ctx, s, scanID)
	b.mu.Lock()
	defer b.mu.Unlock()
	used := b.used[scanID]
	if used+n > b.limit {
		if !b.warned[scanID] {
			b.warned[scanID] = true
			log.Printf("scan %s: Live Browser body budget (%d MB) used up -- further requests are recorded without bodies (set BBTOOL_LIVE_BODY_BUDGET_MB to change)", scanID, b.limit>>20)
		}
		return false
	}
	b.used[scanID] = used + n
	return true
}

func (b *bodyBudget) add(scanID string, n int64) {
	b.mu.Lock()
	b.used[scanID] += n
	b.mu.Unlock()
}

// load fills in scanID's usage the first time it is seen (fast queries
// only; the legacy sum runs in the background).
func (b *bodyBudget) load(ctx context.Context, s *Store, scanID string) {
	b.mu.Lock()
	if b.used == nil {
		b.used, b.known, b.warned = map[string]int64{}, map[string]bool{}, map[string]bool{}
	}
	if b.known[scanID] {
		b.mu.Unlock()
		return
	}
	b.known[scanID] = true
	b.mu.Unlock()

	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var stored int64
	err := s.db.QueryRowContext(qctx, `SELECT bytes FROM live_body_usage WHERE scan_id = ?`, scanID).Scan(&stored)
	if err == nil {
		b.add(scanID, stored)
		return
	}
	if err != sql.ErrNoRows {
		log.Printf("scan %s: reading Live Browser body usage: %v -- counting from 0", scanID, err)
		return
	}
	// No counter yet: either a new scan (nothing stored) or one from
	// before the counter existed. Sum what is stored so far, up to the
	// newest row right now, without holding up this save.
	var maxID sql.NullInt64
	if err := s.db.QueryRowContext(qctx, `SELECT MAX(id) FROM live_requests WHERE scan_id = ?`, scanID).Scan(&maxID); err != nil || !maxID.Valid {
		return
	}
	go func() {
		sctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		var sum sql.NullInt64
		if err := s.db.QueryRowContext(sctx, `SELECT SUM(LENGTH(req_body) + LENGTH(resp_body)) FROM live_requests WHERE scan_id = ? AND id <= ?`,
			scanID, maxID.Int64).Scan(&sum); err != nil {
			log.Printf("scan %s: summing earlier Live Browser bodies: %v", scanID, err)
			return
		}
		b.add(scanID, sum.Int64)
		if err := s.addBodyUsage(sctx, scanID, sum.Int64); err != nil {
			log.Printf("scan %s: saving Live Browser body usage: %v", scanID, err)
		}
	}()
}
