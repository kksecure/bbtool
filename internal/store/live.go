package store

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"net/url"
	"os"
	"strings"
	"time"

	"bbtool/internal/livetap"
)

// live_requests holds EVERY request a Live Browser scan sent (see
// internal/livetap), so the pane can page through a scan's whole
// traffic -- not just what fits in memory -- and it survives a server
// restart. Bodies are the tap's capped captures (livetap.maxReqBody /
// maxRespBody). seq is the tap's own entry ID, continued across
// resumes (see MaxLiveSeq), so (scan_id, seq) is unique per scan.
const liveRequestsDDL = `CREATE TABLE IF NOT EXISTS live_requests (
	id             BIGINT PRIMARY KEY AUTO_INCREMENT,
	scan_id        VARCHAR(40) NOT NULL,
	seq            BIGINT NOT NULL,
	module         VARCHAR(64) NOT NULL,
	method         VARCHAR(16) NOT NULL,
	url            LONGTEXT NOT NULL,
	url_decoded    LONGTEXT NOT NULL,
	host           VARCHAR(255) NOT NULL,
	status         INT NOT NULL,
	req_size       BIGINT NOT NULL,
	resp_size      BIGINT NOT NULL,
	content_type   VARCHAR(255) NOT NULL,
	duration_ms    BIGINT NOT NULL,
	error          TEXT NOT NULL,
	tunnel         TINYINT(1) NOT NULL,
	created_at     VARCHAR(40) NOT NULL,
	req_headers    MEDIUMTEXT NOT NULL,
	req_body       MEDIUMBLOB NOT NULL,
	req_truncated  TINYINT(1) NOT NULL,
	resp_headers   MEDIUMTEXT NOT NULL,
	resp_body      MEDIUMBLOB NOT NULL,
	resp_truncated TINYINT(1) NOT NULL,
	UNIQUE KEY idx_live_scan_seq (scan_id, seq),
	KEY idx_live_scan_module (scan_id, module, seq),
	CONSTRAINT fk_live_requests_scan FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`

const liveCols = `seq, module, method, url, url_decoded, host, status, req_size, resp_size, content_type, duration_ms, error, tunnel, created_at,
	req_headers, req_body, req_truncated, resp_headers, resp_body, resp_truncated`

// maxLiveInsertBytes is the upper bound for one multi-row INSERT;
// liveInsertBudget lowers it to fit the server's max_allowed_packet.
const (
	maxLiveInsertBytes = 4 << 20
	minLiveInsertBytes = 256 << 10 // still fits the largest single captured row
	// maxLiveInsertRows keeps one INSERT under MySQL's 65535-placeholder
	// limit (21 per row) however small the rows are.
	maxLiveInsertRows = 3000
)

// liveInsertBudget sizes live_requests batches to half the database's
// own max_allowed_packet, so old installs with a small packet limit
// (MariaDB/MySQL 5.x defaulted to 1-4MB) never reject a batch -- no
// server config change needed on any install.
func liveInsertBudget(db *sql.DB) int {
	var packet int64
	if err := db.QueryRow(`SELECT @@max_allowed_packet`).Scan(&packet); err != nil || packet <= 0 {
		return 1 << 20 // unknown: assume a conservative 2MB-class limit
	}
	b := int(packet / 2)
	if b > maxLiveInsertBytes {
		b = maxLiveInsertBytes
	}
	if b < minLiveInsertBytes {
		b = minLiveInsertBytes
	}
	return b
}

// SaveLiveRequests inserts captured requests (livetap.Sink). Rows
// already present (same scan_id/seq) are ignored, so a retried batch
// never duplicates.
func (s *Store) SaveLiveRequests(ctx context.Context, scanID string, entries []*livetap.Entry) error {
	for len(entries) > 0 {
		var (
			sb     strings.Builder
			args   []any
			bytes  int
			n      int
			stored int64 // body bytes this batch actually stores
		)
		lowDisk := s.disk.isLow()
		sb.WriteString("INSERT IGNORE INTO live_requests (scan_id, " + liveCols + ") VALUES ")
		for n < len(entries) {
			e := entries[n]
			reqBody, respBody := packBody(e.ReqBody), packBody(e.RespBody)
			// Batch-size check first (with the bodies included, the most
			// this row can take): an entry that moves to the next batch
			// must not be counted against the budget twice.
			size := len(e.URL)*2 + len(e.ReqHeaders) + len(e.RespHeaders) + len(reqBody) + len(respBody) + 512
			if n > 0 && (bytes+size > s.liveBatchBytes() || n >= maxLiveInsertRows) {
				break
			}
			reqTrunc, respTrunc := e.ReqTruncated, e.RespTruncated
			if lowDisk || !s.bodies.allow(ctx, s, scanID, int64(len(reqBody)+len(respBody))) {
				reqTrunc = reqTrunc || len(e.ReqBody) > 0
				respTrunc = respTrunc || len(e.RespBody) > 0
				reqBody, respBody = []byte{}, []byte{}
			}
			stored += int64(len(reqBody) + len(respBody))
			if n > 0 {
				sb.WriteString(",")
			}
			sb.WriteString("(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
			args = append(args, scanID, e.ID, trunc(e.Module, 64), trunc(e.Method, 16), e.URL, decodeURL(e.URL), trunc(e.Host, 255),
				e.Status, e.ReqSize, e.RespSize, trunc(e.ContentType, 255), e.DurationMs, e.Error, e.Tunnel,
				e.Time.UTC().Format(sortableTimeLayout), e.ReqHeaders, reqBody, reqTrunc,
				e.RespHeaders, respBody, respTrunc)
			bytes += size
			n++
		}
		if _, err := s.db.ExecContext(ctx, sb.String(), args...); err != nil {
			return fmt.Errorf("save live requests: %w", err)
		}
		if s.bodies.limit > 0 {
			if err := s.addBodyUsage(ctx, scanID, stored); err != nil {
				log.Printf("scan %s: saving Live Browser body usage: %v", scanID, err)
			}
		}
		entries = entries[n:]
	}
	return nil
}

func (s *Store) liveBatchBytes() int {
	if s.liveInsertBytes > 0 {
		return s.liveInsertBytes
	}
	return maxLiveInsertBytes
}

// MaxLiveSeq is the highest seq stored for scanID (0 if none) -- a
// resumed scan's new tap continues numbering after it.
func (s *Store) MaxLiveSeq(ctx context.Context, scanID string) (int64, error) {
	var n sql.NullInt64
	err := s.db.QueryRowContext(ctx, `SELECT MAX(seq) FROM live_requests WHERE scan_id = ?`, scanID).Scan(&n)
	return n.Int64, err
}

// LiveModuleCounts returns per-module and total stored request counts.
func (s *Store) LiveModuleCounts(ctx context.Context, scanID string) (map[string]int64, int64, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT module, COUNT(*) FROM live_requests WHERE scan_id = ? GROUP BY module`, scanID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	m := map[string]int64{}
	var total int64
	for rows.Next() {
		var mod string
		var c int64
		if err := rows.Scan(&mod, &c); err != nil {
			return nil, 0, err
		}
		m[mod] = c
		total += c
	}
	return m, total, rows.Err()
}

// QueryLiveRequests returns up to limit summaries newest-first,
// optionally one module's, optionally whose URL (raw or decoded)
// contains q, and only those older than before (seq) when before > 0 --
// page through a scan's entire traffic by passing the last seq seen.
func (s *Store) QueryLiveRequests(ctx context.Context, scanID, module, q string, before int64, limit int) ([]livetap.Summary, error) {
	where := []string{"scan_id = ?"}
	args := []any{scanID}
	if module != "" {
		where = append(where, "module = ?")
		args = append(args, module)
	}
	if before > 0 {
		where = append(where, "seq < ?")
		args = append(args, before)
	}
	if q = strings.TrimSpace(q); q != "" {
		like := "%" + likeEscape(q) + "%"
		where = append(where, "(url LIKE ? OR url_decoded LIKE ?)")
		args = append(args, like, like)
	}
	args = append(args, limit)
	rows, err := s.db.QueryContext(ctx, `SELECT seq, module, method, url, host, status, req_size, resp_size, content_type, duration_ms, error, tunnel, created_at
		FROM live_requests WHERE `+strings.Join(where, " AND ")+` ORDER BY seq DESC LIMIT ?`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []livetap.Summary{}
	for rows.Next() {
		var sm livetap.Summary
		var created string
		if err := rows.Scan(&sm.ID, &sm.Module, &sm.Method, &sm.URL, &sm.Host, &sm.Status, &sm.ReqSize, &sm.RespSize,
			&sm.ContentType, &sm.DurationMs, &sm.Error, &sm.Tunnel, &created); err != nil {
			return nil, err
		}
		sm.Time, _ = time.Parse(sortableTimeLayout, created)
		out = append(out, sm)
	}
	return out, rows.Err()
}

// GetLiveRequest returns one stored request with its bodies.
func (s *Store) GetLiveRequest(ctx context.Context, scanID string, seq int64) (*livetap.Entry, bool, error) {
	e := &livetap.Entry{}
	var created string
	err := s.db.QueryRowContext(ctx, `SELECT `+liveCols+` FROM live_requests WHERE scan_id = ? AND seq = ?`, scanID, seq).Scan(
		&e.ID, &e.Module, &e.Method, &e.URL, new(string), &e.Host, &e.Status, &e.ReqSize, &e.RespSize, &e.ContentType,
		&e.DurationMs, &e.Error, &e.Tunnel, &created, &e.ReqHeaders, &e.ReqBody, &e.ReqTruncated,
		&e.RespHeaders, &e.RespBody, &e.RespTruncated)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	e.Time, _ = time.Parse(sortableTimeLayout, created)
	e.ReqBody, e.RespBody = unpackBody(e.ReqBody), unpackBody(e.RespBody)
	return e, true, nil
}

// localDataDir is the database's data directory when it is on this
// machine (so its free space can be checked), else "".
func localDataDir(db *sql.DB) string {
	var dir string
	if err := db.QueryRow(`SELECT @@datadir`).Scan(&dir); err != nil || dir == "" {
		return ""
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return ""
	}
	return dir
}

func decodeURL(raw string) string {
	if d, err := url.QueryUnescape(raw); err == nil {
		return d
	}
	return raw
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func nonNil(b []byte) []byte {
	if b == nil {
		return []byte{}
	}
	return b
}
