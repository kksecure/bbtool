package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/go-sql-driver/mysql"
)

// StatusDeleting marks a scan whose data is being removed in the
// background (see PurgeScan). The UI keeps listing it, with a spinner,
// until the row is gone; it can't be resumed or deleted again.
const StatusDeleting = "deleting"

// purgeBatch rows are removed per statement: a big scan has close to a
// million live_requests rows and millions of log lines, and one
// DELETE ... CASCADE over all of it ran for minutes, held its locks the
// whole time, and was rolled back entirely when the HTTP request that
// issued it was cancelled after 20s.
const purgeBatch = 5000

// purgeTables are the scan's big child tables, emptied batch by batch
// before the scans row itself is deleted (which cascades the rest).
// findings goes last of these: finding_screenshots cascade from it.
var purgeTables = []string{"live_requests", "scan_logs", "scan_exchanges", "check_progress", "page_progress", "findings"}

// MarkScanDeleting flips a finished scan to StatusDeleting. It reports
// false when the scan doesn't exist; a running/pending scan is refused
// (ErrScanActive); one already being deleted is left as is (true).
func (s *Store) MarkScanDeleting(ctx context.Context, id string) (bool, error) {
	sc, err := s.GetScan(ctx, id)
	if err != nil {
		return false, nil
	}
	switch sc.Status {
	case StatusRunning, StatusPending:
		return true, ErrScanActive
	case StatusDeleting:
		return true, nil
	}
	_, err = s.db.ExecContext(ctx, `UPDATE scans SET status = ? WHERE id = ? AND status NOT IN (?, ?)`,
		StatusDeleting, id, StatusRunning, StatusPending)
	return true, err
}

// ErrScanActive: a running or pending scan can't be deleted.
var ErrScanActive = fmt.Errorf("cancel this scan before deleting it -- it's still running")

// PurgeScan removes everything stored for scanID in small batches, then
// the scan itself. Safe to call again after an interruption (a restart
// mid-delete): it just continues. Use a context that outlives any HTTP
// request.
func (s *Store) PurgeScan(ctx context.Context, scanID string) error {
	for _, table := range purgeTables {
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE scan_id = ? LIMIT ?`, scanID, purgeBatch)
			if isNoSuchTable(err) {
				break // created lazily by its own package; nothing to delete
			}
			if err != nil {
				return fmt.Errorf("deleting %s rows: %w", table, err)
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n < purgeBatch {
				break
			}
			time.Sleep(10 * time.Millisecond) // let a running scan's own writes in between batches
		}
	}
	_, err := s.db.ExecContext(ctx, `DELETE FROM scans WHERE id = ?`, scanID)
	return err
}

// ListDeletingScans returns the IDs of scans left mid-delete (a restart
// interrupted their purge), so it can be continued at startup.
func (s *Store) ListDeletingScans(ctx context.Context) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM scans WHERE status = ?`, StatusDeleting)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// isNoSuchTable: MySQL error 1146 (ER_NO_SUCH_TABLE).
func isNoSuchTable(err error) bool {
	var me *mysql.MySQLError
	return errors.As(err, &me) && me.Number == 1146
}
