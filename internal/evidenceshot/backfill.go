package evidenceshot

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"bbtool/internal/store"
)

// Store is the slice of *store.Store this package needs.
type Store interface {
	GetFindingScreenshot(ctx context.Context, findingID int64) ([]byte, string, bool, error)
	InsertFindingScreenshotIfAbsent(ctx context.Context, findingID int64, mimeType string, data []byte) (bool, error)
}

var disabled atomic.Bool

// SetEnabled turns evidence capture on or off process-wide (tests that
// exercise the report endpoint switch it off so they never launch Chrome).
func SetEnabled(on bool) { disabled.Store(!on) }

// ErrDisabled is returned while capture is switched off.
var ErrDisabled = errors.New("evidenceshot: capture disabled")

// CaptureAndStore captures f's evidence image and stores it unless the
// finding already has a screenshot. Returns the image now attached to the
// finding (the existing one when it already had one).
func CaptureAndStore(ctx context.Context, st Store, f store.Finding) ([]byte, bool, error) {
	if data, _, found, err := st.GetFindingScreenshot(ctx, f.ID); err == nil && found {
		return data, false, nil
	}
	if disabled.Load() {
		return nil, false, ErrDisabled
	}
	png, err := Default().Capture(ctx, f)
	if err != nil {
		return nil, false, fmt.Errorf("finding %d: %w", f.ID, err)
	}
	inserted, err := st.InsertFindingScreenshotIfAbsent(ctx, f.ID, "image/png", png)
	if err != nil {
		return nil, false, fmt.Errorf("finding %d: storing evidence image: %w", f.ID, err)
	}
	if !inserted {
		data, _, _, err := st.GetFindingScreenshot(ctx, f.ID)
		return data, false, err
	}
	return png, true, nil
}

// Backfill captures and stores an evidence image for every finding in
// findings that has none, until ctx expires. Returns the images keyed by
// finding ID (existing ones included) and the IDs it could not capture.
func Backfill(ctx context.Context, st Store, findings []store.Finding, workers int) (map[int64][]byte, []error) {
	if disabled.Load() {
		return map[int64][]byte{}, nil
	}
	if workers < 1 {
		workers = 1
	}
	out := map[int64][]byte{}
	var errs []error
	var mu sync.Mutex
	jobs := make(chan store.Finding)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				data, _, err := CaptureAndStore(ctx, st, f)
				mu.Lock()
				if err != nil {
					errs = append(errs, err)
				} else if len(data) > 0 {
					out[f.ID] = data
				}
				mu.Unlock()
			}
		}()
	}
	for _, f := range findings {
		if ctx.Err() != nil {
			break
		}
		jobs <- f
	}
	close(jobs)
	wg.Wait()
	return out, errs
}
