package api

import (
	"context"
	"log"
	"sync"
	"time"
)

// purger runs scan deletions in the background, one goroutine per scan,
// never twice for the same scan. A deletion is not tied to the HTTP
// request that asked for it: that request answers at once, and closing
// the page (or a client timeout) can no longer roll the delete back.
type purger struct {
	mu      sync.Mutex
	running map[string]bool
}

func (s *Server) startPurge(scanID string) {
	s.purges.mu.Lock()
	if s.purges.running == nil {
		s.purges.running = map[string]bool{}
	}
	if s.purges.running[scanID] {
		s.purges.mu.Unlock()
		return
	}
	s.purges.running[scanID] = true
	s.purges.mu.Unlock()

	go func() {
		defer func() {
			s.purges.mu.Lock()
			delete(s.purges.running, scanID)
			s.purges.mu.Unlock()
		}()
		start := time.Now()
		// Generous, but bounded: a stuck database must not pin a goroutine
		// forever. An unfinished purge is continued at the next startup.
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Hour)
		defer cancel()
		if err := s.st.PurgeScan(ctx, scanID); err != nil {
			log.Printf("scan %s: background delete stopped: %v -- it stays marked \"deleting\" and is retried at the next server start", scanID, err)
			return
		}
		log.Printf("scan %s: deleted (took %s)", scanID, time.Since(start).Round(time.Second))
	}()
}

// ResumePendingDeletes continues every scan deletion a restart
// interrupted. Call once at startup.
func (s *Server) ResumePendingDeletes(ctx context.Context) {
	ids, err := s.st.ListDeletingScans(ctx)
	if err != nil {
		log.Printf("listing scans left mid-delete: %v", err)
		return
	}
	for _, id := range ids {
		log.Printf("scan %s: continuing its interrupted delete", id)
		s.startPurge(id)
	}
}
