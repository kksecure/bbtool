package scan

import (
	"context"
	"log"
	"time"

	"bbtool/internal/evidenceshot"
	"bbtool/internal/sse"
	"bbtool/internal/store"
)

// evidenceWorkers is how many findings get their evidence image captured
// at once (each capture also passes evidenceshot's own tab cap).
const evidenceWorkers = 2

type evidenceJob struct {
	scanID string
	f      store.Finding
}

// StartEvidenceCapture runs the background queue that gives every new
// finding a real browser-rendered evidence image (live page capture plus
// its recorded evidence), so reports never carry an empty screenshot
// placeholder. Best-effort: a failed capture is logged and the report
// endpoint retries it when a report is generated.
func (o *Orchestrator) StartEvidenceCapture() {
	o.evidenceQ = make(chan evidenceJob, 20000)
	for i := 0; i < evidenceWorkers; i++ {
		go func() {
			for job := range o.evidenceQ {
				o.captureEvidence(job)
			}
		}()
	}
}

func (o *Orchestrator) queueEvidence(scanID string, f store.Finding) {
	if o.evidenceQ == nil || f.ID == 0 {
		return
	}
	select {
	case o.evidenceQ <- evidenceJob{scanID: scanID, f: f}:
	default:
		log.Printf("scan %s: evidence queue full, finding %d will be captured at report time", scanID, f.ID)
	}
}

func (o *Orchestrator) captureEvidence(job evidenceJob) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, inserted, err := evidenceshot.CaptureAndStore(ctx, o.st, job.f)
	if err != nil {
		log.Printf("scan %s: evidence capture: %v", job.scanID, err)
		return
	}
	if inserted {
		o.hub.Publish(job.scanID, sse.Event{Type: "finding-update", Data: map[string]any{"id": job.f.ID, "hasScreenshot": true}})
	}
}
