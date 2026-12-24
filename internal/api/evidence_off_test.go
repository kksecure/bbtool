package api

import "bbtool/internal/evidenceshot"

// The report endpoint captures evidence images in a real browser; unit
// tests must never launch one.
func init() { evidenceshot.SetEnabled(false) }
