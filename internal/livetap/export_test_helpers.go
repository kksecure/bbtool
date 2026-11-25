package livetap

import "time"

// RecordForTest records a synthetic request as if the tap had proxied
// it. For other packages' tests (e.g. store's persistence test); not
// used by production code paths.
func RecordForTest(t *Tap, module, url string) {
	t.record(&Entry{Summary: Summary{ID: t.nextID.Add(1), Time: time.Now(), Module: module, Method: "GET", URL: url}})
}
