package authcrawl

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-rod/rod/lib/proto"
)

// TestClickWithHardTimeout_SucceedsOnOrdinaryClick is the baseline
// correctness check: a normal, responsive element still gets clicked
// and reports success, exactly like a plain Element.Click() call would.
// The actual bug this helper exists to fix (go-rod's own Timeout()
// wrapper not reliably bounding Click()'s full internal CDP round-trip
// under a flaky target, confirmed live 2026-10-19 via a real pprof
// goroutine dump showing a 7+ minute stall) can't be reproduced in a
// unit test without making Chrome's own CDP transport genuinely
// unresponsive -- this locks in the normal-path contract instead.
func TestClickWithHardTimeout_SucceedsOnOrdinaryClick(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<button id="btn">Click me</button>
			<div id="result"></div>
			<script>
				document.getElementById('btn').addEventListener('click', function () {
					document.getElementById('result').textContent = 'clicked';
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	el, err := page.Element("#btn")
	if err != nil {
		t.Fatalf("expected to find the button: %v", err)
	}
	if !clickWithHardTimeout(el, proto.InputMouseButtonLeft, 3*time.Second) {
		t.Fatal("expected the click to succeed within the hard timeout")
	}
	result := page.MustElement("#result").MustText()
	if result != "clicked" {
		t.Errorf("expected the button to actually be clicked, got result=%q", result)
	}
}
