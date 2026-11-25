package bizlogic

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

func TestFindNumericFields(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
		{Name: "quantity", Type: "number", Value: "2"},
		{Name: "notes", Type: "text", Value: "hello"},
		{Name: "csrf_token", Type: "hidden", Value: "abc123"},
		{Name: "submit", Type: "submit", Value: "Buy"},
	}}
	fields := FindNumericFields(form)
	if len(fields) != 2 {
		t.Fatalf("expected 2 numeric fields, got %d: %+v", len(fields), fields)
	}
}

// TestFindNumericFields_CatchesUnrecognizedMonetaryFieldName locks in
// the 2026-09-28 fix: a genuinely numeric-valued field whose name isn't
// one of the original 9 hardcoded needle words (price/amount/total/
// qty/quantity/cost/discount/fee/balance) must still be caught, since
// its own current value already proves it's numeric -- found live: a
// field named "unitValue" was silently skipped before this fix.
func TestFindNumericFields_CatchesUnrecognizedMonetaryFieldName(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "unitValue", Type: "text", Value: "19.99"},
		{Name: "vat", Type: "text", Value: "2.50"},
	}}
	fields := FindNumericFields(form)
	if len(fields) != 2 {
		t.Fatalf("expected both unrecognized-name numeric fields to be caught, got %d: %+v", len(fields), fields)
	}
}

// TestFindNumericFields_ExcludesKnownNonMonetaryNumericFields proves the
// new exclusion list still keeps out a genuinely numeric-valued field
// that's really an id/page-number/CSRF-token/date, not a price -- the
// same field shapes the OLD inclusion-list design excluded implicitly
// by simply never matching them.
func TestFindNumericFields_ExcludesKnownNonMonetaryNumericFields(t *testing.T) {
	form := htmlform.Form{Inputs: []htmlform.Input{
		{Name: "page_id", Type: "hidden", Value: "5"},
		{Name: "csrf_token", Type: "hidden", Value: "123456"},
		{Name: "year", Type: "number", Value: "2026"},
	}}
	fields := FindNumericFields(form)
	if len(fields) != 0 {
		t.Errorf("expected known non-monetary numeric fields to stay excluded, got %+v", fields)
	}
}

func TestTestNumericTampering_VulnerableServerAcceptsAndReflects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		fmt.Fprintf(w, "Order confirmed. Total: %s", r.FormValue("price"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
		{Name: "item", Type: "hidden", Value: "widget"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	// Exploited is deliberately always false now (see
	// TestNumericTampering's doc comment) -- this test confirms the
	// accept-and-reflect case is still caught and reported, at Medium
	// severity, not that Exploited gets set.
	found := false
	for _, f := range findings {
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
		if f.Exploited {
			t.Errorf("expected Exploited=false, got %+v", f)
		}
		if f.Severity == SeverityMedium {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a Medium-severity accept-and-reflect finding, got %+v", findings)
	}
}

// TestTestNumericTampering_NoFindingOnCoincidentalUnrelatedMatch locks
// in a real gap: a bare strings.Contains(body, tv) on a short generic
// tamper value ("0"/"-1") matched almost any real page, since values
// that short appear constantly in unrelated markup (CSS, tabindex,
// analytics IDs) with zero relation to whether the tampered field was
// actually accepted. This response accepts and rejects nothing
// explicitly (no rejection wording), and reflects "0" only inside
// unrelated markup far from any price/quantity-shaped vocabulary --
// it must NOT be reported as an accept-and-reflect finding.
func TestTestNumericTampering_NoFindingOnCoincidentalUnrelatedMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("filler content with no relation whatsoever to pricing at all. ", 10)+
			`<div style="margin:0" tabindex="0" data-ga-id="0"></div>`+
			strings.Repeat(" more unrelated filler content padding out this page. ", 10))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "accepts an invalid value") {
			t.Errorf("expected no accept-and-reflect finding from a coincidental unrelated \"0\" match, got %+v", f)
		}
	}
}

// TestTestNumericTampering_NoFindingWhenAcceptedButNotReflected is the
// FP-kill for the dropped "may accept an invalid value" Low: a server that
// returns a plain 2xx with no rejection wording AND never reflects the
// tampered value back gives no evidence the value was actually accepted.
// The old code still emitted a Low "may accept an invalid value" from that
// bare signal; it must now produce zero findings for every tamper value.
func TestTestNumericTampering_NoFindingWhenAcceptedButNotReflected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Always a generic success page -- never echoes the submitted
		// value, never any rejection wording. No way to tell the value was
		// used, so nothing is confirmable.
		fmt.Fprint(w, "<html><body>Thanks, your request was received.</body></html>")
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the value is accepted (2xx, no rejection) but never reflected, got %+v", findings)
	}
}

func TestTestNumericTampering_ProperlyValidatingServerRejects(t *testing.T) {
	// A genuinely properly-validating server: the submitted price must
	// both parse as a normal float AND match the item's real catalog
	// price (49.99) -- not just "be positive" -- and the field is
	// required, not optional.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !r.Form.Has("price") {
			http.Error(w, "missing required field: price", http.StatusBadRequest)
			return
		}
		price, err := strconv.ParseFloat(r.FormValue("price"), 64)
		if err != nil || math.IsInf(price, 0) || price != 49.99 {
			http.Error(w, "invalid price: does not match catalog", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "Order confirmed. Total: %s", r.FormValue("price"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	for _, f := range findings {
		if f.Exploited {
			t.Fatalf("expected no exploited finding against a properly-validating server, got %+v", f)
		}
	}
}

// TestTestNumericTampering_CatchesIntegerOverflow replicates the shape
// of HackerOne #1562515 (Glovo, integer overflow): a naive server-side
// check like "quantity > 0" passes for an enormous value, which then
// overflows a fixed-width integer during the actual price calculation
// and wraps around to something small or negative.
func TestTestNumericTampering_CatchesIntegerOverflow(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		qtyStr := r.FormValue("quantity")
		qty, err := strconv.ParseInt(qtyStr, 10, 32)
		if err != nil {
			// Simulates real int32 overflow wraparound (e.g. a naive
			// uint32(n) cast in the app's own language) rather than
			// Go's own out-of-range error, which is the realistic
			// server-side bug this technique targets.
			big, bigErr := strconv.ParseUint(qtyStr, 10, 64)
			if bigErr != nil {
				http.Error(w, "invalid quantity", http.StatusBadRequest)
				return
			}
			qty = int64(int32(big)) // wraps around, exactly like a real overflow bug
		}
		if qty <= 0 {
			http.Error(w, "invalid quantity: must be positive", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "Order confirmed. Quantity: %s", qtyStr)
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "quantity", Type: "text", Value: "2"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	exploited := false
	for _, f := range findings {
		// 4294967297 (2^32+1) is the one tamper value that wraps to a
		// small POSITIVE int32 (1) under this mock's uint64->int32
		// truncation, so it's the one that actually bypasses the
		// "quantity > 0" check rather than tripping it via a negative
		// wraparound the same way -1 already would.
		// Exploited is deliberately false now (see TestNumericTampering's
		// doc comment) -- this test only confirms the overflow value is
		// still caught and reported at all, at Medium severity.
		if f.Severity == SeverityMedium && strings.Contains(f.Evidence, "quantity=4294967297") {
			exploited = true
		}
	}
	if !exploited {
		t.Fatalf("expected the integer-overflow value to be caught and reported, got %+v", findings)
	}
}

func TestTestFieldOmission_FlagsSilentAcceptance(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		// A realistic bug: the cancellation fee is only added to the
		// total if its parameter is present at all -- omit it and the
		// server silently treats it as zero instead of rejecting the
		// now-incomplete request (HackerOne #614523, Eternal).
		fee := "0"
		if r.Form.Has("cancellation_fee") {
			fee = r.FormValue("cancellation_fee")
		}
		fmt.Fprintf(w, "Order confirmed. Fee: %s", fee)
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/cancel", Method: "POST", Inputs: []htmlform.Input{
		{Name: "cancellation_fee", Type: "text", Value: "25.00"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/order", form, false, nil)
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "silently ignored when omitted") {
			found = true
			if f.Exploited {
				t.Error("expected field-omission findings to never claim Exploited=true (no reflected value to confirm against)")
			}
		}
	}
	if !found {
		t.Fatalf("expected a field-omission finding, got %+v", findings)
	}
}

func TestTestFieldOmission_NotFlaggedWhenFieldRequired(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !r.Form.Has("cancellation_fee") {
			http.Error(w, "missing required field: cancellation_fee", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "Order confirmed. Fee: %s", r.FormValue("cancellation_fee"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/cancel", Method: "POST", Inputs: []htmlform.Input{
		{Name: "cancellation_fee", Type: "text", Value: "25.00"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/order", form, false, nil)
	for _, f := range findings {
		if strings.Contains(f.Title, "silently ignored when omitted") {
			t.Fatalf("expected no omission finding against a server that requires the field, got %+v", f)
		}
	}
}

// TestTestFieldOmission_RejectedProducesNoNoiseFindings is the
// regression test for the standing "no false-positive noise" rule:
// testFieldOmission's own failure path used to persist an Info "tried
// omitting X; rejected" Finding per numeric field, mirroring the exact
// noise class TestNumericTampering's own tamper-value loop was already
// fixed for. A target that rejects every field-omission attempt must
// now produce zero findings from this path.
func TestTestFieldOmission_RejectedProducesNoNoiseFindings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if !r.Form.Has("cancellation_fee") || !r.Form.Has("shipping_amount") {
			http.Error(w, "missing required field", http.StatusBadRequest)
			return
		}
		fmt.Fprint(w, "Order confirmed.")
	}))
	defer srv.Close()

	fields := []htmlform.Input{
		{Name: "cancellation_fee", Type: "text", Value: "25.00"},
		{Name: "shipping_amount", Type: "text", Value: "5.00"},
	}
	baseline := map[string]string{"cancellation_fee": "25.00", "shipping_amount": "5.00"}
	client := newClient(context.Background())
	findings := testFieldOmission(context.Background(), client, srv.URL+"/order", "POST", baseline, fields, nil)
	if len(findings) != 0 {
		t.Fatalf("expected zero findings when every field-omission attempt is rejected (no more per-field noise rows), got %+v", findings)
	}
}

func TestDetectWorkflowSteps(t *testing.T) {
	pages := []string{
		"https://example.com/checkout/step-1",
		"https://example.com/checkout/step-2",
		"https://example.com/checkout/step-3",
		"https://example.com/about",
	}
	steps := DetectWorkflowSteps(pages)
	if len(steps) != 1 || steps[0] != "https://example.com/checkout/step-3" {
		t.Fatalf("expected [step-3], got %v", steps)
	}
}

func TestDetectWorkflowSteps_SingleStepIgnored(t *testing.T) {
	pages := []string{"https://example.com/checkout/step-1", "https://example.com/about"}
	steps := DetectWorkflowSteps(pages)
	if len(steps) != 0 {
		t.Fatalf("expected no groups for a lone step URL, got %v", steps)
	}
}

func TestTestStepSkip_FlagsDirectAccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>Step 3: Confirm your order</body></html>")
	}))
	defer srv.Close()

	findings := TestStepSkip(context.Background(), srv.URL+"/checkout/step-3")
	if len(findings) != 1 || !strings.Contains(findings[0].Title, "Possible workflow step-skip") {
		t.Fatalf("expected a step-skip finding, got %+v", findings)
	}
	if findings[0].RawRequest == "" {
		t.Error("expected a captured raw request")
	}
}

// TestTestStepSkip_RedirectsToLoginNotFlagged is the regression test
// for the standing "no false-positive noise" rule: a step-skip attempt
// that gets bounced back to a login/restart page is a clean rejection,
// not evidence of anything -- the fixed behavior is exactly zero
// findings, where this used to report an Info-level "did not reach the
// page directly" noise row for every rejected attempt.
func TestTestStepSkip_RedirectsToLoginNotFlagged(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><body><form><input type="password" name="pw"></form>Please log in</body></html>`)
	}))
	defer srv.Close()

	findings := TestStepSkip(context.Background(), srv.URL+"/checkout/step-3")
	if len(findings) != 0 {
		t.Fatalf("expected no findings when a step-skip attempt is bounced back to a login page (no more noise rows), got %+v", findings)
	}
}
