package bizlogic

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"bbtool/internal/htmlform"
)

// TestTestNumericTampering_AggressiveCompletesZeroTotalOrder proves the
// opt-in checkout-completion proof: a tampered value reflected at a
// review step whose follow-up complete-order step produces a free
// (total <= 0) order, created WITHOUT any payment-card step, is driven
// to completion and reported Exploited:true -- the server actually
// accepted the tampered value into a confirmed order.
func TestTestNumericTampering_AggressiveCompletesZeroTotalOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.URL.Path {
		case "/checkout":
			// The review step: reflect the tampered price back, and offer a
			// follow-up "Place Order" form that carries the tampered total
			// forward in a hidden field. No payment-card field anywhere.
			price := r.FormValue("price")
			fmt.Fprintf(w, `Review your order. Total: %s
<form action="/place-order" method="POST">
<input type="hidden" name="total" value="%s">
<input type="submit" name="confirm" value="Place Order">
</form>`, price, price)
		case "/place-order":
			// The completion step: creates a pending/unpaid order record and
			// echoes the (tampered) total. No payment is taken.
			total := r.FormValue("total")
			fmt.Fprintf(w, "Order #10023 confirmed. Status: pending. Total: %s", total)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
		{Name: "item", Type: "hidden", Value: "widget"},
	}}

	// aggressive=false must behave exactly as before: no Exploited:true.
	for _, f := range TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil) {
		if f.Exploited {
			t.Fatalf("aggressive=false must never set Exploited=true, got %+v", f)
		}
	}

	// aggressive=true must complete the free order and prove it.
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, true, nil)
	completed := false
	for _, f := range findings {
		if f.Exploited {
			if !strings.Contains(f.Title, "accepted into a completed order") {
				t.Errorf("unexpected Exploited finding title: %q", f.Title)
			}
			if f.RawRequest == "" {
				t.Errorf("completed finding %q has no captured raw request", f.Title)
			}
			completed = true
		}
	}
	if !completed {
		t.Fatalf("expected an Exploited:true completed-order finding with aggressive=true, got %+v", findings)
	}
}

// TestTestNumericTampering_AggressiveNeverCompletesRealPaymentFlow proves
// the hard constraint: when completing the checkout would require a real
// payment-card step, the flow is NEVER completed -- the completion
// endpoint is never even called, and the result stays the reflected-at-
// review Exploited:false finding.
func TestTestNumericTampering_AggressiveNeverCompletesRealPaymentFlow(t *testing.T) {
	var payCalled atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.URL.Path {
		case "/checkout":
			// The review step reflects the tampered price, but completing the
			// order requires entering real credit-card details (a real
			// payment gateway step).
			price := r.FormValue("price")
			fmt.Fprintf(w, `Review your order. Total: %s. Enter your credit card (Stripe) to pay.
<form action="/pay" method="POST">
<input type="hidden" name="total" value="%s">
<input type="text" name="card_number" value="">
<input type="text" name="cvv" value="">
<input type="submit" name="pay" value="Pay Now">
</form>`, price, price)
		case "/pay":
			// Must never be reached: that would mean submitting card data /
			// completing a real paid transaction.
			payCalled.Store(true)
			fmt.Fprint(w, "Order #55 confirmed. Payment successful. Total: paid")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "price", Type: "text", Value: "49.99"},
		{Name: "item", Type: "hidden", Value: "widget"},
	}}

	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, true, nil)
	for _, f := range findings {
		if f.Exploited {
			t.Fatalf("a real-payment-gateway flow must never be auto-completed (Exploited stays false), got %+v", f)
		}
	}
	if payCalled.Load() {
		t.Fatal("the payment endpoint was called -- real payment details must never be submitted")
	}
	// The reflected-at-review Medium finding should still be present.
	found := false
	for _, f := range findings {
		if strings.Contains(f.Title, "accepts an invalid value") && f.Severity == SeverityMedium {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected the reflected-at-review Medium Exploited:false finding to remain, got %+v", findings)
	}
}
