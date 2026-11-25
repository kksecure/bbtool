package couponabuse

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"bbtool/internal/modules/apischema"
)

func TestIsCandidateApplyEndpoint_MatchesCouponField(t *testing.T) {
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	field, ok := IsCandidateApplyEndpoint(ep)
	if !ok || field != "code" {
		t.Fatalf("expected a candidate apply endpoint with codeField=code, got field=%q ok=%v", field, ok)
	}
}

func TestIsCandidateApplyEndpoint_BareCodeFieldRequiresPathContext(t *testing.T) {
	// A bare "code" field on an unrelated endpoint (e.g. an OTP/2FA
	// verification call) must NOT be mistaken for a coupon-apply
	// endpoint -- "code" alone is far too generic a field name.
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/verify-otp", "application/json", `{"code":"123456"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	if _, ok := IsCandidateApplyEndpoint(ep); ok {
		t.Fatal("expected no candidate match for a bare 'code' field with no coupon-context path")
	}
}

func TestIsCandidateApplyEndpoint_ExcludesPaymentPath(t *testing.T) {
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/payment/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	if _, ok := IsCandidateApplyEndpoint(ep); ok {
		t.Fatal("expected a payment-path endpoint to be excluded even though it also matches coupon vocabulary")
	}
}

func TestIsCandidateApplyEndpoint_ExcludesRemoveEndpoint(t *testing.T) {
	// The report's own documented sibling endpoint (section 4.3):
	// "POST /api/cart/coupon/remove -- Remove a promotion code from
	// cart". Shares every bit of apply-endpoint vocabulary but must
	// never be mistaken for an apply endpoint -- see excludedPathRe's
	// own doc comment.
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/cart/coupon/remove", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	if field, ok := IsCandidateApplyEndpoint(ep); ok {
		t.Fatalf("expected a coupon-REMOVAL endpoint to be excluded, got field=%q ok=true", field)
	}
}

func TestMineAdvertisedCodes_FindsBannerCode(t *testing.T) {
	// The report's own real banner text.
	pageText := "October exclusive: NIGHT20 gives 20% off The Midnight Collection"
	codes := MineAdvertisedCodes(pageText)
	if len(codes) != 1 || codes[0] != "NIGHT20" {
		t.Fatalf("expected to mine [NIGHT20], got %v", codes)
	}
}

func TestMineAdvertisedCodes_IgnoresUnrelatedAllCapsText(t *testing.T) {
	pageText := "Check out our FAQ and the NEW arrivals in SALE now, read our HTML sitemap."
	if codes := MineAdvertisedCodes(pageText); len(codes) != 0 {
		t.Fatalf("expected no code mined from unrelated all-caps nav/marketing text, got %v", codes)
	}
}

func TestMineAdvertisedCodes_RequiresNearbyContext(t *testing.T) {
	// A code-shaped token with NO coupon/discount vocabulary anywhere
	// near it must not be mined -- e.g. a product SKU.
	pageText := "Product reference WELCOME25 is currently out of stock, check back later."
	if codes := MineAdvertisedCodes(pageText); len(codes) != 0 {
		t.Fatalf("expected no code mined without nearby marketing context, got %v", codes)
	}
}

func TestMineAdvertisedCodes_RealWorldAnnouncementBannerFindsRealCodeNotJustUnrelatedEarlierToken(t *testing.T) {
	// The EXACT real-world bug found live (2026-10-19) against the
	// actual Intigriti "Halloween Store" challenge: three adjacent
	// inline <span>s with no separating whitespace render as one
	// unbroken run of text, and the banner is CSS text-transform:
	// uppercase-styled, so document.body.innerText itself comes back
	// already upper-cased (Chrome's innerText reflects CSS text-
	// transform, unlike textContent) -- "COMPLIMENTARY DELIVERY OVER
	// €45OCTOBER EXCLUSIVE: NIGHT20 GIVES 20% OFF ...". An earlier
	// UNRELATED all-caps token ("COMPLIMENTARY") sits well within a
	// naive proximity window of a LATER, real code's own "% OFF"
	// callout. The real code (NIGHT20) must still be found, not
	// shadowed by the earlier false candidate.
	pageText := "COMPLIMENTARY DELIVERY OVER €45OCTOBER EXCLUSIVE: NIGHT20 GIVES 20% OFF THE MIDNIGHT COLLECTIONONLY HERE UNTIL MIDNIGHT"
	codes := MineAdvertisedCodes(pageText)
	// The digit requirement (see MineAdvertisedCodes' own doc comment)
	// should ALSO filter out every ordinary all-caps sentence word
	// (COMPLIMENTARY, OCTOBER, EXCLUSIVE, GIVES, MIDNIGHT, COLLECTION,
	// UNTIL -- confirmed live as real noise this exact banner produced),
	// leaving only the real code.
	if len(codes) != 1 || codes[0] != "NIGHT20" {
		t.Fatalf("expected exactly [NIGHT20], got %v", codes)
	}
}

func TestIsNewsletterShapedEndpoint_MatchesSignupField(t *testing.T) {
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/newsletter", "application/json", `{"email":"test@test.com"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	field, ok := IsNewsletterShapedEndpoint(ep)
	if !ok || field != "email" {
		t.Fatalf("expected a newsletter-shaped endpoint with emailField=email, got field=%q ok=%v", field, ok)
	}
}

func TestHarvestCode_FindsCodeInNewsletterResponse(t *testing.T) {
	body := []byte(`{"ok":true,"code":"NEWS30","message":"Your first-order code is ready."}`)
	code, ok := HarvestCode(body)
	if !ok || code != "NEWS30" {
		t.Fatalf("expected to harvest NEWS30, got code=%q ok=%v", code, ok)
	}
}

func TestHarvestCode_IgnoresUnrelatedCodeShapedField(t *testing.T) {
	// "statusCode" is not an exact "code" match and carries no coupon/
	// promo vocabulary -- must not be mistaken for a promo code field.
	body := []byte(`{"statusCode":"OK200","requestId":"abc123xyz999"}`)
	if code, ok := HarvestCode(body); ok {
		t.Fatalf("expected no code harvested from an unrelated statusCode field, got %q", code)
	}
}

// newHalloweenStoreServer reproduces the EXACT real-world coupon-stacking
// bug documented in Report.txt (Intigriti "Halloween Store" challenge):
// POST /api/cart/coupon accepts {"code":...}, and -- vulnerable=true --
// never checks whether the code was already applied before incrementing
// its own use count and recalculating the discount, exactly mirroring
// section 5.4/5.5's own described server logic. subtotal/percent values
// match the report's own (66600 cents, NIGHT20=20%).
func newHalloweenStoreServer(t *testing.T, vulnerable bool) *httptest.Server {
	t.Helper()
	const subtotal = 66600
	const percent = 20

	var mu sync.Mutex
	applied := map[string]int{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		mu.Lock()
		defer mu.Unlock()

		if req.Code != "NIGHT20" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code","message":"Invalid code."}`))
			return
		}

		if !vulnerable && applied[req.Code] > 0 {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"ok":false,"error":"already_applied","message":"This code is already active."}`))
			return
		}

		applied[req.Code]++
		count := applied[req.Code]
		discount := subtotal * percent * count / 100
		total := subtotal - discount
		if total < 0 {
			total = 0
		}
		resp := fmt.Sprintf(`{"message":"%d%% promotion applied.","subtotal":%d,"discount":%d,"total":%d,"promotions":[{"code":%q,"percent":%d,"count":%d}]}`,
			percent, subtotal, discount, total, req.Code, percent, count)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestTestReapplication_DetectsRealWorldCouponStackingBug(t *testing.T) {
	srv := newHalloweenStoreServer(t, true)
	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "NIGHT20", nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Errorf("expected Exploited=true for a genuine, structurally-proven coupon-stacking bug, got false. Description: %s", f.Description)
	}
	if f.Severity != SeverityHigh {
		t.Errorf("expected SeverityHigh, got %q", f.Severity)
	}
	if !strings.Contains(f.Evidence, "discount") && !strings.Contains(f.Evidence, "total") {
		t.Errorf("expected evidence to reference the discount/total field movement, got %q", f.Evidence)
	}
}

func TestTestReapplication_NoFindingWhenServerRejectsDuplicate(t *testing.T) {
	srv := newHalloweenStoreServer(t, false) // properly guarded
	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "NIGHT20", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the server correctly rejects reapplication, got %+v", findings)
	}
}

func TestTestReapplication_NoFindingWhenFirstApplicationAlreadyFails(t *testing.T) {
	srv := newHalloweenStoreServer(t, true)
	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	// A mined/harvested candidate that's wrong -- not a real code at all.
	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "GARBAGE123", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the candidate code was never valid to begin with, got %+v", findings)
	}
}

// TestTestReapplication_NoFindingWhenNoMonetaryDataEvenIfBothSucceed is
// the FP-kill: a benign endpoint that re-acks the same code twice (both
// 2xx, no rejection) but carries NO monetary/count field to compare must
// produce NO finding. The old code emitted a Medium "possible coupon
// reuse" purely from that look-alike "both succeeded" signal -- a false
// positive on endpoints that simply acknowledge a code without re-applying
// it. Only a measured monetary/count change (the proven path) is reported.
func TestTestReapplication_NoFindingWhenNoMonetaryDataEvenIfBothSucceed(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "NIGHT20", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding without a measurable monetary/count change, got %d: %+v", len(findings), findings)
	}
}

func TestTestReapplication_NoFindingWhenBlockPageOnSecondCall(t *testing.T) {
	var calls int
	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"message":"20% promotion applied.","subtotal":66600,"discount":13320,"total":53280}`))
			return
		}
		// A WAF/edge interstitial shaped adversarially: valid JSON (so
		// it survives json.Unmarshal, unlike a plain HTML block page),
		// carrying a "total":0 field that would otherwise look like
		// favorable monetary evidence, and NONE of rejectionWordRe's
		// own wording (no "error"/"invalid"/"denied"/"forbidden"/...)
		// -- only "security policy" (a LooksLikeBlockPage marker) gives
		// it away. This isolates the dedicated LooksLikeBlockPage guard
		// specifically: without it, this fixture would otherwise be
		// misread as "total dropped from 53280 to 0", a false Exploited
		// claim.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"total":0,"note":"blocked by security policy"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "NIGHT20", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding when the 2nd response is a WAF block page misread as a real distinct response, got %+v", findings)
	}
}

func TestTest_OrchestratorHarvestsCodeFromNewsletterThenDetectsCouponStacking(t *testing.T) {
	const subtotal = 66600
	const percent = 30 // NEWS30

	var mu sync.Mutex
	applied := map[string]int{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/newsletter", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"code":"NEWS30","message":"Your first-order code is ready."}`))
	})
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Code != "NEWS30" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		mu.Lock()
		defer mu.Unlock()
		applied[req.Code]++
		count := applied[req.Code]
		discount := subtotal * percent * count / 100
		total := subtotal - discount
		if total < 0 {
			total = 0
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"message":"%d%% promotion applied.","subtotal":%d,"discount":%d,"total":%d}`, percent, subtotal, discount, total)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	newsletterEP, ok := apischema.FromRequest("POST", srv.URL+"/api/newsletter", "application/json", `{"email":"test@test.com"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the newsletter endpoint")
	}
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	// No knownCodes passed -- the orchestrator must discover NEWS30
	// entirely on its own via the newsletter probe.
	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{newsletterEP, couponEP}, nil, nil, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding after discovering the code via the newsletter endpoint, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
	if !strings.Contains(findings[0].URL, "/api/cart/coupon") {
		t.Errorf("expected the finding to point at the coupon endpoint, got URL=%q", findings[0].URL)
	}
}

func TestTest_NoFindingWhenNoCodeEverDiscovered(t *testing.T) {
	srv := newHalloweenStoreServer(t, true)
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	// No newsletter-shaped endpoint among eps, and no knownCodes -- the
	// orchestrator has nothing to try and must not guess.
	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{couponEP}, nil, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no findings when no code was ever discovered, got %+v", findings)
	}
}

func TestTest_CodeOrderIsDeterministicNotRandomMapIteration(t *testing.T) {
	// maxCodesPerEndpoint is 3. Found live (2026-10-19, the real
	// Intigriti "Halloween Store" scan): the tried-code list used to be
	// built from `for c := range aMap`, so Go's randomized map
	// iteration order decided which 3 of N known codes survived this
	// cap -- the one REAL code could be (and, confirmed live, sometimes
	// was) silently dropped behind noise candidates on an unlucky run.
	// With order now preserved exactly as given, a code placed 4th of 4
	// must be deterministically excluded by the cap every single time,
	// and a code placed 1st must be found every single time -- run
	// several times each to rule out the randomness the old
	// implementation had (a flaky test over a flaky implementation is
	// the only way to actually prove non-determinism is gone).
	couponEP, ok := apischema.FromRequest("POST", "https://placeholder.invalid/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	fourthPlaceCodes := []string{"WRONG1", "WRONG2", "WRONG3", "NIGHT20"}
	for i := 0; i < 20; i++ {
		srv := newHalloweenStoreServer(t, true)
		ep := couponEP
		ep.Path = srv.URL + "/api/cart/coupon"
		findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{ep}, nil, fourthPlaceCodes, nil)
		if len(findings) != 0 {
			t.Fatalf("run %d: expected the 4th-place real code to be deterministically excluded by maxCodesPerEndpoint, but got %+v", i, findings)
		}
	}

	firstPlaceCodes := []string{"NIGHT20", "WRONG1", "WRONG2", "WRONG3"}
	for i := 0; i < 20; i++ {
		srv := newHalloweenStoreServer(t, true)
		ep := couponEP
		ep.Path = srv.URL + "/api/cart/coupon"
		findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{ep}, nil, firstPlaceCodes, nil)
		if len(findings) != 1 || !findings[0].Exploited {
			t.Fatalf("run %d: expected the 1st-place real code (within the cap) to be found every time, got %+v", i, findings)
		}
	}
}

// newEmptyCartRequiringServer models the EXACT real-world shape found
// live (2026-10-19, the real Intigriti "Halloween Store" challenge):
// POST /api/cart/coupon rejects outright (its own real
// {"error":"empty_cart",...} shape, HTTP 400) unless the SAME session
// already has an item in its cart via POST /api/cart/items first.
func newEmptyCartRequiringServer(t *testing.T) *httptest.Server {
	t.Helper()
	const subtotal = 66600
	const percent = 20

	var mu sync.Mutex
	hasItem := false
	applied := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/items", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hasItem = true
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"message":"added"}`))
	})
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		mu.Lock()
		defer mu.Unlock()

		if !hasItem {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"empty_cart","message":"Add something to your bag first."}`))
			return
		}
		if req.Code != "NIGHT20" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code","message":"Invalid code."}`))
			return
		}
		applied++
		discount := subtotal * percent * applied / 100
		total := subtotal - discount
		if total < 0 {
			total = 0
		}
		resp := fmt.Sprintf(`{"message":"%d%% promotion applied.","subtotal":%d,"discount":%d,"total":%d,"promotions":[{"code":%q,"percent":%d,"count":%d}]}`,
			percent, subtotal, discount, total, req.Code, percent, applied)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestTest_PopulatesCartBeforeTestingReapplication locks in a real live
// gap (2026-10-19, the real Intigriti "Halloween Store" challenge):
// couponabuse's own HTTP client doesn't automatically inherit cart
// state from whatever the live browser's crawl session separately
// added earlier, so even a genuinely valid, correctly-discovered code
// got rejected on the very first application (empty cart) -- correctly
// producing no false finding, but also no real test coverage at all.
// Test must discover and call the real add-to-cart endpoint (captured
// here with a REAL product ID, the same way authcrawl.
// TriggerActionButtons' own "Add to bag" click captures it live) BEFORE
// attempting any coupon-apply test.
func TestTest_PopulatesCartBeforeTestingReapplication(t *testing.T) {
	srv := newEmptyCartRequiringServer(t)

	cartItemEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/items", "application/json", `{"productId":"midnight-vault"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the cart-items endpoint")
	}
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{cartItemEP, couponEP}, nil, []string{"NIGHT20"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding once the cart was populated first, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
}

// TestIsCandidateCartItemEndpoint_MatchesRealAddToCartShape confirms the
// detection logic itself against the real captured request shape.
func TestIsCandidateCartItemEndpoint_MatchesRealAddToCartShape(t *testing.T) {
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/cart/items", "application/json", `{"productId":"midnight-vault"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	if !IsCandidateCartItemEndpoint(ep) {
		t.Fatal("expected a real add-to-cart endpoint shape to be recognized")
	}
}

func TestIsCandidateCartItemEndpoint_DoesNotMatchTheCouponEndpointItself(t *testing.T) {
	ep, ok := apischema.FromRequest("POST", "https://example.com/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}
	if IsCandidateCartItemEndpoint(ep) {
		t.Fatal("expected the coupon-apply endpoint itself to never be mistaken for an add-to-cart endpoint")
	}
}

// TestReapplication_CompletesCheckoutAndCapturesFlagWhenPriceReachesZero
// models the exact end state of the real Intigriti "Halloween Store"
// challenge (Report.txt): once coupon-stacking drives a cost field to
// zero, a real attacker's next step is to actually complete the
// checkout -- the server then returns a receipt carrying the flag
// (`{"receipt":{"orderId":"...","paid":0,"credit":...,"flag":"INTIGRITI{...}"}}`,
// the EXACT real shape from the report). This proves attemptCheckout
// fires automatically off TestReapplication's own Exploited:true
// branch and the captured flag/receipt is embedded into the finding --
// without TestReapplication/attemptCheckout knowing anything about
// "INTIGRITI" specifically (genericFlagRe is platform-agnostic).
func TestReapplication_CompletesCheckoutAndCapturesFlagWhenPriceReachesZero(t *testing.T) {
	const subtotal = 66600
	const percent = 50 // a code worth 50% off, applied twice = 100% off = free

	var mu sync.Mutex
	applied := 0
	checkoutCalls := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if req.Code != "HALF50" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		applied++
		discount := subtotal * percent * applied / 100
		total := subtotal - discount
		if total < 0 {
			total = 0
		}
		resp := fmt.Sprintf(`{"message":"%d%% promotion applied.","subtotal":%d,"discount":%d,"total":%d}`, percent, subtotal, discount, total)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	})
	mux.HandleFunc("/api/checkout", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		checkoutCalls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"receipt":{"orderId":"BLE-BA025AD10E","paid":0,"credit":6600,"message":"Thank you for your order!","flag":"INTIGRITI{094638e6-ba2f-4c50-8bb4-41ced0d5debd}"}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}
	checkoutEP, ok := apischema.FromRequest("POST", srv.URL+"/api/checkout", "application/json", `{"confirm":true}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the checkout endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, couponEP, "code", "HALF50",
		[]apischema.Endpoint{couponEP, checkoutEP}, nil)

	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Fatalf("expected Exploited=true, got false. Description: %s", f.Description)
	}
	mu.Lock()
	calls := checkoutCalls
	mu.Unlock()
	if calls != 1 {
		t.Fatalf("expected attemptCheckout to call the checkout endpoint exactly once, got %d calls", calls)
	}
	wantFlag := "INTIGRITI{094638e6-ba2f-4c50-8bb4-41ced0d5debd}"
	if !strings.Contains(f.Description, wantFlag) {
		t.Errorf("expected the captured flag in the finding Description, got: %s", f.Description)
	}
	if !strings.Contains(f.Evidence, wantFlag) {
		t.Errorf("expected the captured flag in the finding Evidence, got: %s", f.Evidence)
	}
	if !strings.Contains(f.Evidence, "orderId=BLE-BA025AD10E") {
		t.Errorf("expected the receipt's orderId to also be captured, got: %s", f.Evidence)
	}
}

// TestReapplication_DoesNotAttemptCheckoutWhenPriceOnlyReducedNotZero
// proves the gating condition in TestReapplication's Exploited:true
// branch (a cost field must reach <= 0, not merely drop) actually
// works -- a reduced-but-still-nonzero price must NEVER trigger a real
// checkout call, since that would mean actually completing a real paid
// transaction rather than a free one (see attemptCheckout's own doc
// comment). A checkout endpoint IS present among eps here (so this
// isolates the price-gate itself, not just "no checkout endpoint was
// ever offered").
func TestReapplication_DoesNotAttemptCheckoutWhenPriceOnlyReducedNotZero(t *testing.T) {
	const subtotal = 66600
	const percent = 20 // NIGHT20 -- twice = 40% off, total stays well above zero

	var mu sync.Mutex
	applied := 0
	checkoutCalls := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if req.Code != "NIGHT20" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		applied++
		discount := subtotal * percent * applied / 100
		total := subtotal - discount
		resp := fmt.Sprintf(`{"message":"%d%% promotion applied.","subtotal":%d,"discount":%d,"total":%d}`, percent, subtotal, discount, total)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	})
	mux.HandleFunc("/api/checkout", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		checkoutCalls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"receipt":{"orderId":"SHOULD-NOT-HAPPEN","flag":"INTIGRITI{should-not-be-captured}"}}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}
	checkoutEP, ok := apischema.FromRequest("POST", srv.URL+"/api/checkout", "application/json", `{"confirm":true}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the checkout endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, couponEP, "code", "NIGHT20",
		[]apischema.Endpoint{couponEP, checkoutEP}, nil)
	if len(findings) != 1 || !findings[0].Exploited {
		t.Fatalf("expected exactly 1 Exploited=true finding, got %+v", findings)
	}
	mu.Lock()
	calls := checkoutCalls
	mu.Unlock()
	if calls != 0 {
		t.Fatalf("expected checkout to never be called when price was only reduced (40%%), not zeroed, got %d calls", calls)
	}
	if strings.Contains(findings[0].Description, "SHOULD-NOT-HAPPEN") {
		t.Fatal("expected no checkout proof embedded when checkout was never actually completed")
	}
}

// newAlternatingGuardServer models the EXACT real-world guard shape
// found live (2026-10-20): a freshly-reset instance of the real
// Intigriti "Halloween Store" challenge rejects reapplying the SAME
// code that was JUST applied (the immediately-previous request,
// {"error":"coupon_already_applied"}, HTTP 409), but has no memory of
// any code applied before that -- so alternating NIGHT20, NEWS30,
// NIGHT20, NEWS30 gets every single one of those 4 submissions
// accepted, manually re-verified live by hand (orderId
// BLE-DC46CB11C8, a real, fresh checkout -- not the original report's
// own BLE-BA025AD10E) and used to drive subtotal 66600 to total=0
// (20%+30%+20%+30%=100%) before capturing the real flag from the
// checkout receipt. subtotal/percentages/codes here match the real
// target exactly.
func newAlternatingGuardServer(t *testing.T) *httptest.Server {
	t.Helper()
	const subtotal = 66600
	percents := map[string]int{"NIGHT20": 20, "NEWS30": 30}

	var mu sync.Mutex
	lastCode := ""
	counts := map[string]int{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)

		mu.Lock()
		defer mu.Unlock()

		if _, known := percents[req.Code]; !known {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		if req.Code == lastCode {
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"ok":false,"error":"coupon_already_applied","message":"Coupon already applied."}`))
			return
		}
		lastCode = req.Code
		counts[req.Code]++

		totalPercent := 0
		for code, c := range counts {
			totalPercent += percents[code] * c
		}
		if totalPercent > 100 {
			totalPercent = 100
		}
		discount := subtotal * totalPercent / 100
		total := subtotal - discount
		resp := fmt.Sprintf(`{"ok":true,"message":"promotion applied.","subtotal":%d,"discount":%d,"total":%d}`, subtotal, discount, total)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resp))
	})
	mux.HandleFunc("/api/checkout", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"receipt":{"orderId":"TEST-ALT-STACK","paid":0,"flag":"INTIGRITI{test-alternating-stack}"}}`))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestTestReapplication_NoFindingWhenGuardOnlyBlocksImmediateSameCode
// proves the ORDINARY same-code-twice probe correctly finds NOTHING
// against this smarter guard -- it only blocks the exact pattern
// TestReapplication itself tries, which is genuinely safe on its own;
// TestAlternatingReapplication (below) is what's needed to actually
// catch the real bug here.
func TestTestReapplication_NoFindingWhenGuardOnlyBlocksImmediateSameCode(t *testing.T) {
	srv := newAlternatingGuardServer(t)
	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"NIGHT20"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", "NIGHT20", nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding from the same-code-twice probe against a guard that correctly blocks exactly that, got %+v", findings)
	}
}

func TestTestAlternatingReapplication_DetectsRealWorldAlternatingStackingBug(t *testing.T) {
	srv := newAlternatingGuardServer(t)
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}
	checkoutEP, ok := apischema.FromRequest("POST", srv.URL+"/api/checkout", "application/json", `{"confirm":true}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the checkout endpoint")
	}

	findings := TestAlternatingReapplication(context.Background(), srv.Client(), srv.URL, couponEP, "code",
		[]string{"NIGHT20", "NEWS30"}, []apischema.Endpoint{couponEP, checkoutEP}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding, got %d: %+v", len(findings), findings)
	}
	f := findings[0]
	if !f.Exploited {
		t.Fatalf("expected Exploited=true, got false. Description: %s", f.Description)
	}
	wantFlag := "INTIGRITI{test-alternating-stack}"
	if !strings.Contains(f.Description, wantFlag) {
		t.Errorf("expected the captured flag in the finding Description, got: %s", f.Description)
	}
	if !strings.Contains(f.Evidence, wantFlag) {
		t.Errorf("expected the captured flag in the finding Evidence, got: %s", f.Evidence)
	}
}

func TestTestAlternatingReapplication_RequiresAtLeastTwoCodes(t *testing.T) {
	srv := newAlternatingGuardServer(t)
	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestAlternatingReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", []string{"NIGHT20"}, nil, nil)
	if findings != nil {
		t.Fatalf("expected nil with fewer than 2 known codes, got %+v", findings)
	}
}

// TestTestAlternatingReapplication_NoFindingWhenGuardTracksAllAppliedCodes
// is the negative control: a server that genuinely tracks EVERY code
// ever applied (not just the most recent one) must produce no finding
// -- proves this check doesn't just flag "two different codes applied"
// as a bug on its own (that's ordinary, intended multi-coupon support).
func TestTestAlternatingReapplication_NoFindingWhenGuardTracksAllAppliedCodes(t *testing.T) {
	const subtotal = 66600
	percents := map[string]int{"NIGHT20": 20, "NEWS30": 30}
	var mu sync.Mutex
	everApplied := map[string]bool{}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if _, known := percents[req.Code]; !known {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		if everApplied[req.Code] {
			// Adversarial: the rejection ALSO carries a misleading
			// "total":0 field, the same adversarial shape
			// TestTestReapplication_NoFindingWhenBlockPageOnSecondCall
			// already uses for the ordinary reapplication probe --
			// isolates looksRejected's own guard specifically, since
			// without it this would misread as real monetary evidence.
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte(`{"ok":false,"error":"coupon_already_applied","total":0}`))
			return
		}
		everApplied[req.Code] = true
		discount := subtotal * percents[req.Code] / 100
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":true,"subtotal":%d,"discount":%d,"total":%d}`, subtotal, discount, subtotal-discount)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	ep, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build an endpoint")
	}

	findings := TestAlternatingReapplication(context.Background(), srv.Client(), srv.URL, ep, "code", []string{"NIGHT20", "NEWS30"}, nil, nil)
	if len(findings) != 0 {
		t.Fatalf("expected no finding against a server that tracks every applied code, got %+v", findings)
	}
}

// TestTest_FindsAlternatingStackingViaOrchestratorWhenSameCodeGuardBlocksIt
// proves the full Test() orchestrator actually wires
// TestAlternatingReapplication in -- not just that the function works
// in isolation -- when the ordinary same-code-twice probe finds
// nothing.
func TestTest_FindsAlternatingStackingViaOrchestratorWhenSameCodeGuardBlocksIt(t *testing.T) {
	srv := newAlternatingGuardServer(t)
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{couponEP}, nil, []string{"NIGHT20", "NEWS30"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding from the orchestrator, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
	if !strings.Contains(findings[0].Title, "alternating") {
		t.Errorf("expected the alternating-stacking finding's own title, got %q", findings[0].Title)
	}
}

// newRestrictedCouponServer models the EXACT real-world shape found
// live (2026-10-21, the real Intigriti "Halloween Store" challenge):
// a coupon endpoint rejects every code with {"error":"coupon_restricted",
// "message":"Promotions are reserved for The Midnight Collection."}
// unless the cart's own product is specifically "midnight-vault" --
// the single most expensive of 6 real products (66600 vs 890-1490 for
// the others), exactly matching the real /api/products response
// captured live from the actual target.
func newRestrictedCouponServer(t *testing.T) *httptest.Server {
	t.Helper()
	var mu sync.Mutex
	cartProductID := ""
	applied := 0

	mux := http.NewServeMux()
	mux.HandleFunc("/api/products", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"products":[` +
			`{"id":"citrus-loops","name":"Citrus Loops","price":890},` +
			`{"id":"berry-hearts","name":"Berry Hearts","price":950},` +
			`{"id":"orchard-drops","name":"Orchard Drops","price":1090},` +
			`{"id":"cloud-twists","name":"Cloud Twists","price":1250},` +
			`{"id":"cocoa-crunch","name":"Cocoa Crunch","price":1490},` +
			`{"id":"midnight-vault","name":"The Midnight Collection","price":66600}` +
			`]}`))
	})
	mux.HandleFunc("/api/cart/items", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ProductID string `json:"productId"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		cartProductID = req.ProductID
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true,"message":"added"}`))
	})
	mux.HandleFunc("/api/cart/coupon", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		mu.Lock()
		defer mu.Unlock()
		if req.Code != "NIGHT20" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"invalid_code"}`))
			return
		}
		if cartProductID != "midnight-vault" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"error":"coupon_restricted","message":"Promotions are reserved for The Midnight Collection."}`))
			return
		}
		// Vulnerable to reapplication (stacks per use) once the right
		// product is in the cart -- isolates the product-selection fix
		// this test exists for; the reapplication-guard-bypass logic
		// itself is already covered by TestTestReapplication_* and
		// TestTestAlternatingReapplication_* elsewhere in this file.
		applied++
		discount := 20 * applied
		if discount > 100 {
			discount = 100
		}
		total := 66600 - 66600*discount/100
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(fmt.Sprintf(`{"ok":true,"subtotal":66600,"discount":%d,"total":%d}`, 66600*discount/100, total)))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// TestTest_PrefersHighestPricedProductWhenCouponIsProductRestricted
// proves the real bug fix: the cart-item endpoint's own captured
// baseline example names a cheap, ordinary product (citrus-loops,
// exactly what the live crawl's own captured example preserved), but
// Test() must discover the real product catalog via
// IsCandidateProductListEndpoint and override the cart population with
// the highest-priced product (midnight-vault) before testing the
// coupon endpoint at all -- without that, every application is
// rejected as "coupon_restricted" and the whole check silently finds
// nothing, exactly what happened live.
func TestTest_PrefersHighestPricedProductWhenCouponIsProductRestricted(t *testing.T) {
	srv := newRestrictedCouponServer(t)

	productListEP := apischema.Endpoint{Method: "GET", Path: srv.URL + "/api/products"}
	cartItemEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/items", "application/json", `{"productId":"citrus-loops"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the cart-item endpoint")
	}
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{productListEP, cartItemEP, couponEP}, nil, []string{"NIGHT20"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding once the highest-priced product is correctly selected, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
}

// TestTest_FindsProductListViaPagesWhenAbsentFromEps proves the REAL
// bug found live (2026-10-21, same target, a later re-run): a bare GET
// "list every product" endpoint with no query string/body fields is
// never added to eps by scan.go's own JS-mining step at all (its own
// comment there: "already covered via hostPages' normal GET page
// battery") -- confirmed live, every single real run until this fix,
// couponabuse silently found ZERO product-list candidates and fell
// straight back to whatever cheap product the cart-item baseline
// already carried, hitting "coupon_restricted" every time. This test
// deliberately leaves the product-list endpoint OUT of eps entirely
// and supplies it ONLY via pages (the host's own plain page-URL list),
// exactly matching the real gap.
func TestTest_FindsProductListViaPagesWhenAbsentFromEps(t *testing.T) {
	srv := newRestrictedCouponServer(t)

	cartItemEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/items", "application/json", `{"productId":"citrus-loops"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the cart-item endpoint")
	}
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	// No productListEP in eps at all -- only cartItemEP/couponEP, the
	// exact real shape found live.
	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{cartItemEP, couponEP},
		[]string{srv.URL + "/api/products"}, []string{"NIGHT20"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding once the product list is found via pages, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
}

func TestExtractHighestPricedProductID_FindsTheRealFlagshipProduct(t *testing.T) {
	body := []byte(`{"ok":true,"products":[` +
		`{"id":"citrus-loops","name":"Citrus Loops","price":890},` +
		`{"id":"midnight-vault","name":"The Midnight Collection","price":66600},` +
		`{"id":"cocoa-crunch","name":"Cocoa Crunch","price":1490}` +
		`]}`)
	id, ok := extractHighestPricedProductID(body)
	if !ok {
		t.Fatal("expected a product to be found")
	}
	if id != "midnight-vault" {
		t.Errorf("expected midnight-vault (the real highest-priced product), got %q", id)
	}
}

func TestExtractHighestPricedProductID_NoProductsReturnsFalse(t *testing.T) {
	if _, ok := extractHighestPricedProductID([]byte(`{"ok":true,"products":[]}`)); ok {
		t.Error("expected ok=false for an empty product list")
	}
}

// TestIsCandidateProductListEndpoint_MatchesRealListingPath proves the
// real /api/products shape still matches after anchoring the regex to
// the end of the path.
func TestIsCandidateProductListEndpoint_MatchesRealListingPath(t *testing.T) {
	ep := apischema.Endpoint{Method: "GET", Path: "https://example.com/api/products"}
	if !IsCandidateProductListEndpoint(ep) {
		t.Fatal("expected /api/products to match")
	}
}

// TestIsCandidateProductListEndpoint_DoesNotMatchASingleProductDetailPage
// locks in the real bug found live (2026-10-21): an earlier,
// unanchored version of productListPathContextRe matched "product"
// ANYWHERE in the path, so a single product's own detail page
// (/product/citrus-loops -- one specific item, never the full catalog)
// was wrongly treated as a candidate "list every product" endpoint,
// consuming maxProductListCandidates' own cap before the real listing
// endpoint was ever tried.
func TestIsCandidateProductListEndpoint_DoesNotMatchASingleProductDetailPage(t *testing.T) {
	ep := apischema.Endpoint{Method: "GET", Path: "https://example.com/product/citrus-loops"}
	if IsCandidateProductListEndpoint(ep) {
		t.Fatal("expected a single product's own detail page to never be mistaken for a product-listing endpoint")
	}
}

// TestTest_IgnoresProductDetailPagesAndFindsTheRealListingEndpoint
// reproduces the exact real scenario: pages carries several single-
// product detail URLs (what the crawl visits) ahead of the real
// listing endpoint, with maxProductListCandidates small enough that,
// before this fix, the detail pages alone would exhaust the cap.
func TestTest_IgnoresProductDetailPagesAndFindsTheRealListingEndpoint(t *testing.T) {
	srv := newRestrictedCouponServer(t)
	// A single-product detail page -- real HTML, not the catalog JSON,
	// so even if wrongly tried it can never yield a product ID.
	mux, ok := srv.Config.Handler.(*http.ServeMux)
	if !ok {
		t.Fatal("expected the test server's handler to be a *http.ServeMux")
	}
	mux.HandleFunc("/product/citrus-loops", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body>Citrus Loops</body></html>`))
	})
	mux.HandleFunc("/product/berry-hearts", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body>Berry Hearts</body></html>`))
	})
	mux.HandleFunc("/product/orchard-drops", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<html><body>Orchard Drops</body></html>`))
	})

	cartItemEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/items", "application/json", `{"productId":"citrus-loops"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the cart-item endpoint")
	}
	couponEP, ok := apischema.FromRequest("POST", srv.URL+"/api/cart/coupon", "application/json", `{"code":"placeholder"}`, false)
	if !ok {
		t.Fatal("expected FromRequest to build the coupon endpoint")
	}

	// Detail pages FIRST (the real crawl order), real listing LAST --
	// exactly the shape that broke before this fix.
	pages := []string{
		srv.URL + "/product/citrus-loops",
		srv.URL + "/product/berry-hearts",
		srv.URL + "/product/orchard-drops",
		srv.URL + "/api/products",
	}

	findings := Test(context.Background(), srv.Client(), srv.URL, []apischema.Endpoint{cartItemEP, couponEP}, pages, []string{"NIGHT20"}, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly 1 finding once the real listing endpoint is correctly reached, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got false. Description: %s", findings[0].Description)
	}
}
