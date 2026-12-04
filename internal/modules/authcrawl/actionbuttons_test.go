package authcrawl

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-rod/rod"

	"bbtool/internal/browserlaunch"
)

func newActionButtonTestBrowser(t *testing.T) *rod.Browser {
	t.Helper()
	bl := browserlaunch.New().Headless(true).Leakless(false)
	t.Cleanup(func() { browserlaunch.Release(bl) }) // deletes the temp profile after the test has closed the browser
	launchURL, err := browserlaunch.Launch(bl)
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	browser := rod.New().ControlURL(launchURL)
	if err := browser.Connect(); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { browser.Close() })
	return browser
}

// TestTriggerActionButtons_ClicksAFormlessActionButton locks in the
// EXACT real-world shape found live (2026-10-19, Intigriti "Halloween
// Store"): a bare <button type="button" data-add="..."> with no <form>
// ancestor at all, wired to a click listener that mutates the DOM --
// the same shape as that app's own real "Add to bag" button.
func TestTriggerActionButtons_ClicksAFormlessActionButton(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<button id="add-btn" data-add="midnight-vault">Add to bag</button>
				<div id="result"></div>
			</main>
			<script>
				document.getElementById('add-btn').addEventListener('click', function () {
					document.getElementById('result').textContent = 'clicked';
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 1 {
		t.Fatalf("expected exactly 1 button clicked, got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result != "clicked" {
		t.Errorf("expected the formless action button to actually be clicked, got result=%q", result)
	}
}

// TestTriggerActionButtons_NeverClicksAChromeOnlyButton mirrors
// uploadtest's own TestFindJSFileInput_NeverClicksAChromeOnlyTrigger --
// a button living only in shared site-wide chrome (header/nav/footer)
// has nothing to do with this specific page's own content and must
// never be clicked.
func TestTriggerActionButtons_NeverClicksAChromeOnlyButton(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<header>
				<button id="chrome-btn">Subscribe to newsletter</button>
			</header>
			<main>
				<h1>404</h1>
				<p>Oops! The page you're looking for doesn't exist.</p>
			</main>
			<div id="result"></div>
			<script>
				document.getElementById('chrome-btn').addEventListener('click', function () {
					document.getElementById('result').textContent = 'clicked';
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 0 {
		t.Errorf("expected 0 buttons clicked (the only candidate lives in <header> chrome), got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result == "clicked" {
		t.Error("expected the chrome-only button to NOT be clicked")
	}
}

// TestTriggerActionButtons_NeverClicksADangerousButton is the core
// safety guarantee this whole mechanism depends on: a button whose own
// text reads as a destructive/irreversible/session-ending action
// (Delete, Checkout, Log out, ...) must never be clicked, even though
// it's otherwise a perfectly normal, formless, content-area button that
// would pass every other filter.
func TestTriggerActionButtons_NeverClicksADangerousButton(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<button id="delete-btn">Delete my account</button>
				<button id="checkout-btn">Checkout now</button>
				<button id="logout-btn">Log out</button>
			</main>
			<div id="result"></div>
			<script>
				['delete-btn','checkout-btn','logout-btn'].forEach(function (id) {
					document.getElementById(id).addEventListener('click', function () {
						document.getElementById('result').textContent += id + ' ';
					});
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 0 {
		t.Errorf("expected 0 buttons clicked (all 3 candidates are destructive/session-ending actions), got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result != "" {
		t.Errorf("expected none of the dangerous buttons to have been clicked, got %q", result)
	}
}

// TestTriggerActionButtons_NeverClicksAButtonAlreadyInsideAForm proves
// this mechanism stays narrowly scoped to the gap it actually closes:
// a button that's already inside a real <form> is FillAndSubmitForms'
// own job, not this one's -- clicking it here too would just be a
// redundant, uncoordinated second submission of the same form.
func TestTriggerActionButtons_NeverClicksAButtonAlreadyInsideAForm(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<form id="f">
					<input name="q">
					<button type="submit">Apply</button>
				</form>
			</main>
			<div id="result"></div>
			<script>
				document.getElementById('f').addEventListener('submit', function (e) {
					e.preventDefault();
					document.getElementById('result').textContent = 'submitted';
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 0 {
		t.Errorf("expected 0 buttons clicked (the only candidate is inside a <form>, FillAndSubmitForms' own job), got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result == "submitted" {
		t.Error("expected the in-form button to NOT be clicked by this mechanism")
	}
}

// TestTriggerActionButtons_ClicksACursorPointerDivWithNoStructuralMarker
// is the generalization a live follow-up demanded: a framework can make
// literally ANY element clickable (a <div>/<span>/<li>) purely via CSS
// cursor:pointer plus an attached listener, with NONE of button/
// [role=button]/a/[onclick]'s own structural markers. This must still
// be found and clicked, not just the narrower structurally-marked set.
func TestTriggerActionButtons_ClicksACursorPointerDivWithNoStructuralMarker(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<div id="vote-div" style="cursor:pointer">Upvote</div>
				<div id="result"></div>
			</main>
			<script>
				document.getElementById('vote-div').addEventListener('click', function () {
					document.getElementById('result').textContent = 'clicked';
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 1 {
		t.Fatalf("expected exactly 1 element clicked, got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result != "clicked" {
		t.Errorf("expected the cursor:pointer div with no structural clickable marker to actually be clicked, got result=%q", result)
	}
}

// TestTriggerActionButtons_NeverDoubleFiresAWrapperAroundARealButton
// proves a cursor:pointer CONTAINER that merely wraps its own real
// <button> isn't ALSO clicked -- that would fire the same logical
// action twice from one visual control. Only the inner, more specific
// button is clicked.
func TestTriggerActionButtons_NeverDoubleFiresAWrapperAroundARealButton(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<div id="wrapper-div" style="cursor:pointer">
					<button id="inner-btn">Add to bag</button>
				</div>
				<div id="result">0</div>
			</main>
			<script>
				document.getElementById('inner-btn').addEventListener('click', function (e) {
					document.getElementById('result').textContent = String(Number(document.getElementById('result').textContent) + 1);
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	n := TriggerActionButtons(page)
	if n != 1 {
		t.Fatalf("expected exactly 1 element clicked (the inner button only, not the wrapper too), got %d", n)
	}
	result := page.MustElement("#result").MustText()
	if result != "1" {
		t.Errorf("expected the real action to fire exactly once, got result=%q", result)
	}
}

// TestTriggerActionButtons_FillsAnEmptyInputBeforeClickingSoAGuardedButtonActuallyFires
// locks in the EXACT real-world shape found live (2026-10-20, the real
// Intigriti "Halloween Store" challenge): a formless coupon-code
// <input> sitting next to a formless "Apply" button whose own click
// handler no-ops when the input is still empty. Before this fix, a
// blind click never produced a real network request at all, so the
// coupon endpoint's shape was never discovered for anything downstream
// (couponabuse) to test -- confirmed live: a full 3-hour scan never
// once captured a request to the real /api/cart/coupon endpoint.
func TestTriggerActionButtons_FillsAnEmptyInputBeforeClickingSoAGuardedButtonActuallyFires(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<input id="coupon-code" type="text" placeholder="Promo code">
				<button id="apply-btn">Apply</button>
				<div id="result"></div>
			</main>
			<script>
				document.getElementById('apply-btn').addEventListener('click', function () {
					var v = document.getElementById('coupon-code').value;
					if (!v) return; // the real app's own client-side guard
					document.getElementById('result').textContent = 'applied:' + v;
				});
			</script>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TriggerActionButtons(page)
	result := page.MustElement("#result").MustText()
	if result == "" {
		t.Fatal("expected the button's click handler to actually fire (the input should have been filled first), got empty result")
	}
	if !strings.Contains(result, "applied:") {
		t.Errorf("expected result to show the applied value, got %q", result)
	}
}

// TestTriggerActionButtons_NeverOverwritesAnAlreadyFilledInput proves
// the fill step never touches a field that already carries a real
// value -- the logged-in session's own pre-filled data must survive
// untouched, the same "never overwrite a real value" discipline
// htmlform.SyntheticValue() already follows.
func TestTriggerActionButtons_NeverOverwritesAnAlreadyFilledInput(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<input id="email" type="text" value="real-user@example.com">
				<button id="noop-btn">Go</button>
			</main>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TriggerActionButtons(page)
	val := page.MustElement("#email").MustProperty("value").String()
	if val != "real-user@example.com" {
		t.Errorf("expected the already-filled input to be left untouched, got %q", val)
	}
}

// TestTriggerActionButtons_NeverFillsAnInputInsideAForm proves the
// fill step stays out of <form>-based inputs entirely -- that shape is
// FillAndSubmitForms' own job already, and filling the same input
// twice via two different mechanisms risks conflicting with its own
// submission flow.
func TestTriggerActionButtons_NeverFillsAnInputInsideAForm(t *testing.T) {
	browser := newActionButtonTestBrowser(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body>
			<main>
				<form><input id="f-field" type="text"></form>
				<button id="other-btn">Other</button>
			</main>
		</body></html>`))
	}))
	defer srv.Close()

	page := browser.MustPage(srv.URL)
	defer page.Close()
	page.MustWaitStable()

	TriggerActionButtons(page)
	val := page.MustElement("#f-field").MustProperty("value").String()
	if val != "" {
		t.Errorf("expected a <form>-based input to be left alone, got %q", val)
	}
}
