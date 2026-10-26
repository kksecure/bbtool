package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"sort"
	"testing"
)

// newExpressLikeServer mimics the exact response shape a live-caught
// bug (2026-10-08, OWASP Juice Shop) was found against: a framework
// whose catch-all/fallback handler answers EVERY unmatched
// method+path combination with the IDENTICAL generic error page,
// while a real route handler answers its own supported method(s) with
// something genuinely different. realRoutes maps "METHOD PATH" to a
// canned response body for the one(s) a path genuinely supports;
// every other method on a known or unknown path falls through to the
// shared generic page.
func newExpressLikeServer(t *testing.T, realRoutes map[string]string) *httptest.Server {
	t.Helper()
	const genericFallback = `<html><body><h1>500</h1><h2>Error: Unexpected path</h2></body></html>`
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Method + " " + r.URL.Path
		if body, ok := realRoutes[key]; ok {
			w.WriteHeader(http.StatusOK)
			w.Write([]byte(body))
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(genericFallback))
	}))
}

func TestDetectEndpointMethod_FindsThePOSTOnlyRealRouteAmongUnmatchedFallbacks(t *testing.T) {
	srv := newExpressLikeServer(t, map[string]string{
		"POST /rest/user/login": `{"authentication":{"token":"abc"}}`,
	})
	defer srv.Close()

	got := detectEndpointMethod(context.Background(), srv.Client(), srv.URL+"/rest/user/login")
	if !reflect.DeepEqual(got, []string{"POST"}) {
		t.Errorf("detectEndpointMethod() = %v, want [POST]", got)
	}
}

func TestDetectEndpointMethod_FindsTheGETOnlyRealRoute(t *testing.T) {
	srv := newExpressLikeServer(t, map[string]string{
		"GET /rest/captcha": `{"captchaId":1,"captcha":"2+2"}`,
	})
	defer srv.Close()

	got := detectEndpointMethod(context.Background(), srv.Client(), srv.URL+"/rest/captcha")
	if !reflect.DeepEqual(got, []string{"GET"}) {
		t.Errorf("detectEndpointMethod() = %v, want [GET]", got)
	}
}

// TestDetectEndpointMethod_BareConstantThatIsNotARealRouteStaysNil is
// the real fix behind a live-caught bug (2026-10-08, Juice Shop): a
// bare string constant mined from a JS bundle ("/rest/admin") that was
// never actually wired to any route handler under ANY method --
// every single method hits the exact same generic fallback, so there
// is genuinely no distinguishing signal, and detectEndpointMethod must
// say so (nil) rather than confidently guessing a method.
func TestDetectEndpointMethod_BareConstantThatIsNotARealRouteStaysNil(t *testing.T) {
	srv := newExpressLikeServer(t, map[string]string{}) // no real routes at all
	defer srv.Close()

	got := detectEndpointMethod(context.Background(), srv.Client(), srv.URL+"/rest/admin")
	if got != nil {
		t.Errorf("detectEndpointMethod() = %v, want nil (every method hit the same generic fallback)", got)
	}
}

// TestDetectEndpointMethod_HEADNeverFalselyWinsOnBodyEmptinessAlone is
// the other real fix found live the same day: a HEAD response never
// carries a body at all per HTTP spec, which made it look "distinct"
// via plain body comparison for EVERY url tried, including one that
// wasn't a real route under any method -- HEAD must never be probed
// at all (see detectEndpointMethod's own doc comment), so a bare
// constant still correctly comes back nil even though a naive
// HEAD-inclusive comparison would have called it HEAD-only.
func TestDetectEndpointMethod_HEADNeverFalselyWinsOnBodyEmptinessAlone(t *testing.T) {
	srv := newExpressLikeServer(t, map[string]string{}) // no real routes -- GET/POST/PUT/PATCH/DELETE all fall through identically
	defer srv.Close()

	got := detectEndpointMethod(context.Background(), srv.Client(), srv.URL+"/rest/admin")
	for _, m := range got {
		if m == "HEAD" {
			t.Fatalf("detectEndpointMethod() = %v, must never include HEAD (its own bodyless response structurally looks distinct from every other method regardless of whether the route is real)", got)
		}
	}
}

// TestDetectEndpointMethod_MultipleRealMethodsAllReported confirms a
// resource that genuinely supports more than one method (GET to read,
// PUT to update) gets BOTH reported, not just the first one found.
func TestDetectEndpointMethod_MultipleRealMethodsAllReported(t *testing.T) {
	srv := newExpressLikeServer(t, map[string]string{
		"GET /rest/basket/1": `{"id":1,"products":[]}`,
		"PUT /rest/basket/1": `{"id":1,"updated":true}`,
	})
	defer srv.Close()

	got := detectEndpointMethod(context.Background(), srv.Client(), srv.URL+"/rest/basket/1")
	sort.Strings(got)
	want := []string{"GET", "PUT"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("detectEndpointMethod() = %v, want %v", got, want)
	}
}

func TestDetectEndpointMethod_NilClientReturnsNil(t *testing.T) {
	if got := detectEndpointMethod(context.Background(), nil, "http://example.com/x"); got != nil {
		t.Errorf("detectEndpointMethod() with nil client = %v, want nil", got)
	}
}

func TestDetectEndpointMethod_UnreachableHostReturnsNil(t *testing.T) {
	got := detectEndpointMethod(context.Background(), &http.Client{}, "http://127.0.0.1:1/nope")
	if got != nil {
		t.Errorf("detectEndpointMethod() against an unreachable host = %v, want nil", got)
	}
}
