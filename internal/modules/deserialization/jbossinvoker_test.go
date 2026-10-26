package deserialization

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/httpcheck"
)

// newJBossFixture simulates a real JBoss invoker: only the two known
// invoker paths respond with a genuine deserialization-parse-error
// shape (mirroring what a real ObjectInputStream failure on truncated
// bytes looks like); everything else (including the baseline's own
// random nonexistent path) gets a generic 404 page.
func newJBossFixture(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/invoker/JMXInvokerServlet" || r.URL.Path == "/invoker/EJBInvokerServlet" {
			body, _ := io.ReadAll(r.Body)
			if len(body) > 0 && body[0] == 0xAC {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte("java.io.StreamCorruptedException: invalid stream header: 00000000\n" +
					"\tat java.io.ObjectInputStream.readStreamHeader(ObjectInputStream.java:937)\n" +
					"\tat org.jboss.invocation.MarshalledValue.get(MarshalledValue.java:104)"))
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("<html><body>404 Not Found</body></html>"))
	}))
}

func TestProbeJBossInvoker_DetectsLiveInvoker(t *testing.T) {
	srv := newJBossFixture(t)
	defer srv.Close()

	findings := ProbeJBossInvoker(context.Background(), srv.URL)
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (both invoker paths), got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		// Exploited must be false: confirming this endpoint is reachable
		// and genuinely deserializes Java objects is NOT a confirmed
		// gadget-chain/RCE (the finding's own description says so) --
		// see this package's own SeverityHigh doc comment for why
		// SeverityCritical/Exploited:true must stay reserved for an
		// actually-proven compromise (fixed 2026-10-23, a project
		// self-audit fork found the previous true/Critical pairing
		// directly contradicted the description's own wording).
		if f.Exploited || f.Severity != SeverityHigh {
			t.Errorf("got %+v", f)
		}
	}
}

func TestProbeJBossInvoker_NoFalsePositiveOnGenericSoft404Site(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A soft-404 app: everything (including the real invoker paths,
		// which simply don't exist here) returns the SAME generic 200
		// "not found"-shaped page.
		w.Write([]byte("<html><body>Oops! Page not found. <p>Lorem ipsum filler content to pad this out.</p></body></html>"))
	}))
	defer srv.Close()

	findings := ProbeJBossInvoker(context.Background(), srv.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a generic soft-404 site, got %+v", findings)
	}
}

func TestProbeJBossInvoker_NoFalsePositiveOnUnrelated500(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Internal Server Error -- something went wrong, please try again later."))
	}))
	defer srv.Close()

	findings := ProbeJBossInvoker(context.Background(), srv.URL)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a generic (non-Java-deserialization-shaped) 500 error, got %+v", findings)
	}
}

// TestProbeJBossInvoker_NoFalsePositiveOnLargeSoftCatchAll reproduces
// the cap-mismatch bug fixed alongside forbiddenbypass's own
// (2026-10-05, see httpcheck.CompareCap's doc comment): this server
// returns the EXACT SAME large (>32KB) page for every path, including
// both invoker paths and the baseline's own random path -- a real
// soft-404/catch-all, not a real invoker -- with a Java-deserialization-
// -looking marker placed early enough in the page that it would have
// survived this package's OLD 8KB-capped read even though the
// baseline (then capped at 16KB) read strictly more bytes of the exact
// same content. With both reads now sharing httpcheck.CompareCap, they
// capture an identical prefix of this identical page and correctly
// resemble each other; before the fix, the two different truncation
// points made them look like different, distinct content, and the
// marker in the (shorter) candidate read alone was enough to wrongly
// report a confirmed JBoss invoker here.
func TestProbeJBossInvoker_NoFalsePositiveOnLargeSoftCatchAll(t *testing.T) {
	page := "<html><body>java.io.StreamCorruptedException: invalid stream header: 00000000\n" +
		"\tat java.io.ObjectInputStream.readStreamHeader(ObjectInputStream.java:937)\n" +
		"\tat org.jboss.invocation.MarshalledValue.get(MarshalledValue.java:104)\n" +
		strings.Repeat("x", httpcheck.SoftCatchAllHandlerSize) + "</body></html>"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(page))
	}))
	defer srv.Close()

	findings := ProbeJBossInvoker(context.Background(), srv.URL)
	if len(findings) != 0 {
		t.Fatalf("expected no findings -- every path serves the identical >32KB soft-404 page, got %+v", findings)
	}
}
