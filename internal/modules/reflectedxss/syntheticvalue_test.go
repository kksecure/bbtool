package reflectedxss

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestTestForm_FillsRequiredOtherFieldsWithSyntheticValues locks in a
// real, confirmed coverage gap: the "other fields" baseline used to
// submit each field's own blank default value, so a required email
// field with real server-side format validation made the WHOLE
// submission get rejected before the payload's injection point (the
// comment field) was ever reached -- a false negative, not a false
// positive. Now that the baseline uses SyntheticValue, the same
// reflected-XSS payload is still detected even with a required,
// validated email field present.
func TestTestForm_FillsRequiredOtherFieldsWithSyntheticValues(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/comment", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		email := r.FormValue("email")
		if !strings.Contains(email, "@") {
			http.Error(w, "a valid email is required", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, `<html><body>Comment: %s</body></html>`, r.FormValue("comment"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	verifier := verifierOrSkip(t)
	body := `<html><body><form method="POST" action="/comment">
		<input type="email" name="email">
		<input name="comment" value="">
	</form></body></html>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/comment", body, verifier, nil, func(string) {}, nil)
	if len(findings) == 0 {
		t.Fatal("expected a reflected-XSS finding once the required email field is auto-filled with a synthesized value, got none")
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
}
