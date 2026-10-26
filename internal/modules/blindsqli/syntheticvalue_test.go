package blindsqli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestTestForm_SynthesizesRealisticValuesForOtherRequiredFields locks
// in a real, confirmed coverage gap: testForm used to submit every
// OTHER field's own blank default value alongside the field actually
// being tested, so a required email field with real server-side format
// validation made the WHOLE submission get rejected before the payload
// ever reached the vulnerable query -- a false negative, not a false
// positive. Now that testForm fills other fields via SyntheticValue,
// the same vulnerable id field is still detected even with a required,
// validated email field present.
func TestTestForm_SynthesizesRealisticValuesForOtherRequiredFields(t *testing.T) {
	db := setupDB(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		email := r.FormValue("email")
		if !strings.Contains(email, "@") {
			http.Error(w, "a valid email is required", http.StatusBadRequest)
			return
		}
		id := r.FormValue("id")
		rows, err := db.Query("SELECT id, name FROM users WHERE id = " + id)
		if err != nil {
			http.Error(w, "query error", http.StatusInternalServerError)
			return
		}
		w.Write([]byte(rowsToBody(rows)))
	}))
	defer srv.Close()

	body := `<html><body><form method="POST" action="/lookup">
		<input type="email" name="email">
		<input type="text" name="id" value="1">
	</form></body></html>`
	findings := Test(context.Background(), newClient(context.Background()), srv.URL+"/lookup", body, nil, false, nil)
	if len(findings) != 1 {
		t.Fatalf("expected exactly one finding once the required email field is auto-filled with a synthesized value, got %d: %+v", len(findings), findings)
	}
	if !findings[0].Exploited {
		t.Errorf("expected Exploited=true, got %+v", findings[0])
	}
}
