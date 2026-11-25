package bizlogic

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"bbtool/internal/htmlform"
)

// TestTestNumericTampering_FillsRequiredOtherFieldsWithSyntheticValues
// locks in a real, confirmed coverage gap: the "other fields" baseline
// used to submit each field's own blank default value, so a required
// email field with real server-side format validation made the WHOLE
// submission get rejected before the tampered price field was ever
// evaluated -- a false negative, not a false positive. Now that the
// baseline uses SyntheticValue, the same tampering attempt is still
// accepted even with a required, validated email field present.
func TestTestNumericTampering_FillsRequiredOtherFieldsWithSyntheticValues(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		email := r.FormValue("email")
		if !strings.Contains(email, "@") {
			http.Error(w, "a valid email is required", http.StatusBadRequest)
			return
		}
		fmt.Fprintf(w, "Order confirmed. Total: %s", r.FormValue("price"))
	}))
	defer srv.Close()

	form := htmlform.Form{Action: "/checkout", Method: "POST", Inputs: []htmlform.Input{
		{Name: "email", Type: "email", Value: ""},
		{Name: "price", Type: "text", Value: "49.99"},
	}}
	findings := TestNumericTampering(context.Background(), srv.URL+"/product", form, false, nil)
	found := false
	for _, f := range findings {
		if f.Severity == SeverityMedium {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected a Medium-severity accept-and-reflect finding once the required email field is auto-filled, got %+v", findings)
	}
}
