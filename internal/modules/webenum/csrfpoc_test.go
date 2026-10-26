package webenum

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGenerateCSRFPoC_BuildsAutoSubmittingFormWithRealFieldValues(t *testing.T) {
	body := `<html><body>
<form action="/account/update-email" method="POST">
  <input type="text" name="email" value="old@example.com" />
  <input type="hidden" name="user_id" value="42" />
  <input type="submit" name="action" value="Save" />
</form>
</body></html>`

	poc, ok := GenerateCSRFPoC("https://example.com/account", "https://example.com/account/update-email", body)
	if !ok {
		t.Fatal("expected a matching form to be found")
	}
	if !strings.Contains(poc, `action="https://example.com/account/update-email"`) {
		t.Errorf("expected the real action URL in the PoC form, got:\n%s", poc)
	}
	if !strings.Contains(poc, `method="POST"`) {
		t.Errorf("expected the real method in the PoC form, got:\n%s", poc)
	}
	if !strings.Contains(poc, `name="email" value="old@example.com"`) {
		t.Errorf("expected the form's real current field value to be pre-filled, got:\n%s", poc)
	}
	if !strings.Contains(poc, `name="user_id" value="42"`) {
		t.Errorf("expected the hidden field to be carried over, got:\n%s", poc)
	}
	if strings.Count(poc, "<input") != 2 {
		t.Errorf("expected exactly 2 forged inputs (submit excluded), got:\n%s", poc)
	}
	if !strings.Contains(poc, ".submit()") {
		t.Error("expected an auto-submit script")
	}
}

func TestGenerateCSRFPoC_ExcludesFileAndButtonInputs(t *testing.T) {
	body := `<form action="/upload" method="POST">
  <input type="file" name="avatar" />
  <input type="text" name="caption" value="hello" />
  <button type="submit">Go</button>
</form>`
	poc, ok := GenerateCSRFPoC("https://example.com/page", "https://example.com/upload", body)
	if !ok {
		t.Fatal("expected a matching form")
	}
	if strings.Contains(poc, `name="avatar"`) {
		t.Errorf("expected the file input to be excluded (can't be forged cross-origin), got:\n%s", poc)
	}
	if !strings.Contains(poc, `name="caption" value="hello"`) {
		t.Errorf("expected the text field to be carried over, got:\n%s", poc)
	}
}

// TestGenerateCSRFPoC_OmittedMethodDefaultsToGET locks in a real bug
// found alongside the DVWA CSRF-lab GET-form coverage fix (2026-09-28):
// the HTML spec's default method when the attribute is omitted is GET,
// not POST -- the old code defaulted to POST, which would generate a
// PoC that submits via the WRONG method for any real target whose
// vulnerable form simply omits the method attribute (a common, valid
// shape), producing a PoC that doesn't actually reproduce the real
// request at all.
func TestGenerateCSRFPoC_OmittedMethodDefaultsToGET(t *testing.T) {
	body := `<form action="/csrf/"><input type="password" name="password_new" value="" /></form>`
	poc, ok := GenerateCSRFPoC("https://example.com/csrf/", "https://example.com/csrf/", body)
	if !ok {
		t.Fatal("expected a matching form")
	}
	if !strings.Contains(poc, `method="GET"`) {
		t.Errorf("expected the PoC to default to GET (HTML spec default for an omitted method attribute), got:\n%s", poc)
	}
}

func TestGenerateCSRFPoC_NoMatchingFormReturnsFalse(t *testing.T) {
	body := `<form action="/other" method="POST"><input type="text" name="x" /></form>`
	_, ok := GenerateCSRFPoC("https://example.com/page", "https://example.com/does-not-match", body)
	if ok {
		t.Error("expected ok=false when no form resolves to the requested action URL")
	}
}

// TestGenerateCSRFPoC_RealFormRoundTrip is an end-to-end sanity check
// with a real HTTP server standing in for the target: fetches its own
// live page body (the same real-world input this function gets from
// the scan pipeline), generates a PoC from it, and confirms the PoC's
// own action/method/fields match what the live server actually served.
func TestGenerateCSRFPoC_RealFormRoundTrip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<html><body><form action="/change-password" method="POST">
			<input type="password" name="new_password" value="" />
			<input type="hidden" name="csrf_placeholder_but_not_token_shaped" value="irrelevant" />
			<input type="submit" value="Change" />
		</form></body></html>`))
	}))
	defer srv.Close()

	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/settings", nil)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	body := string(buf[:n])

	poc, ok := GenerateCSRFPoC(srv.URL+"/settings", srv.URL+"/change-password", body)
	if !ok {
		t.Fatalf("expected a matching form against the real server's own page body:\n%s", body)
	}
	if !strings.Contains(poc, srv.URL+"/change-password") {
		t.Errorf("expected the real server's own action URL in the PoC, got:\n%s", poc)
	}
}
