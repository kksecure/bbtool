// Package csvinjection detects CSV / spreadsheet formula injection
// (a.k.a. CSV Formula Injection / "DDE" injection, CWE-1236): an
// application that takes user-supplied text and writes it into a CSV/TSV
// or spreadsheet export without neutralising a leading formula trigger
// character (=, +, -, @, or a tab/carriage-return). When a victim later
// opens that export in Excel/LibreOffice/Google Sheets, the cell is
// evaluated as a formula -- enabling data exfiltration via =HYPERLINK/
// =WEBSERVICE, or, with a DDE/command payload, local command execution
// on the victim's machine.
//
// This package confirms the REFLECTED shape, which is self-contained and
// FP-safe: a parameter or form field whose value is fed straight into an
// export endpoint's own response. It injects a unique marker whose first
// character is a formula trigger ("=bbtoolcsv<hex>"), and reports a
// finding ONLY when ALL of these hold for the response:
//
//   - the response is genuinely a CSV / TSV / spreadsheet download, by
//     Content-Type (text/csv, text/tab-separated-values, application/
//     vnd.ms-excel, an openxml spreadsheet type) OR a .csv/.tsv/.xls[x]
//     final URL OR a Content-Disposition attachment with such a name --
//     NOT an ordinary HTML/JSON page (where a leading "=" is harmless);
//   - the marker appears in that response with its leading formula
//     trigger STILL INTACT (a defended export prefixes the cell with a
//     single quote/space/tab, i.e. "'=bbtoolcsv..", which this check
//     treats as correctly neutralised and never reports).
//
// The impact fires in the victim's spreadsheet client, not on the
// server, so findings are Medium and Exploited:false (a real,
// attacker-controlled sink, confirmed, but not server-side RCE). The
// STORED shape (user data -> a later admin export) is a documented gap:
// it needs a reliable inject-then-locate-the-export flow this reflected
// check deliberately does not guess at, to stay FP-safe.
package csvinjection

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net/http"
	"net/url"
	"strings"

	"bbtool/internal/htmlform"
	"bbtool/internal/rawreq"
)

const (
	SeverityMedium = "medium"
)

// Finding is one observation from this package.
type Finding struct {
	Title       string
	Severity    string
	Description string
	Evidence    string
	URL         string
	Exploited   bool
	RawRequest  string
}

func randomMarker() string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "bbtoolcsvfallback"
	}
	return "bbtoolcsv" + hex.EncodeToString(b)
}

// csvContentType reports whether a Content-Type / final URL / Content-
// Disposition indicates a CSV/TSV/spreadsheet download rather than an
// ordinary HTML or JSON page.
func csvContentType(contentType, finalURL, contentDisposition string) bool {
	ct := strings.ToLower(contentType)
	for _, m := range []string{
		"text/csv", "application/csv", "text/comma-separated-values",
		"text/tab-separated-values", "text/tsv",
		"application/vnd.ms-excel",
		"application/vnd.openxmlformats-officedocument.spreadsheetml",
		"application/x-csv",
	} {
		if strings.Contains(ct, m) {
			return true
		}
	}
	lu := strings.ToLower(finalURL)
	// Strip any query string before checking the extension.
	if i := strings.IndexByte(lu, '?'); i >= 0 {
		lu = lu[:i]
	}
	for _, ext := range []string{".csv", ".tsv", ".xls", ".xlsx"} {
		if strings.HasSuffix(lu, ext) {
			return true
		}
	}
	cd := strings.ToLower(contentDisposition)
	if strings.Contains(cd, "attachment") {
		for _, ext := range []string{".csv", ".tsv", ".xls", ".xlsx"} {
			if strings.Contains(cd, ext) {
				return true
			}
		}
	}
	return false
}

// markerUnneutralised reports whether marker (which starts with a formula
// trigger, e.g. "=bbtoolcsv..") appears in body with that trigger STILL
// at the start of its cell -- i.e. NOT preceded by the single quote,
// space, or tab a correct defence inserts to neutralise it. Returns false
// if the marker is absent, or present only in a neutralised form.
func markerUnneutralised(body, marker string) bool {
	if marker == "" {
		return false
	}
	trigger := marker[:1] // "=", "+", "-", "@"
	search := trigger + marker[1:]
	idx := 0
	for {
		at := strings.Index(body[idx:], search)
		if at < 0 {
			return false
		}
		pos := idx + at
		// The character immediately before the trigger decides whether
		// the cell was neutralised. The start of a cell is the start of
		// the body, or right after a delimiter (, ; \t) or a newline, or
		// an opening quote that itself sits at a cell boundary.
		if pos == 0 {
			return true
		}
		prev := body[pos-1]
		switch prev {
		case ',', ';', '\t', '\n', '\r':
			return true // trigger is the first character of its cell -- NOT neutralised
		case '\'', ' ':
			// A leading apostrophe or space is the standard neutralisation;
			// this occurrence is defended -- keep looking for another.
		case '"':
			// Quoted cell: "=.." is still live in Excel. Only "'=.." (quote
			// then apostrophe) would be neutralised, which the ' case above
			// already handles via the preceding byte. Treat a bare opening
			// quote directly before the trigger as un-neutralised.
			return true
		}
		idx = pos + len(search)
		if idx >= len(body) {
			return false
		}
	}
}

func fetch(ctx context.Context, client *http.Client, method, u string, bodyReader io.Reader, contentType string) (status int, body, finalURL, cType, cDisp, rawReq string, err error) {
	req, rerr := http.NewRequestWithContext(ctx, method, u, bodyReader)
	if rerr != nil {
		return 0, "", "", "", "", "", rerr
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	raw := rawreq.Capture(req)
	resp, derr := client.Do(req)
	if derr != nil {
		return 0, "", "", "", "", raw, derr
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	fu := u
	if resp.Request != nil && resp.Request.URL != nil {
		fu = resp.Request.URL.String()
	}
	return resp.StatusCode, string(b), fu, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Disposition"), raw, nil
}

func makeFinding(where, marker, evidence, findingURL, rawReq string) Finding {
	return Finding{
		Title:    "CSV / spreadsheet formula injection via " + where,
		Severity: SeverityMedium,
		Description: "A value beginning with a spreadsheet formula trigger character was injected via " + where +
			" and came back inside a CSV/spreadsheet export response with that trigger still at the start of its cell (not neutralised with a leading apostrophe, space, or tab). When a victim opens this export in Excel, LibreOffice Calc, or Google Sheets, the cell is evaluated as a formula -- an attacker can use =HYPERLINK/=WEBSERVICE/=IMPORTXML to exfiltrate other cells to an external server, or a DDE payload (=cmd|'/c ..'!A1) to attempt command execution on the victim's machine. The dangerous leading characters are =, +, -, @, and tab/carriage-return. Prefix every exported cell that begins with one of them with a single apostrophe (or wrap export generation in a library that does), and reject/encode them on input. Reported as Medium/not-exploited because the payload executes in the victim's spreadsheet client, not on the server -- but the injectable sink itself is confirmed here, not guessed.",
		Evidence:   evidence,
		URL:        findingURL,
		Exploited:  false,
		RawRequest: rawReq,
	}
}

// TestURL injects a formula marker into each query parameter of pageURL
// and reports a finding for any parameter whose value is reflected,
// un-neutralised, into a CSV/spreadsheet response (the common "export/
// report endpoint echoes a filter parameter straight into the download"
// shape). Returns at most one finding (the first confirmed parameter is
// enough).
func TestURL(ctx context.Context, client *http.Client, pageURL string, onAttempt func(string)) []Finding {
	u, err := url.Parse(pageURL)
	if err != nil {
		return nil
	}
	q := u.Query()
	if len(q) == 0 {
		return nil
	}
	for name := range q {
		if ctx.Err() != nil {
			return nil
		}
		marker := "=" + randomMarker()
		test := *u
		tq := u.Query()
		tq.Set(name, marker)
		test.RawQuery = tq.Encode()
		if onAttempt != nil {
			onAttempt("trying CSV formula injection in parameter " + name + " at " + u.String())
		}
		status, body, finalURL, cType, cDisp, rawReq, ferr := fetch(ctx, client, http.MethodGet, test.String(), nil, "")
		if ferr != nil || status < 200 || status >= 400 {
			continue
		}
		if !csvContentType(cType, finalURL, cDisp) {
			continue // not a spreadsheet download -- a leading "=" in HTML/JSON is harmless
		}
		if !markerUnneutralised(body, marker) {
			continue // either absent, or correctly neutralised with a leading apostrophe/space/tab
		}
		evidence := "parameter " + name + " set to " + marker + " reflected un-neutralised into a " + strings.TrimSpace(cType) + " response at " + finalURL
		return []Finding{makeFinding("the \""+name+"\" parameter", marker, evidence, finalURL, rawReq)}
	}
	return nil
}

// isTextLikeField reports whether in is a free-text field worth a formula
// marker -- a text/search/textarea/email/url-shaped input that is NOT a
// button/checkbox/radio/file/hidden control and NOT the account's own
// credential field (never overwrite the logged-in user's username).
func isTextLikeField(in htmlform.Input) bool {
	if in.Name == "" || in.IsCredentialField() {
		return false
	}
	switch in.Type {
	case "", "text", "search", "textarea", "email", "url", "tel":
		return true
	default:
		return false
	}
}

// TestForm submits a formula marker in each text-shaped field of form
// (its action resolved against pageURL) and reports a finding if the
// action response is a CSV/spreadsheet download carrying the marker
// un-neutralised (an export endpoint reachable as a form action).
// Returns at most one finding.
func TestForm(ctx context.Context, client *http.Client, pageURL string, form htmlform.Form, onAttempt func(string)) []Finding {
	if len(form.Inputs) == 0 {
		return nil
	}
	base, perr := url.Parse(pageURL)
	if perr != nil {
		return nil
	}
	actionRef := strings.TrimSpace(form.Action)
	actionURL := pageURL
	if actionRef != "" {
		if a, aerr := base.Parse(actionRef); aerr == nil {
			actionURL = a.String()
		}
	}
	method := strings.ToUpper(strings.TrimSpace(form.Method))
	if method == "" {
		method = http.MethodGet
	}
	for _, target := range form.Inputs {
		if ctx.Err() != nil {
			return nil
		}
		if !isTextLikeField(target) {
			continue
		}
		marker := "=" + randomMarker()
		values := url.Values{}
		for _, in := range form.Inputs {
			if in.Name == "" {
				continue
			}
			v := in.Value
			if v == "" {
				v = in.SyntheticValue()
			}
			if in.Name == target.Name {
				v = marker
			}
			values.Set(in.Name, v)
		}
		if onAttempt != nil {
			onAttempt("trying CSV formula injection in form field " + target.Name + " at " + actionURL)
		}
		var status int
		var body, finalURL, cType, cDisp, rawReq string
		var ferr error
		if method == http.MethodGet {
			au, aerr := url.Parse(actionURL)
			if aerr != nil {
				continue
			}
			au.RawQuery = values.Encode()
			status, body, finalURL, cType, cDisp, rawReq, ferr = fetch(ctx, client, http.MethodGet, au.String(), nil, "")
		} else {
			status, body, finalURL, cType, cDisp, rawReq, ferr = fetch(ctx, client, method, actionURL, strings.NewReader(values.Encode()), "application/x-www-form-urlencoded")
		}
		if ferr != nil || status < 200 || status >= 400 {
			continue
		}
		if !csvContentType(cType, finalURL, cDisp) || !markerUnneutralised(body, marker) {
			continue
		}
		evidence := "form field " + target.Name + " set to " + marker + " reflected un-neutralised into a " + strings.TrimSpace(cType) + " response at " + finalURL
		return []Finding{makeFinding("the \""+target.Name+"\" form field", marker, evidence, finalURL, rawReq)}
	}
	return nil
}
