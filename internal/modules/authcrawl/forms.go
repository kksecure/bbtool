package authcrawl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/go-rod/rod"

	"bbtool/internal/htmlform"
)

// dummyUploadFile lazily creates (once per process, reused by every
// caller/host/scan) a small, harmless, genuinely-valid PDF on disk --
// the minimum sqlmap/this project's own uploadtest module both already
// treat as "a real file, not a corrupt placeholder" -- purely so a
// form's file input can be attached to a REAL OS file path, which is
// the only thing rod's Element.SetFiles (and the real CDP
// DOM.setFileInputFiles call it makes) accepts. A .pdf extension (vs
// .txt) maximizes the odds this passes a form's own
// accept="..."/client-side extension check -- Juice Shop's own
// #/complain upload is exactly this shape. Returns the cached path on
// every call after the first; the file is intentionally never cleaned
// up (same lifetime as this process, negligible size, no scan-specific
// content to leak).
var (
	dummyUploadFileOnce sync.Once
	dummyUploadFilePath string
	dummyUploadFileErr  error
)

func dummyUploadFile() (string, error) {
	dummyUploadFileOnce.Do(func() {
		f, err := os.CreateTemp("", "bbtool-upload-*.pdf")
		if err != nil {
			dummyUploadFileErr = err
			return
		}
		defer f.Close()
		// Minimal, structurally valid single-page PDF -- enough for
		// any "is this really a PDF" magic-byte/parse check, not
		// trying to render anything meaningful.
		const minimalPDF = "%PDF-1.4\n" +
			"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n" +
			"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n" +
			"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 3 3]>>endobj\n" +
			"trailer<</Size 4/Root 1 0 R>>\n" +
			"%%EOF"
		if _, err := f.WriteString(minimalPDF); err != nil {
			dummyUploadFileErr = err
			return
		}
		dummyUploadFilePath = filepath.Clean(f.Name())
	})
	return dummyUploadFilePath, dummyUploadFileErr
}

// renderedFormsJS reads every <form> from the page's currently-rendered
// DOM, including its <input>/<textarea>/<select> descendants, as a JSON
// array shaped to unmarshal directly into []htmlform.Form -- field names
// match htmlform.Form/Input's exported Go field names exactly (Action,
// Method, Inputs, Name, Type, Value).
//
// getAttribute("action")/("method") are used instead of the .action/
// .method IDL properties deliberately: those properties return the
// browser's already-resolved absolute URL and a normalized method,
// while htmlform.Form.ResolveAction (the same resolution path every
// other form-based check in this project already uses) expects the raw,
// possibly-relative-or-empty attribute value it can resolve itself
// against the page URL.
const renderedFormsJS = `() => {
	const out = [];
	const forms = Array.from(document.querySelectorAll('form'));
	for (const f of forms) {
		const inputs = [];
		const controls = Array.from(f.querySelectorAll('input, textarea, select'));
		for (const el of controls) {
			if (el.disabled) continue;
			const name = el.name || el.id;
			if (!name) continue;
			const tag = el.tagName.toLowerCase();
			let type = (el.type || '').toLowerCase();
			if (tag === 'textarea') type = 'textarea';
			if (tag === 'select') type = 'select';
			inputs.push({Name: name, Type: type, Value: el.value || ''});
		}
		out.push({Action: f.getAttribute('action') || '', Method: (f.getAttribute('method') || '').toLowerCase(), Inputs: inputs});
	}
	return JSON.stringify(out);
}`

// RenderedForms extracts every <form> present in page's currently-
// rendered DOM -- a React/Vue/etc. contact, search, or newsletter form
// that only exists after client-side rendering (common on a modern SPA
// marketing site) is completely invisible to the static-HTML
// htmlform.Parse path every other form-based check in this project
// relies on, since that path only ever sees the initial server-rendered
// HTML. Returned in the exact same htmlform.Form/Input shape so a
// caller (query-string synthesis for nuclei's DAST engine, in
// particular -- see scan.go's formsToQueryURLs) can treat a rendered
// form exactly like a static one. Returns nil on any extraction error
// or if the page has no forms, never partial/corrupt data.
func RenderedForms(page *rod.Page) []htmlform.Form {
	res, err := page.Timeout(5 * time.Second).Eval(renderedFormsJS)
	if err != nil {
		return nil
	}
	var forms []htmlform.Form
	if err := json.Unmarshal([]byte(res.Value.Str()), &forms); err != nil {
		return nil
	}
	return forms
}

// fillAndSubmitFormJS fills every named field of the form at formIndex
// (same DOM order renderedFormsJS enumerated it in) with values, then
// clicks its first real submit control. Dispatches BOTH "input" and
// "change" after setting .value: Angular reactive forms update a
// FormControl off the native "input" event, template-driven ngModel
// bindings off "change" (and some third-party widgets off either one
// exclusively) -- found live (2026-10-08, Juice Shop): dispatching only
// "input" left a mat-select's bound value unset. Returns true only if
// a submit control was actually found and clicked; false (never a JS
// exception) for a form this page's DOM no longer has in the same
// shape (SPA state moved on since RenderedForms last looked), a
// caller-side signal to just skip it, not retry.
const fillAndSubmitFormJS = `(formIndex, values) => {
	const forms = Array.from(document.querySelectorAll('form'));
	const f = forms[formIndex];
	if (!f) return false;
	for (const [name, value] of Object.entries(values)) {
		const el = f.querySelector('[name="' + CSS.escape(name) + '"], #' + CSS.escape(name));
		if (!el) continue;
		const tag = el.tagName.toLowerCase();
		if (tag === 'select') {
			el.value = value;
		} else if ((el.type || '').toLowerCase() === 'checkbox' || (el.type || '').toLowerCase() === 'radio') {
			el.checked = true;
		} else {
			el.value = value;
		}
		el.dispatchEvent(new Event('input', {bubbles: true}));
		el.dispatchEvent(new Event('change', {bubbles: true}));
	}
	const submit = f.querySelector('button[type="submit"], input[type="submit"]') ||
		Array.from(f.querySelectorAll('button')).find(b => (b.getAttribute('type') || '').toLowerCase() !== 'button' && (b.getAttribute('type') || '').toLowerCase() !== 'reset' && !b.disabled);
	if (!submit) return false;
	submit.click();
	return true;
}`

// FillAndSubmitForms actively fills and submits every form in forms
// (as extracted by RenderedForms, same page/DOM order) with a realistic
// synthetic value per field, then clicks its submit control -- the
// REQUEST this produces (a real POST/PUT with a real JSON body, for any
// Angular/Vue/React form that submits via its framework's own HTTP
// client rather than a native HTML form post) is picked up automatically
// by this same page's already-active network hijack (see Crawl's own
// CapturedRequest plumbing), the only way bbtool can ever learn the
// shape of a JSON-body API a reactive form like this talks to.
//
// Without this, RenderedForms/formsToQueryURLs' query-string synthesis
// is the ONLY thing standing in for a submission at all -- which a
// hash-routed SPA's router can only ever read on the ONE route whose
// component happens to initialize its own state FROM the URL (a search
// box backed by ActivatedRoute.queryParams is the common case this
// accidentally covers); any form that only reacts to an actual click
// (a feedback/complaint/comment form posting through the framework's
// own HTTP client) contributes NOTHING to the vulnerability scan at
// all without this. Found live (2026-10-08, Juice Shop): the
// #/contact and #/complain forms' real POST endpoints (/api/Feedbacks,
// /api/Complaints) were never once discovered this way for exactly
// that reason.
//
// Deliberately skips (never fills/submits) a form with a password
// field or any other htmlform.Input.IsCredentialField() match -- this
// is the SAME account-safety guard every other field-targeting module
// in this project already applies (see its own doc comment for the
// live incident that introduced it): a form shaped like a login/
// change-password/edit-account screen gets silently left alone here,
// never risking the scan's own authenticated session. A file input is
// NOT a reason to skip anything -- it gets a real, harmless attached
// file via dummyUploadFile/rod's SetFiles so forms that require one to
// become submittable at all still get their other fields tested.
//
// Returns the count of forms actually submitted, purely for a caller's
// own logging -- callers that want to confirm something new leaked out
// of the submission read the page's own CapturedRequests afterward,
// not this count.
func FillAndSubmitForms(page *rod.Page, forms []htmlform.Form) int {
	submitted := 0
	for i, form := range forms {
		// Only a credential form is skipped WHOLESALE (see
		// IsCredentialField's own doc comment on the account-safety
		// guard this applies below) -- a file input is never a reason
		// to skip the whole form by itself (see dummyUploadFile's own
		// doc comment for why that field gets a real attached file
		// instead of being abandoned).
		if form.HasInputType("password") {
			continue
		}
		skip := false
		values := map[string]string{}
		var fileFields []string
		for _, in := range form.Inputs {
			if in.IsCredentialField() {
				skip = true
				break
			}
			switch in.Type {
			case "submit", "button", "reset", "image":
				continue
			case "file":
				fileFields = append(fileFields, in.Name)
			default:
				values[in.Name] = in.SyntheticValue()
			}
		}
		if skip || (len(values) == 0 && len(fileFields) == 0) {
			continue
		}
		if len(fileFields) > 0 {
			dummyPath, err := dummyUploadFile()
			if err == nil {
				// Positional, not name/id-based (unlike the text-field
				// fill below): rod's own Elements("form") enumerates
				// in the same DOM order renderedFormsJS's
				// querySelectorAll('form') did, so index i here is
				// the same form -- this stays correct even for a
				// framework-generated field whose name/id is
				// meaningless or absent (Angular Material file inputs
				// commonly have neither).
				if formEls, ferr := page.Timeout(3 * time.Second).Elements("form"); ferr == nil && i < len(formEls) {
					if fileEls, ferr := formEls[i].Elements(`input[type="file"]`); ferr == nil {
						for _, fe := range fileEls {
							// A real browser flat-out refuses to let a
							// script set a file input's own .value
							// (security restriction) -- only an actual
							// OS file-picker interaction, or CDP's
							// DOM.setFileInputFiles (what SetFiles
							// calls), can do this. Without it, any form
							// that REQUIRES an attachment to become
							// submittable at all (Juice Shop's own
							// #/complain form, among others) could never
							// actually be submitted, silently losing
							// coverage of every OTHER field on that same
							// form too.
							_ = fe.Timeout(3 * time.Second).SetFiles([]string{dummyPath})
						}
					}
				}
			}
		}
		// fillAndSubmitFormJS's own fill loop is a no-op when values is
		// empty (a form with nothing but a file field, now already
		// attached above) -- it still finds and clicks the submit
		// control either way.
		res, err := page.Timeout(5*time.Second).Eval(fillAndSubmitFormJS, i, values)
		if err != nil || !res.Value.Bool() {
			continue
		}
		submitted++
		// A real app-level HTTP call (the whole point of this) takes a
		// moment to actually fire and be seen by the hijack router --
		// best-effort settle wait, same shape as every other
		// post-interaction wait in this package, not a hard
		// synchronization point.
		time.Sleep(1500 * time.Millisecond)
	}
	return submitted
}
