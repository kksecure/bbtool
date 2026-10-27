package actuator

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// ---- False-positive guards (the hard requirement) ----

// TestTest_NonActuatorJSONServerProducesNothing is the single most
// important guard in this package: a server that happily answers 200
// with JSON at every path -- including the actuator paths -- must
// produce ZERO findings, because none of those bodies carry the
// documented actuator structures.
func TestTest_NonActuatorJSONServerProducesNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"status":"ok","data":[1,2,3],"message":"hello"}`))
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings against a non-actuator JSON server, got %+v", findings)
	}
}

// TestTest_HALAPIWithSingleSelfLinkIsNotMistakenForActuator guards the
// surface-confirmation rule: an unrelated HAL/HATEOAS API exposing only
// a "self" link must not be read as an actuator discovery index.
func TestTest_HALAPIWithSingleSelfLinkIsNotMistakenForActuator(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"_links":{"self":{"href":"/api"}}}`))
	}))
	defer srv.Close()

	if findings := Test(context.Background(), srv.Client(), srv.URL, nil); len(findings) != 0 {
		t.Errorf("expected no findings for a HAL API with only a self link, got %+v", findings)
	}
}

func TestTest_NotFoundEverywhereProducesNothing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	if findings := Test(context.Background(), srv.Client(), srv.URL, nil); len(findings) != 0 {
		t.Errorf("expected no findings against a 404-everything server, got %+v", findings)
	}
}

// ---- Value gate ----

func TestIsRealSecretValue_RejectsNonSecrets(t *testing.T) {
	for _, v := range []string{
		"", "   ", "ab", "******", "********",
		"${db.password}", "${DB_PASSWORD}",
		"changeme", "CHANGEME", "your-password-here", "null", "none",
		"<masked>", "***hidden***",
	} {
		if isRealSecretValue(v) {
			t.Errorf("expected %q to be rejected as a non-secret", v)
		}
	}
}

func TestIsRealSecretValue_AcceptsRealLookingValues(t *testing.T) {
	for _, v := range []string{
		"S3cr3tP@ssw0rd!", "AKIAIOSFODNN7EXAMPLE", "hunter2hunter2",
	} {
		if !isRealSecretValue(v) {
			t.Errorf("expected %q to be accepted as a real value", v)
		}
	}
}

// ---- /env extraction ----

const envMaskedBody = `{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment","properties":{
"spring.datasource.password":{"value":"******"},
"api.secret.key":{"value":"******"},
"server.port":{"value":"8080"}}}]}`

const envUnmaskedBody = `{"activeProfiles":[],"propertySources":[{"name":"applicationConfig","properties":{
"spring.datasource.password":{"value":"Pr0d-DB-P@ss!2024"},
"server.port":{"value":"8080"},
"app.description":{"value":"ordinary non-secret text"}}}]}`

func TestExtractEnvSecrets_MaskedValuesAreNotReported(t *testing.T) {
	if hits := extractEnvSecrets([]byte(envMaskedBody)); len(hits) != 0 {
		t.Errorf("expected masked values to produce no secret hits, got %+v", hits)
	}
}

func TestExtractEnvSecrets_UnmaskedSecretIsExtracted(t *testing.T) {
	hits := extractEnvSecrets([]byte(envUnmaskedBody))
	if len(hits) != 1 {
		t.Fatalf("expected exactly one extracted secret, got %+v", hits)
	}
	if hits[0].value != "Pr0d-DB-P@ss!2024" {
		t.Errorf("wrong value extracted: %q", hits[0].value)
	}
	if !strings.Contains(hits[0].name, "spring.datasource.password") {
		t.Errorf("expected the property name in the hit, got %q", hits[0].name)
	}
}

// TestExtractEnvSecrets_NonSensitiveNamesIgnored locks in that the name
// gate is word/segment-anchored: "passwordPolicyEnabled" and
// "tokenizer" are not credentials.
func TestExtractEnvSecrets_NonSensitiveNamesIgnored(t *testing.T) {
	body := `{"propertySources":[{"name":"x","properties":{
"app.passwordPolicyEnabled":{"value":"true-and-long-enough"},
"app.tokenizer":{"value":"whitespace-tokenizer"},
"app.keyboardLayout":{"value":"qwerty-layout"}}}]}`
	if hits := extractEnvSecrets([]byte(body)); len(hits) != 0 {
		t.Errorf("expected no hits for non-credential property names, got %+v", hits)
	}
}

// ---- /configprops extraction ----

func TestExtractConfigPropSecrets(t *testing.T) {
	body := `{"contexts":{"application":{"beans":{"datasource":{"prefix":"spring.datasource","properties":{
"password":"L1veC0nfigPass","url":"jdbc:mysql://db/app","username":"appuser"}}}}}}`
	hits := extractConfigPropSecrets([]byte(body))
	if len(hits) != 1 || hits[0].value != "L1veC0nfigPass" {
		t.Fatalf("expected the password property extracted, got %+v", hits)
	}
}

func TestExtractConfigPropSecrets_MaskedIgnored(t *testing.T) {
	body := `{"contexts":{"application":{"beans":{"datasource":{"prefix":"spring.datasource","properties":{
"password":"******"}}}}}}`
	if hits := extractConfigPropSecrets([]byte(body)); len(hits) != 0 {
		t.Errorf("expected masked configprops value to be ignored, got %+v", hits)
	}
}

// ---- HTTP trace extraction ----

func TestExtractTraceSecrets_CapturesOtherUsersCredentials(t *testing.T) {
	body := `{"traces":[{"timestamp":"2026-01-01T00:00:00Z","request":{"method":"GET","uri":"https://app/profile",
"headers":{"authorization":["Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig"],"cookie":["JSESSIONID=9A8B7C6D5E4F3A2B1C0D"],"accept":["*/*"]}},
"response":{"status":200,"headers":{"set-cookie":["SESSION=ZmFrZS1zZXNzaW9uLXZhbHVl; Path=/"]}}}]}`
	hits := extractTraceSecrets([]byte(body))
	if len(hits) < 3 {
		t.Fatalf("expected the authorization, cookie and set-cookie values extracted, got %+v", hits)
	}
	var sawAuth, sawCookie, sawSetCookie bool
	for _, h := range hits {
		switch {
		case strings.Contains(h.name, "authorization"):
			sawAuth = true
		case strings.Contains(h.name, "set-cookie"):
			sawSetCookie = true
		case strings.Contains(h.name, "cookie"):
			sawCookie = true
		}
	}
	if !sawAuth || !sawCookie || !sawSetCookie {
		t.Errorf("missing one of the credential headers: auth=%v cookie=%v setcookie=%v", sawAuth, sawCookie, sawSetCookie)
	}
}

func TestExtractTraceSecrets_OrdinaryHeadersIgnored(t *testing.T) {
	body := `{"traces":[{"request":{"method":"GET","uri":"/x","headers":{"accept":["*/*"],"user-agent":["curl/8.0"],"host":["app"]}},
"response":{"status":200,"headers":{"content-type":["application/json"]}}}]}`
	if hits := extractTraceSecrets([]byte(body)); len(hits) != 0 {
		t.Errorf("expected no hits from ordinary headers, got %+v", hits)
	}
}

// ---- /sessions ----

func TestExtractSessionIDs(t *testing.T) {
	body := `{"sessions":[{"id":"4db5efcc-99cb-4d05-a52c-b49acfbb7ea9","creationTime":"2026-01-01T00:00:00Z"}]}`
	hits := extractSessionIDs([]byte(body))
	if len(hits) != 1 || hits[0].value != "4db5efcc-99cb-4d05-a52c-b49acfbb7ea9" {
		t.Fatalf("expected the session id extracted, got %+v", hits)
	}
}

func TestExtractSessionIDs_ShortIDsIgnored(t *testing.T) {
	body := `{"sessions":[{"id":"abc123","creationTime":"x"}]}`
	if hits := extractSessionIDs([]byte(body)); len(hits) != 0 {
		t.Errorf("expected a too-short id to be ignored, got %+v", hits)
	}
}

// ---- Heap dump scanning ----

func TestIsHeapdumpPrefix(t *testing.T) {
	if !isHeapdumpPrefix([]byte("JAVA PROFILE 1.0.2\x00rest")) {
		t.Error("expected HPROF magic to be recognised")
	}
	if isHeapdumpPrefix([]byte("<!DOCTYPE html><html>")) {
		t.Error("expected HTML not to be recognised as a heap dump")
	}
	if isHeapdumpPrefix([]byte(`{"status":"ok"}`)) {
		t.Error("expected JSON not to be recognised as a heap dump")
	}
}

func TestScanHeapdumpStream_ExtractsSelfContainedCredentials(t *testing.T) {
	basic := base64.StdEncoding.EncodeToString([]byte("svcaccount:S3rv1ceP@ss"))
	dump := "JAVA PROFILE 1.0.2\x00" +
		"\x00\x01binarynoise\x00" +
		"jdbc:postgresql://db.internal:5432/app?user=app&password=Db-L1ve-Secret\x00" +
		"Authorization: Basic " + basic + "\x00" +
		"spring.datasource.password=H3apDumpP@ss\x00"

	hits, read, truncated := scanHeapdumpStream(strings.NewReader(dump))
	if truncated {
		t.Error("did not expect truncation for a tiny fixture")
	}
	if read != int64(len(dump)) {
		t.Errorf("expected to read the whole fixture, read %d of %d", read, len(dump))
	}
	if len(hits) < 3 {
		t.Fatalf("expected at least the jdbc password, basic credentials and properties line, got %+v", hits)
	}

	var sawJDBC, sawBasic, sawProp bool
	for _, h := range hits {
		switch {
		case strings.Contains(h.kind, "JDBC"):
			sawJDBC = true
		case strings.Contains(h.kind, "Basic"):
			sawBasic = true
			if h.value != "svcaccount:S3rv1ceP@ss" {
				t.Errorf("expected the decoded credential pair, got %q", h.value)
			}
		case strings.Contains(h.kind, "credential property"):
			sawProp = true
		}
	}
	if !sawJDBC || !sawBasic || !sawProp {
		t.Errorf("missing a credential class: jdbc=%v basic=%v prop=%v", sawJDBC, sawBasic, sawProp)
	}
}

// TestScanHeapdumpStream_RejectsUnverifiableMatches is the heap-dump
// false-positive guard: a Basic header whose payload doesn't decode to
// a printable "user:password" pair, and a Bearer value that isn't a
// real JWT, must both be rejected rather than reported as credentials.
func TestScanHeapdumpStream_RejectsUnverifiableMatches(t *testing.T) {
	notAPair := base64.StdEncoding.EncodeToString([]byte("no-colon-here-at-all"))
	dump := "JAVA PROFILE 1.0.2\x00" +
		"Authorization: Basic " + notAPair + "\x00" +
		"Authorization: Bearer aaaaaaaaaa.bbbbbbbbbb.cccccccccc\x00"

	hits, _, _ := scanHeapdumpStream(strings.NewReader(dump))
	for _, h := range hits {
		if strings.Contains(h.kind, "Basic") {
			t.Errorf("expected a non user:password Basic payload to be rejected, got %+v", h)
		}
		if strings.Contains(h.kind, "bearer") {
			t.Errorf("expected a non-JWT bearer value to be rejected, got %+v", h)
		}
	}
}

func TestScanHeapdumpStream_MaskedPropertyValueIgnored(t *testing.T) {
	dump := "JAVA PROFILE 1.0.2\x00spring.datasource.password=******\x00"
	hits, _, _ := scanHeapdumpStream(strings.NewReader(dump))
	if len(hits) != 0 {
		t.Errorf("expected a masked value in a heap dump to be ignored, got %+v", hits)
	}
}

// ---- End-to-end against a realistic fake actuator ----

// fakeActuator serves a Spring Boot 2.x-shaped actuator surface with a
// genuinely unmasked datasource password and a real heap dump.
func fakeActuator(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/actuator":
			w.Write([]byte(`{"_links":{"self":{"href":"/actuator"},"env":{"href":"/actuator/env"},"heapdump":{"href":"/actuator/heapdump"},"health":{"href":"/actuator/health"}}}`))
		case "/actuator/env":
			w.Write([]byte(envUnmaskedBody))
		case "/actuator/heapdump":
			w.Write([]byte("JAVA PROFILE 1.0.2\x00jdbc:mysql://db:3306/app?user=root&password=R00tHeapPass\x00"))
		case "/actuator/health":
			w.Write([]byte(`{"status":"UP"}`))
		case "/actuator/shutdown":
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestTest_EndToEndExtractsSecretsAndFlagsShutdown(t *testing.T) {
	srv := fakeActuator(t)
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) == 0 {
		t.Fatal("expected findings against a realistic exposed actuator")
	}

	var sawSurface, sawEnvSecret, sawHeapSecret, sawShutdown bool
	for _, f := range findings {
		switch {
		case strings.Contains(f.Title, "Actuator surface"):
			sawSurface = true
		case strings.Contains(f.Title, "/env") && f.Exploited:
			sawEnvSecret = true
			if f.Severity != SeverityCritical {
				t.Errorf("an extracted secret should be critical, got %q", f.Severity)
			}
		case strings.Contains(f.Title, "/heapdump") && f.Exploited:
			sawHeapSecret = true
		case strings.Contains(f.Title, "/shutdown"):
			sawShutdown = true
			if f.Exploited {
				t.Error("/shutdown exposure must never be marked Exploited -- it is confirmed without invoking it")
			}
		}
		if f.RawRequest == "" {
			t.Errorf("finding %q has no captured raw request", f.Title)
		}
	}
	if !sawSurface || !sawEnvSecret || !sawHeapSecret || !sawShutdown {
		t.Errorf("missing an expected finding: surface=%v envSecret=%v heapSecret=%v shutdown=%v",
			sawSurface, sawEnvSecret, sawHeapSecret, sawShutdown)
	}
}

// TestTest_MaskedActuatorReportsExposureButNotExploited locks in the
// severity/Exploited split: a correctly-masked actuator is still an
// exposure finding, but nothing is claimed as extracted.
func TestTest_MaskedActuatorReportsExposureButNotExploited(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/actuator":
			w.Write([]byte(`{"_links":{"self":{"href":"/actuator"},"env":{"href":"/actuator/env"},"health":{"href":"/actuator/health"}}}`))
		case "/actuator/env":
			w.Write([]byte(envMaskedBody))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	findings := Test(context.Background(), srv.Client(), srv.URL, nil)
	var sawEnv bool
	for _, f := range findings {
		if strings.Contains(f.Title, "/env") {
			sawEnv = true
			if f.Exploited {
				t.Errorf("a fully-masked /env must not be reported as exploited: %+v", f)
			}
		}
	}
	if !sawEnv {
		t.Errorf("expected the /env exposure itself to still be reported, got %+v", findings)
	}
}

func TestRedact_KeepsEvidenceWithoutWritingTheWholeSecret(t *testing.T) {
	got := redact("SuperSecretValue123")
	if strings.Contains(got, "perSecretValue") {
		t.Errorf("redact leaked the middle of the value: %q", got)
	}
	if !strings.HasPrefix(got, "Sup") || !strings.HasSuffix(got, "123") {
		t.Errorf("expected recognisable head/tail, got %q", got)
	}
}
