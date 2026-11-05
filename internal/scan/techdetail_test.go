package scan

import (
	"encoding/base64"
	"net/url"
	"reflect"
	"testing"

	"bbtool/internal/modules/webanalyze"
)

// laravelEnvelopeCookie builds a realistic Laravel encrypted-cookie
// value: base64 of the {"iv","value","mac","tag"} JSON Laravel's
// Encrypter emits (optionally URL-escaped, as the wire form often is).
func laravelEnvelopeCookie(escaped bool) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(`{"iv":"QmZ4","value":"c2VjcmV0","mac":"abcd1234","tag":""}`))
	if escaped {
		return url.QueryEscape(b64)
	}
	return b64
}

func TestLaravelDetected(t *testing.T) {
	cases := []struct {
		name    string
		cookies []string
		title   string
		want    bool
	}{
		{"renamed session cookie, encrypted envelope value (rename-proof)",
			[]string{"edutechbrain_session=" + laravelEnvelopeCookie(false) + "; path=/; httponly"}, "Home", true},
		{"XSRF-TOKEN by name, value URL-escaped",
			[]string{"XSRF-TOKEN=" + laravelEnvelopeCookie(true) + "; path=/; samesite=lax"}, "", true},
		{"literal laravel_session name", []string{"laravel_session=abc123; path=/"}, "", true},
		{"default welcome page title", nil, "Laravel", true},
		{"not Laravel: AWS ALB cookie only",
			[]string{"AWSALB=K3yFObvS96VUQ; Expires=X; Path=/"}, "Dashboard", false},
		{"not Laravel: plain session cookie, non-envelope value",
			[]string{"session=plainvalue123; path=/"}, "App", false},
		{"not Laravel: empty", nil, "", false},
	}
	for _, c := range cases {
		if got := laravelDetected(c.cookies, c.title); got != c.want {
			t.Errorf("%s: laravelDetected=%v want %v", c.name, got, c.want)
		}
	}
}

func TestLaravelWelcomeVersions(t *testing.T) {
	// The real pre-prodapi.edutech.zone welcome-page footer.
	body := `<div class="ml-4 text-center text-sm text-gray-500 sm:text-right sm:ml-0">
                        Laravel v8.83.29 (PHP v8.3.36)
                    </div>`
	lv, pv := laravelWelcomeVersions(body)
	if lv != "8.83.29" || pv != "8.3.36" {
		t.Errorf("got Laravel=%q PHP=%q, want 8.83.29 / 8.3.36", lv, pv)
	}
	// Laravel-only banner (no PHP).
	if lv, pv := laravelWelcomeVersions("Laravel v10.48.2"); lv != "10.48.2" || pv != "" {
		t.Errorf("laravel-only: got %q / %q", lv, pv)
	}
	// Modern welcome page with no banner -> nothing.
	if lv, pv := laravelWelcomeVersions(`<title>Laravel</title><p>Build something amazing with Laravel.</p>`); lv != "" || pv != "" {
		t.Errorf("no-banner: got %q / %q, want empty", lv, pv)
	}
}

func TestIsLaravelEncryptedCookie_RejectsNonEnvelope(t *testing.T) {
	// A base64 value decoding to JSON WITHOUT the full iv/value/mac triple
	// must not be mistaken for a Laravel envelope.
	partial := base64.StdEncoding.EncodeToString([]byte(`{"iv":"x","value":"y"}`))
	if isLaravelEncryptedCookie(partial) {
		t.Error("expected a cookie missing the mac field to NOT be treated as a Laravel envelope")
	}
	if isLaravelEncryptedCookie("not-base64-at-all!!") {
		t.Error("expected non-base64 junk to not be treated as a Laravel envelope")
	}
}

// Live shape from www.citytechinnsg.com: webenum said "nginx", webanalyze
// said "Nginx" -- must collapse to one entry, and every version any
// source revealed must survive.
func TestBuildTechDetail_MergesVersionsAndDedupesCase(t *testing.T) {
	got := buildTechDetail(
		[]string{"nginx", "PHP"},
		[]webanalyze.TechMatch{{Name: "Nginx"}, {Name: "Next.js", Version: "14.2.3"}, {Name: "React"}},
		map[string]string{"Server": "nginx/1.25.3", "X-Powered-By": "PHP/8.1.2"},
	)
	want := []TechDetail{
		{Name: "Nginx", Version: "1.25.3", Source: "header:Server"},
		{Name: "Next.js", Version: "14.2.3", Source: "webanalyze"},
		{Name: "React", Source: "webanalyze"},
		{Name: "PHP", Version: "8.1.2", Source: "header:X-Powered-By"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

func TestHeaderTech_MultiProductAndAspNet(t *testing.T) {
	got := headerTech(map[string]string{
		"Server":           "Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f",
		"X-Generator":      "Drupal 10 (https://www.drupal.org)",
		"X-Aspnet-Version": "4.0.30319",
		"X-Powered-By":     "Express",
	})
	want := []TechDetail{
		{Name: "Apache", Version: "2.4.41", Source: "header:Server"},
		{Name: "OpenSSL", Version: "1.1.1f", Source: "header:Server"},
		{Name: "Express", Source: "header:X-Powered-By"},
		{Name: "Drupal", Version: "10", Source: "header:X-Generator"},
		{Name: "ASP.NET", Version: "4.0.30319", Source: "header:X-AspNet-Version"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}

// Two different versions of one product are both kept, not collapsed.
func TestBuildTechDetail_KeepsConflictingVersions(t *testing.T) {
	got := buildTechDetail(nil, []webanalyze.TechMatch{{Name: "jQuery", Version: "1.12.4"}, {Name: "jQuery", Version: "3.6.0"}}, nil)
	if len(got) != 2 || got[0].Version != "1.12.4" || got[1].Version != "3.6.0" {
		t.Errorf("expected both jQuery versions kept, got %+v", got)
	}
}

func TestMergeLibsIntoDetail_UpgradesBareEntry(t *testing.T) {
	existing := []TechDetail{
		{Name: "Next.js", Source: "header:X-Powered-By"},
		{Name: "Nginx", Version: "1.25.3", Source: "header:Server"},
	}
	libs := []struct{ Name, Version string }{{"nextjs", "13.5.6"}, {"react", "18.3.1"}, {"core-js", "3.6.5"}}
	got := mergeLibsIntoDetail(existing, libs)
	want := map[string]string{"Next.js": "13.5.6", "Nginx": "1.25.3", "React": "18.3.1", "core-js": "3.6.5"}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for _, td := range got {
		if want[td.Name] != td.Version {
			t.Errorf("%s: got version %q want %q (full %+v)", td.Name, td.Version, want[td.Name], got)
		}
	}
}

func TestMergeLibsIntoDetail_EmptyReturnsExisting(t *testing.T) {
	existing := []TechDetail{{Name: "Next.js"}}
	if got := mergeLibsIntoDetail(existing, nil); len(got) != 1 || got[0].Name != "Next.js" {
		t.Errorf("got %+v", got)
	}
}
