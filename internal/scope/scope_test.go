package scope

import "testing"

// TestValidate_SinglePageURLMustMatchRootDomain proves a SinglePageURL
// on a different host than RootDomain is rejected up front, rather
// than silently producing a scan with zero live hosts (RootDomain is
// what SingleHostOnly's own Allowed() check filters everything
// against, and SinglePageURL implies SingleHostOnly -- see Normalized).
func TestValidate_SinglePageURLMustMatchRootDomain(t *testing.T) {
	s := Scope{RootDomain: "example.com", SinglePageURL: "https://other.example.com/page"}
	if err := s.Validate(); err == nil {
		t.Fatal("expected an error when SinglePageURL's host doesn't match RootDomain")
	}
}

// TestValidate_SinglePageURLRequiresFullURL proves a bare path or
// malformed value is rejected rather than silently accepted and
// mishandled later during the crawl.
func TestValidate_SinglePageURLRequiresFullURL(t *testing.T) {
	for _, bad := range []string{"/checkout", "example.com/checkout", "ftp://example.com/checkout"} {
		s := Scope{RootDomain: "example.com", SinglePageURL: bad}
		if err := s.Validate(); err == nil {
			t.Errorf("expected an error for singlePageURL=%q", bad)
		}
	}
}

// TestValidate_SinglePageURLAcceptsMatchingHost is the control: a
// well-formed URL whose host exactly matches RootDomain passes.
func TestValidate_SinglePageURLAcceptsMatchingHost(t *testing.T) {
	s := Scope{RootDomain: "shop.example.com", SinglePageURL: "https://shop.example.com/checkout?id=1"}
	if err := s.Validate(); err != nil {
		t.Errorf("expected no error, got %v", err)
	}
}

// TestNormalized_SinglePageURLImpliesSingleHostOnly proves setting
// SinglePageURL alone (without also ticking SingleHostOnly) is enough
// -- testing exactly one page only ever makes sense scoped to exactly
// one host, and forgetting to also check that box shouldn't silently
// widen the scan back out to the whole subdomain estate.
func TestNormalized_SinglePageURLImpliesSingleHostOnly(t *testing.T) {
	s := Scope{RootDomain: "example.com", SinglePageURL: "https://example.com/checkout"}
	norm := s.Normalized()
	if !norm.SingleHostOnly {
		t.Error("expected SinglePageURL to imply SingleHostOnly")
	}
	m := New(s)
	if m.Allowed("admin.example.com") {
		t.Error("expected a subdomain to be excluded once SinglePageURL implied SingleHostOnly")
	}
	if !m.Allowed("example.com") {
		t.Error("expected the exact root domain to remain in scope")
	}
}

// TestNormalized_SinglePageURLTrimmedNotLowercased proves the page
// URL's path/query casing is preserved (a case-sensitive path or query
// value must reach the crawl exactly as typed) while still being
// trimmed of stray whitespace.
func TestNormalized_SinglePageURLTrimmedNotLowercased(t *testing.T) {
	s := Scope{RootDomain: "example.com", SinglePageURL: "  https://example.com/Checkout?ID=1  "}
	got := s.Normalized().SinglePageURL
	want := "https://example.com/Checkout?ID=1"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestAllowed_SingleHostOnlyExcludesSubdomains locks in the "scan only
// this one exact domain" option: with SingleHostOnly set, a real
// subdomain of the root domain -- which would normally be in scope by
// default -- must be rejected.
func TestAllowed_SingleHostOnlyExcludesSubdomains(t *testing.T) {
	m := New(Scope{RootDomain: "example.com", SingleHostOnly: true})

	if !m.Allowed("example.com") {
		t.Error("expected the exact root domain to remain in scope")
	}
	if !m.Allowed("www.example.com") {
		t.Error("expected the www form of the same site to stay in scope (apex<->www is one site)")
	}
	if m.Allowed("admin.example.com") {
		t.Error("expected a subdomain to be excluded when SingleHostOnly is set")
	}
	if m.Allowed("admin.www.example.com") {
		t.Error("expected a subdomain of www to be excluded when SingleHostOnly is set")
	}
}

func TestAllowed_SingleHostOnlyWWWTargetAllowsApex(t *testing.T) {
	m := New(Scope{RootDomain: "www.example.com", SingleHostOnly: true})
	if !m.Allowed("example.com") || !m.Allowed("www.example.com") {
		t.Error("expected both the apex and www form to be in scope")
	}
	if m.Allowed("api.example.com") {
		t.Error("expected another subdomain to stay excluded")
	}
}

// TestAllowed_SingleHostOnlyIgnoresAllowPatterns proves SingleHostOnly
// overrides AllowPatterns too, not just implicit subdomains -- someone
// who only has authorization for one domain shouldn't have an
// AllowPatterns entry (perhaps left over from a broader scan template)
// silently widen scope back out.
func TestAllowed_SingleHostOnlyIgnoresAllowPatterns(t *testing.T) {
	m := New(Scope{
		RootDomain:     "example.com",
		AllowPatterns:  []string{"other.example.org"},
		SingleHostOnly: true,
	})

	if m.Allowed("other.example.org") {
		t.Error("expected an AllowPatterns entry to be ignored when SingleHostOnly is set")
	}
}

// TestAllowed_SingleHostOnlyStillRespectsDenyPatterns proves deny rules
// still win even in single-host mode (e.g. explicitly excluding the
// root domain itself would be a no-op scan, but the precedence should
// still hold rather than have SingleHostOnly silently bypass it).
func TestAllowed_SingleHostOnlyStillRespectsDenyPatterns(t *testing.T) {
	m := New(Scope{
		RootDomain:     "example.com",
		DenyPatterns:   []string{"example.com"},
		SingleHostOnly: true,
	})

	if m.Allowed("example.com") {
		t.Error("expected DenyPatterns to still take precedence over SingleHostOnly's root-domain allowance")
	}
}

// TestCookieCredentialFor_ExactHostMatch locks in the basic lookup.
func TestCookieCredentialFor_ExactHostMatch(t *testing.T) {
	s := Scope{
		RootDomain:        "example.com",
		CookieCredentials: []CookieCredential{{Host: "portal.example.com", Cookie: "session=abc"}},
	}.Normalized()

	got, ok := s.CookieCredentialFor("portal.example.com")
	if !ok || got.Cookie != "session=abc" {
		t.Fatalf("CookieCredentialFor(portal.example.com) = %+v, %v", got, ok)
	}
	if _, ok := s.CookieCredentialFor("other.example.com"); ok {
		t.Error("expected no match for an unrelated host")
	}
}

// TestCookieCredentialFor_WildcardMatchesAnySubdomain locks in the
// "iska kisi bhi subdomain ka ho sakta hai" requirement -- one entry
// with a "*.example.com" host covers every subdomain, not just an
// exact one.
func TestCookieCredentialFor_WildcardMatchesAnySubdomain(t *testing.T) {
	s := Scope{
		RootDomain:        "example.com",
		CookieCredentials: []CookieCredential{{Host: "*.example.com", Cookie: "session=abc"}},
	}.Normalized()

	for _, h := range []string{"portal.example.com", "admin.example.com", "a.b.example.com"} {
		if _, ok := s.CookieCredentialFor(h); !ok {
			t.Errorf("expected wildcard to match %s", h)
		}
	}
	if _, ok := s.CookieCredentialFor("example.org"); ok {
		t.Error("expected no match for an unrelated domain")
	}
}

// TestCookieCredentialFor_ExactEntryWinsOverWildcard proves a specific
// override for one subdomain takes precedence over a broader wildcard
// that would also match it.
func TestCookieCredentialFor_ExactEntryWinsOverWildcard(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		CookieCredentials: []CookieCredential{
			{Host: "*.example.com", Cookie: "session=wildcard"},
			{Host: "admin.example.com", Cookie: "session=specific"},
		},
	}.Normalized()

	got, ok := s.CookieCredentialFor("admin.example.com")
	if !ok || got.Cookie != "session=specific" {
		t.Fatalf("expected the exact entry to win, got %+v, %v", got, ok)
	}
	got, ok = s.CookieCredentialFor("other.example.com")
	if !ok || got.Cookie != "session=wildcard" {
		t.Fatalf("expected the wildcard entry for an unmatched subdomain, got %+v, %v", got, ok)
	}
}

// TestNormalized_DropsIncompleteCookieCredential mirrors the existing
// AuthCredential/BOLACredential incomplete-entry-dropped behavior.
func TestNormalized_DropsIncompleteCookieCredential(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		CookieCredentials: []CookieCredential{
			{Host: "", Cookie: "session=abc"},
			{Host: "example.com", Cookie: ""},
			{Host: "good.example.com", Cookie: "session=abc"},
		},
	}.Normalized()

	if len(s.CookieCredentials) != 1 || s.CookieCredentials[0].Host != "good.example.com" {
		t.Errorf("expected only the complete entry to survive, got %+v", s.CookieCredentials)
	}
}

// TestAllowed_WithoutSingleHostOnlySubdomainsStillAllowed is the
// control: the default (SingleHostOnly false) behavior -- subdomains of
// the root domain are in scope -- must be unchanged.
func TestAllowed_WithoutSingleHostOnlySubdomainsStillAllowed(t *testing.T) {
	m := New(Scope{RootDomain: "example.com"})

	if !m.Allowed("www.example.com") {
		t.Error("expected a subdomain to remain in scope by default")
	}
}

// TestCredentialFor_SchemePrefixedHostStillMatches locks in the fix for
// a real bug: an AuthCredential.Host entered as a full URL (a user
// typing "https://admin.example.com" instead of the bare
// "admin.example.com" the New Scan form asks for) must still match the
// bare hostname the scan orchestrator actually looks up during
// authcrawl -- otherwise the credential silently never matches
// anything, login is never attempted, and only public pages get
// crawled with no error surfaced anywhere.
func TestCredentialFor_SchemePrefixedHostStillMatches(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		AuthCredentials: []AuthCredential{
			{Host: "https://admin.example.com", Username: "alice", Password: "hunter2"},
		},
	}.Normalized()

	cred, ok := s.CredentialFor("admin.example.com")
	if !ok {
		t.Fatal("expected a scheme-prefixed credential Host to match the bare hostname")
	}
	if cred.Username != "alice" {
		t.Errorf("username = %q, want alice", cred.Username)
	}
}

// TestCredentialFor_LoginURLPassesThroughNormalized locks in that the
// optional LoginURL field survives Normalized() unchanged (aside from
// whitespace-trimming) -- added for the user's own report that
// authcrawl couldn't find the real login page on some subdomains at
// all, so an explicit login page URL now bypasses that guessed search
// entirely (see authcrawl.Browser.Login).
func TestCredentialFor_LoginURLPassesThroughNormalized(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		AuthCredentials: []AuthCredential{
			{Host: "admin.example.com", Username: "alice", Password: "hunter2", LoginURL: "  https://admin.example.com/portal/access/gateway  "},
		},
	}.Normalized()

	cred, ok := s.CredentialFor("admin.example.com")
	if !ok {
		t.Fatal("expected a match")
	}
	if cred.LoginURL != "https://admin.example.com/portal/access/gateway" {
		t.Errorf("LoginURL = %q, want the trimmed URL preserved", cred.LoginURL)
	}
}

// TestCredentialFor_SchemeAndPathPrefixedHostStillMatches covers the
// even messier case of a full URL with a trailing path pasted into the
// host field.
func TestCredentialFor_SchemeAndPathPrefixedHostStillMatches(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		AuthCredentials: []AuthCredential{
			{Host: "https://admin.example.com/wp-login.php", Username: "alice", Password: "hunter2"},
		},
	}.Normalized()

	if _, ok := s.CredentialFor("admin.example.com"); !ok {
		t.Fatal("expected a scheme+path-prefixed credential Host to still match the bare hostname")
	}
}

func TestNormalized_DefaultsBurpMCPAddrWhenBlank(t *testing.T) {
	s := Scope{RootDomain: "example.com"}.Normalized()
	if s.BurpMCPAddr != "127.0.0.1:9876" {
		t.Errorf("BurpMCPAddr = %q, want the default 127.0.0.1:9876", s.BurpMCPAddr)
	}
}

func TestNormalized_KeepsExplicitBurpMCPAddr(t *testing.T) {
	s := Scope{RootDomain: "example.com", BurpMCPAddr: "10.0.0.5:1234"}.Normalized()
	if s.BurpMCPAddr != "10.0.0.5:1234" {
		t.Errorf("BurpMCPAddr = %q, want the explicitly configured address preserved", s.BurpMCPAddr)
	}
}

// TestNormalized_PreservesEnableDirectoryFuzzing locks in that the new
// opt-in (2026-09-21: the webenum "fuzz" phase is now off by default,
// found to be the single largest source of request volume in a scan --
// see the field's own doc comment) actually survives Normalized(),
// mirroring TestNormalized_KeepsExplicitBurpMCPAddr's own concern:
// EnableVisibleBrowserDemo was once silently dropped by a similar
// copy-through path and only found later, so every new bool opt-in
// gets this same direct check going forward.
func TestNormalized_PreservesEnableDirectoryFuzzing(t *testing.T) {
	s := Scope{RootDomain: "example.com", EnableDirectoryFuzzing: true}.Normalized()
	if !s.EnableDirectoryFuzzing {
		t.Error("EnableDirectoryFuzzing = false, want true to survive Normalized()")
	}
	off := Scope{RootDomain: "example.com"}.Normalized()
	if off.EnableDirectoryFuzzing {
		t.Error("EnableDirectoryFuzzing = true, want false (off) by default when not set")
	}
}

// TestNormalized_PreservesEnableHiddenParamDiscovery is
// TestNormalized_PreservesEnableDirectoryFuzzing's same direct check
// for the newer, same-shaped opt-in -- see EnableVisibleBrowserDemo's
// own precedent of being silently dropped by an incomplete copy-through
// path.
func TestNormalized_PreservesEnableHiddenParamDiscovery(t *testing.T) {
	s := Scope{RootDomain: "example.com", EnableHiddenParamDiscovery: true}.Normalized()
	if !s.EnableHiddenParamDiscovery {
		t.Error("EnableHiddenParamDiscovery = false, want true to survive Normalized()")
	}
	off := Scope{RootDomain: "example.com"}.Normalized()
	if off.EnableHiddenParamDiscovery {
		t.Error("EnableHiddenParamDiscovery = true, want false (off) by default when not set")
	}
}

func TestCredentialFor_NoMatchReturnsFalse(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		AuthCredentials: []AuthCredential{
			{Host: "admin.example.com", Username: "alice", Password: "hunter2"},
		},
	}.Normalized()

	if _, ok := s.CredentialFor("other.example.com"); ok {
		t.Error("expected no match for an unrelated host")
	}
}

func TestBOLACredentialsFor_ReturnsAllRolesForHost(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		BOLACredentials: []BOLACredential{
			{Host: "app.example.com", Role: "admin", Username: "admin@example.com", Password: "adminpw"},
			{Host: "app.example.com", Role: "regular user", Username: "user@example.com", Password: "userpw"},
			{Host: "other.example.com", Role: "admin", Username: "x", Password: "y"},
		},
	}.Normalized()

	got := s.BOLACredentialsFor("app.example.com")
	if len(got) != 2 {
		t.Fatalf("expected 2 roles for app.example.com, got %d: %+v", len(got), got)
	}
}

func TestBOLACredentialsFor_IncompleteEntryDropped(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		BOLACredentials: []BOLACredential{
			{Host: "app.example.com", Role: "admin", Username: "admin@example.com", Password: "adminpw"},
			{Host: "app.example.com", Role: "", Username: "user@example.com", Password: "userpw"}, // no role -- dropped
		},
	}.Normalized()

	got := s.BOLACredentialsFor("app.example.com")
	if len(got) != 1 {
		t.Fatalf("expected the roleless entry to be dropped, got %d: %+v", len(got), got)
	}
}

func TestNormalizeHost_StripsPortAndTrailingDot(t *testing.T) {
	s := Scope{
		RootDomain: "example.com",
		AuthCredentials: []AuthCredential{
			{Host: "admin.example.com.", Username: "alice", Password: "hunter2"},
		},
	}.Normalized()

	if _, ok := s.CredentialFor("admin.example.com:8443"); !ok {
		t.Error("expected a trailing-dot credential Host to match a port-suffixed lookup host")
	}
}

// TestNormalized_PreservesCookieOnlyBOLARole locks in that Normalized()
// keeps a BOLA role authenticated by a pasted session cookie (no username/
// password) -- it reconstructs the cred field-by-field, and must carry the
// Cookie through and NOT drop the role just because it has no password.
func TestNormalized_PreservesCookieOnlyBOLARole(t *testing.T) {
	in := Scope{
		RootDomain: "example.com",
		BOLACredentials: []BOLACredential{
			{Host: "app.example.com", Role: "A", Cookie: "session=xyz"},       // cookie-only, no creds -> kept
			{Host: "app.example.com", Role: "B", Username: "u", Password: "p"}, // scripted -> kept
			{Host: "app.example.com", Role: "C", Username: "u", Password: ""},  // genuinely incomplete -> dropped
		},
	}
	out := in.Normalized()
	if len(out.BOLACredentials) != 2 {
		t.Fatalf("expected 2 BOLA creds kept (cookie + scripted), got %d: %+v", len(out.BOLACredentials), out.BOLACredentials)
	}
	var roleA *BOLACredential
	for i := range out.BOLACredentials {
		if out.BOLACredentials[i].Role == "A" {
			roleA = &out.BOLACredentials[i]
		}
	}
	if roleA == nil || roleA.Cookie != "session=xyz" {
		t.Errorf("cookie-only BOLA role lost its cookie: %+v", out.BOLACredentials)
	}
}

// TestNormalized_PreservesEnableLiveBrowser: same direct survival check
// every bool opt-in gets (see EnableVisibleBrowserDemo's precedent).
func TestNormalized_PreservesEnableLiveBrowser(t *testing.T) {
	if !(Scope{RootDomain: "example.com", EnableLiveBrowser: true}.Normalized().EnableLiveBrowser) {
		t.Error("EnableLiveBrowser = false, want true to survive Normalized()")
	}
	if (Scope{RootDomain: "example.com"}.Normalized().EnableLiveBrowser) {
		t.Error("EnableLiveBrowser = true, want false by default")
	}
}
