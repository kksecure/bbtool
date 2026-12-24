package ldapinjection

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"io"
	"net/url"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------
// A small but RFC 4515-correct LDAP filter evaluator, used only to build
// a genuinely vulnerable validation target. It supports & | ! , presence
// (attr=*), equality, substring wildcards, and \XX hex escapes (so an
// escaped "\2a" is a LITERAL asterisk, never a wildcard) -- exactly the
// behaviour that makes the escaped-neutral control collapse to FALSE.
// ---------------------------------------------------------------------

type entry map[string][]string // attr(lower) -> values

type node struct {
	op       byte   // '&','|','!', or 0 for an item
	children []*node
	attr     string
	// value is the already-escape-decoded pattern; wildcard is a '*'
	// byte that was NOT escaped. We keep two parallel slices: literal
	// text chunks and whether a wildcard separates them.
	chunks []string // between wildcards
	hasStar bool
}

type parser struct {
	s   string
	pos int
}

func (p *parser) parse() (*node, error) {
	if p.pos >= len(p.s) || p.s[p.pos] != '(' {
		return nil, fmt.Errorf("expected (")
	}
	p.pos++ // (
	var n *node
	var err error
	switch p.s[p.pos] {
	case '&', '|':
		op := p.s[p.pos]
		p.pos++
		n = &node{op: op}
		for p.pos < len(p.s) && p.s[p.pos] == '(' {
			c, e := p.parse()
			if e != nil {
				return nil, e
			}
			n.children = append(n.children, c)
		}
		if len(n.children) == 0 {
			return nil, fmt.Errorf("empty filterlist")
		}
	case '!':
		p.pos++
		c, e := p.parse()
		if e != nil {
			return nil, e
		}
		n = &node{op: '!', children: []*node{c}}
	default:
		n, err = p.parseItem()
		if err != nil {
			return nil, err
		}
	}
	if p.pos >= len(p.s) || p.s[p.pos] != ')' {
		return nil, fmt.Errorf("expected ) at %d", p.pos)
	}
	p.pos++ // )
	return n, nil
}

func (p *parser) parseItem() (*node, error) {
	start := p.pos
	for p.pos < len(p.s) && p.s[p.pos] != '=' && p.s[p.pos] != ')' {
		p.pos++
	}
	if p.pos >= len(p.s) || p.s[p.pos] != '=' {
		return nil, fmt.Errorf("expected = in item")
	}
	attr := strings.ToLower(p.s[start:p.pos])
	p.pos++ // =
	// read value up to the matching ')'
	var raw strings.Builder
	for p.pos < len(p.s) && p.s[p.pos] != ')' {
		raw.WriteByte(p.s[p.pos])
		p.pos++
	}
	chunks, hasStar := decodeValue(raw.String())
	return &node{attr: attr, chunks: chunks, hasStar: hasStar}, nil
}

// decodeValue splits on UNESCAPED '*' (wildcards) and decodes \XX hex
// escapes within each chunk to literal bytes.
func decodeValue(v string) (chunks []string, hasStar bool) {
	var cur strings.Builder
	flush := func() { chunks = append(chunks, cur.String()); cur.Reset() }
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c == '\\' && i+2 < len(v):
			var b int
			_, err := fmt.Sscanf(v[i+1:i+3], "%02x", &b)
			if err == nil {
				cur.WriteByte(byte(b))
				i += 2
				continue
			}
			cur.WriteByte(c)
		case c == '*':
			hasStar = true
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return chunks, hasStar
}

func (n *node) match(e entry) bool {
	switch n.op {
	case '&':
		for _, c := range n.children {
			if !c.match(e) {
				return false
			}
		}
		return true
	case '|':
		for _, c := range n.children {
			if c.match(e) {
				return true
			}
		}
		return false
	case '!':
		return !n.children[0].match(e)
	}
	// item
	vals, ok := e[n.attr]
	if !ok {
		return false
	}
	// presence: single empty chunk + a star == "attr=*"
	if n.hasStar && len(n.chunks) == 2 && n.chunks[0] == "" && n.chunks[1] == "" {
		return true
	}
	for _, val := range vals {
		if matchChunks(strings.ToLower(val), lowerAll(n.chunks), n.hasStar) {
			return true
		}
	}
	return false
}

func lowerAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = strings.ToLower(s)
	}
	return out
}

func matchChunks(val string, chunks []string, hasStar bool) bool {
	if !hasStar {
		return val == strings.Join(chunks, "")
	}
	// chunks[0] must be a prefix, chunks[last] a suffix, middle in order.
	if !strings.HasPrefix(val, chunks[0]) {
		return false
	}
	rest := val[len(chunks[0]):]
	for _, mid := range chunks[1 : len(chunks)-1] {
		idx := strings.Index(rest, mid)
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(mid):]
	}
	last := chunks[len(chunks)-1]
	return strings.HasSuffix(rest, last)
}

func evalFilter(filter string, dir []entry) (matched []string, err error) {
	p := &parser{s: filter}
	root, e := p.parse()
	if e != nil {
		return nil, e
	}
	if p.pos != len(p.s) {
		return nil, fmt.Errorf("trailing input")
	}
	for _, en := range dir {
		if root.match(en) {
			matched = append(matched, en["uid"][0])
		}
	}
	return matched, nil
}

var directory = []entry{
	{"uid": {"alice"}, "objectclass": {"person"}, "cn": {"Alice A"}},
	{"uid": {"bob"}, "objectclass": {"person"}, "cn": {"Bob B"}},
	{"uid": {"carol"}, "objectclass": {"person"}, "cn": {"Carol C"}},
}

// ---------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------

// vulnServer splices the raw uid param straight into the filter.
func vulnServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input := r.URL.Query().Get("uid")
		filter := "(&(objectClass=person)(uid=*" + input + "*))"
		matched, err := evalFilter(filter, directory)
		if err != nil || len(matched) == 0 {
			// Real app catches the LDAP exception / empty result the same way.
			fmt.Fprint(w, "<html><body>No users found.</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>Users: %s</body></html>", strings.Join(matched, ", "))
	}))
}

// ldapEscape escapes the RFC 4515 metacharacters, as a correct app must.
func ldapEscape(s string) string {
	r := strings.NewReplacer(`\`, `\5c`, `*`, `\2a`, `(`, `\28`, `)`, `\29`, "\x00", `\00`)
	return r.Replace(s)
}

func safeServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input := ldapEscape(r.URL.Query().Get("uid"))
		filter := "(&(objectClass=person)(uid=*" + input + "*))"
		matched, err := evalFilter(filter, directory)
		if err != nil || len(matched) == 0 {
			fmt.Fprint(w, "<html><body>No users found.</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>Users: %s</body></html>", strings.Join(matched, ", "))
	}))
}

// echoServer is a non-LDAP app that just reflects the input -- the
// characters appear but no filter semantics exist, so no finding.
func echoServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>you searched for: %s</body></html>", r.URL.Query().Get("uid"))
	}))
}

func fetcherFor(srv *httptest.Server) Fetcher {
	return func(ctx context.Context, value string) (int, string, string, error) {
		u := srv.URL + "/search?uid=" + url.QueryEscape(value)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), u, nil
	}
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

func TestConfirm_FiresOnVulnerableLDAP(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	tmpl, ok := Confirm(context.Background(), fetcherFor(srv), nil)
	if !ok {
		t.Fatal("expected LDAP injection to be confirmed against the vulnerable filter server")
	}
	t.Logf("confirmed via template: %s", tmpl)
}

func TestConfirm_NoFPOnEscapingServer(t *testing.T) {
	srv := safeServer()
	defer srv.Close()
	if _, ok := Confirm(context.Background(), fetcherFor(srv), nil); ok {
		t.Fatal("false positive: a server that LDAP-escapes input must not be flagged")
	}
}

func TestConfirm_NoFPOnNonLDAPEcho(t *testing.T) {
	srv := echoServer()
	defer srv.Close()
	if _, ok := Confirm(context.Background(), fetcherFor(srv), nil); ok {
		t.Fatal("false positive: a non-LDAP echo app must not be flagged")
	}
}

func TestLooksLikeLDAPParam(t *testing.T) {
	for _, y := range []string{"username", "uid", "search", "cn", "userEmail"} {
		if !LooksLikeLDAPParam(y) {
			t.Errorf("%q should look like an LDAP param", y)
		}
	}
	if LooksLikeLDAPParam("color") {
		t.Error("color should not look like an LDAP param")
	}
}
