package xpathinjection

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// ---------------------------------------------------------------------
// A small but faithful boolean XPath-predicate evaluator, used only to
// build a genuinely vulnerable validation target. It evaluates the
// predicate of //user[<predicate>] against an in-memory user: string
// literals ('..' / ".."), bareword attribute refs (name, pass), numeric
// barewords, '=' comparisons, and the boolean operators `and` (tighter)
// and `or` with parentheses -- exactly the semantics an injected
// "' or '1'='1" exploits.
// ---------------------------------------------------------------------

type xuser map[string]string

type tok struct {
	kind string // "str","word","=","(",")","and","or","end"
	val  string
}

func lex(s string) ([]tok, error) {
	var toks []tok
	i := 0
	for i < len(s) {
		c := s[i]
		switch {
		case c == ' ' || c == '\t':
			i++
		case c == '\'' || c == '"':
			j := i + 1
			for j < len(s) && s[j] != c {
				j++
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unterminated string")
			}
			toks = append(toks, tok{"str", s[i+1 : j]})
			i = j + 1
		case c == '=':
			toks = append(toks, tok{"=", "="})
			i++
		case c == '(':
			toks = append(toks, tok{"(", "("})
			i++
		case c == ')':
			toks = append(toks, tok{")", ")"})
			i++
		default:
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '=' && s[j] != '(' && s[j] != ')' && s[j] != '\'' && s[j] != '"' {
				j++
			}
			w := s[i:j]
			switch strings.ToLower(w) {
			case "and", "or":
				toks = append(toks, tok{strings.ToLower(w), w})
			default:
				toks = append(toks, tok{"word", w})
			}
			i = j
		}
	}
	return append(toks, tok{"end", ""}), nil
}

type xparser struct {
	toks []tok
	pos  int
	u    xuser
}

func (p *xparser) peek() tok { return p.toks[p.pos] }
func (p *xparser) next() tok { t := p.toks[p.pos]; p.pos++; return t }

// orExpr := andExpr ('or' andExpr)*
func (p *xparser) orExpr() (bool, error) {
	v, err := p.andExpr()
	if err != nil {
		return false, err
	}
	for p.peek().kind == "or" {
		p.next()
		r, err := p.andExpr()
		if err != nil {
			return false, err
		}
		v = v || r
	}
	return v, nil
}

// andExpr := factor ('and' factor)*
func (p *xparser) andExpr() (bool, error) {
	v, err := p.factor()
	if err != nil {
		return false, err
	}
	for p.peek().kind == "and" {
		p.next()
		r, err := p.factor()
		if err != nil {
			return false, err
		}
		v = v && r
	}
	return v, nil
}

// factor := '(' orExpr ')' | comparison
func (p *xparser) factor() (bool, error) {
	if p.peek().kind == "(" {
		p.next()
		v, err := p.orExpr()
		if err != nil {
			return false, err
		}
		if p.peek().kind != ")" {
			return false, fmt.Errorf("expected )")
		}
		p.next()
		return v, nil
	}
	return p.comparison()
}

// comparison := operand '=' operand
func (p *xparser) comparison() (bool, error) {
	l, err := p.operand()
	if err != nil {
		return false, err
	}
	if p.peek().kind != "=" {
		return false, fmt.Errorf("expected = , got %q", p.peek().kind)
	}
	p.next()
	r, err := p.operand()
	if err != nil {
		return false, err
	}
	return l == r, nil
}

func (p *xparser) operand() (string, error) {
	t := p.next()
	switch t.kind {
	case "str":
		return t.val, nil
	case "word":
		// numeric literal stays as-is; otherwise resolve as an attribute.
		if isNum(t.val) {
			return t.val, nil
		}
		return p.u[t.val], nil
	}
	return "", fmt.Errorf("unexpected token %q", t.kind)
}

func isNum(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func evalPredicate(pred string, u xuser) (bool, error) {
	toks, err := lex(pred)
	if err != nil {
		return false, err
	}
	p := &xparser{toks: toks, u: u}
	v, err := p.orExpr()
	if err != nil {
		return false, err
	}
	if p.peek().kind != "end" {
		return false, fmt.Errorf("trailing input")
	}
	return v, nil
}

var users = []xuser{
	{"name": "alice", "pass": "a1"},
	{"name": "bob", "pass": "b2"},
	{"name": "carol", "pass": "c3"},
}

func queryUsers(pred string) []string {
	var matched []string
	for _, u := range users {
		if ok, err := evalPredicate(pred, u); err == nil && ok {
			matched = append(matched, u["name"])
		}
	}
	return matched
}

// ---------------------------------------------------------------------
// Servers
// ---------------------------------------------------------------------

func vulnServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input := r.URL.Query().Get("name")
		pred := "name='" + input + "'"
		matched := queryUsers(pred)
		if len(matched) == 0 {
			fmt.Fprint(w, "<html><body>No match.</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>Found: %s</body></html>", strings.Join(matched, ", "))
	}))
}

// xpathEscape is what a correct app does: it never lets the raw quote
// reach the expression (here: build a parameterised/encoded value). We
// model it by stripping the delimiter the app uses.
func xpathEscape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "'", ""), `"`, "")
}

func safeServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		input := xpathEscape(r.URL.Query().Get("name"))
		pred := "name='" + input + "'"
		matched := queryUsers(pred)
		if len(matched) == 0 {
			fmt.Fprint(w, "<html><body>No match.</body></html>")
			return
		}
		fmt.Fprintf(w, "<html><body>Found: %s</body></html>", strings.Join(matched, ", "))
	}))
}

func echoServer() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "<html><body>you searched for: %s</body></html>", r.URL.Query().Get("name"))
	}))
}

func fetcherFor(srv *httptest.Server) Fetcher {
	return func(ctx context.Context, value string) (int, string, string, error) {
		u := srv.URL + "/search?name=" + url.QueryEscape(value)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b), u, nil
	}
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

func TestEvaluatorSanity(t *testing.T) {
	// classic bypass: name='' or '1'='1'  -> matches everything
	if got := queryUsers("name='' or '1'='1'"); len(got) != 3 {
		t.Fatalf("expected all 3 users for always-true predicate, got %v", got)
	}
	if got := queryUsers("name='' or '1'='2'"); len(got) != 0 {
		t.Fatalf("expected 0 users for always-false predicate, got %v", got)
	}
	if got := queryUsers("name='alice'"); len(got) != 1 {
		t.Fatalf("expected exactly alice, got %v", got)
	}
}

func TestConfirm_FiresOnVulnerableXPath(t *testing.T) {
	srv := vulnServer()
	defer srv.Close()
	tmpl, ok := Confirm(context.Background(), fetcherFor(srv), nil)
	if !ok {
		t.Fatal("expected XPath injection to be confirmed against the vulnerable predicate server")
	}
	t.Logf("confirmed via template: %s", tmpl)
}

func TestConfirm_NoFPOnEscapingServer(t *testing.T) {
	srv := safeServer()
	defer srv.Close()
	if _, ok := Confirm(context.Background(), fetcherFor(srv), nil); ok {
		t.Fatal("false positive: a server that strips the quote must not be flagged")
	}
}

func TestConfirm_NoFPOnNonXPathEcho(t *testing.T) {
	srv := echoServer()
	defer srv.Close()
	if _, ok := Confirm(context.Background(), fetcherFor(srv), nil); ok {
		t.Fatal("false positive: a non-XPath echo app must not be flagged")
	}
}
