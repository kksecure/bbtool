package authcrawl

import "testing"

func TestEvalSimpleArithmetic(t *testing.T) {
	cases := []struct {
		expr   string
		want   int
		wantOK bool
	}{
		{"2-9+2", -5, true},
		{"2+3*4", 14, true}, // precedence: * before +
		{"2*3+4", 10, true},
		{"10/2-1", 4, true},
		{"7*3-1", 20, true},
		{"1+1+1+1", 4, true},
		{"6/4", 2, true}, // rounds to nearest int (1.5 -> 2)
		{"5/0", 0, false},
		{"not an expression", 0, false},
		{"2 - 9 + 2", -5, true}, // whitespace tolerated
		{"", 0, false},
		{"2+", 0, false},
		{"*2", 0, false},
		{"99999*99999*99999*99999*99999*99999*99999*99999", 0, false}, // exceeds float64's exact-integer range -- must reject, never guess
	}
	for _, c := range cases {
		got, ok := evalSimpleArithmetic(c.expr)
		if ok != c.wantOK {
			t.Errorf("evalSimpleArithmetic(%q) ok=%v, want %v", c.expr, ok, c.wantOK)
			continue
		}
		if ok && got != c.want {
			t.Errorf("evalSimpleArithmetic(%q) = %d, want %d", c.expr, got, c.want)
		}
	}
}

func TestWeakCaptchaExprRe(t *testing.T) {
	matches := []string{"2-9+2", "7*3-1", "1+1", "10/2-1*3"}
	for _, m := range matches {
		if !weakCaptchaExprRe.MatchString(m) {
			t.Errorf("expected %q to match weakCaptchaExprRe", m)
		}
	}
	nonMatches := []string{
		"alert(1)",
		"<script>alert(1)</script>",
		"2-9+2; DROP TABLE users",
		"",
		"What is 2+3?",
		"2+3=5",
	}
	for _, nm := range nonMatches {
		if weakCaptchaExprRe.MatchString(nm) {
			t.Errorf("expected %q NOT to match weakCaptchaExprRe (must reject anything beyond a plain expression, never evaluated unsafely)", nm)
		}
	}
}
