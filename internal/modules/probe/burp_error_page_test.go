package probe

import "testing"

// realBurpHandshakeFailurePage is the EXACT body captured live
// (2026-09-09) from Burp's proxy when it failed to complete a TLS
// handshake with a real scan target's upstream server -- not a guessed
// or simplified fixture.
const realBurpHandshakeFailurePage = `<html><head><title>Burp Suite</title>
<style type="text/css">
body { background: #dedede; font-family: Arial, sans-serif; color: #404042; -webkit-font-smoothing: antialiased; }
#container { padding: 0 15px; margin: 10px auto; background-color: #ffffff; }
</style>
</head>
<body>
<div id="container">
<div class="title"><h1>Burp Suite</h1></div>
<h1>Error</h1><p>&#40;handshake&#95;failure&#41;&#32;Received&#32;fatal&#32;alert&#58;&#32;handshake&#95;failure</p>
<p>&nbsp;</p>
</div>
</body>
</html>`

func TestBurpErrorPageRe_MatchesRealCapturedHandshakeFailurePage(t *testing.T) {
	if !burpErrorPageRe.MatchString(realBurpHandshakeFailurePage) {
		t.Fatal("expected burpErrorPageRe to match the real captured Burp handshake-failure page")
	}
}

func TestBurpErrorPageRe_DoesNotMatchOrdinaryPages(t *testing.T) {
	cases := []string{
		`<html><head><title>Instacart Delivered 2024</title></head><body>Welcome</body></html>`,
		`<html><head><title>Error</title></head><body><h1>500 Internal Server Error</h1></body></html>`,
		// mentions "Burp Suite" in prose, but isn't the title AND has no "Error" h1 right after it
		`<html><head><title>Security Tools</title></head><body><p>We use Burp Suite for testing.</p></body></html>`,
	}
	for _, body := range cases {
		if burpErrorPageRe.MatchString(body) {
			t.Errorf("expected no match for ordinary page: %q", body)
		}
	}
}
