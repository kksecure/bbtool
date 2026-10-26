package httpcheck

import "testing"

func TestClassifySensitiveContent_RealShapes(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"dotenv", "APP_NAME=MyApp\nAPP_ENV=production\nDB_PASSWORD=Sup3rSecret!\nDB_HOST=127.0.0.1\n", "database/application secret (.env-style assignment)"},
		{"aws credentials file", "[default]\naws_access_key_id = AKIAABCDEFGHIJKLMNOP\naws_secret_access_key = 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\n", "AWS credentials file"},
		{"aws access key literal", "some log line mentioning key AKIAABCDEFGHIJKLMNOP was used", "AWS access key ID"},
		{"git config", "[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n[remote \"origin\"]\n\turl = https://example.com/app.git\n", "exposed .git repository metadata"},
		{"git HEAD", "ref: refs/heads/main\n", "exposed .git repository metadata"},
		{"sql dump", "CREATE TABLE users (id INT, email VARCHAR(255));\nINSERT INTO users VALUES (1, 'a@b.com');\n", "SQL database dump"},
		{"htpasswd", "admin:$apr1$aBcD1234$XyZ9kLm3nOpQrStUvWx12\n", "htpasswd password hash"},
		{"htpasswd SHA scheme", "admin:{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ=\n", "htpasswd password hash"},
		{"private key", "-----BEGIN RSA PRIVATE KEY-----\n" +
			"MIIEowIBAAKCAQEAu1SU1LfVLPHCozMxH2Mo4lgOEePzNm0tRgeLezV6ffAt0gun\n" +
			"VTLw7onLRnrq0/IzW7yWR7QkrmBL7jTKEn5u+qKhbwKfBstIs+bMY2Zkp18gnTxK\n" +
			"LxoS2tFczGkPLPgizskuemMghRniWaoLcyehkd3qqGElvW/VDL5AaWTg0nLVkjRo\n" +
			"9z+40RQzuVaE8AkAFmxZzow3x+VJYKdjykkJ0iT9wCS0DRTXu269V264Vf/3jvre\n" +
			"dp0kzQ==\n" +
			"-----END RSA PRIVATE KEY-----\n", "private key material"},
		{"stripe live key", "STRIPE_SECRET_KEY=sk_live_51H8xyzABCDEFGHIJKLMNOP\n", "database/application secret (.env-style assignment)"},
		{"wp-config.php backup", "<?php\ndefine('DB_NAME', 'wp_prod');\ndefine('DB_USER', 'wpadmin');\ndefine('DB_PASSWORD', 'Sup3rSecret!');\ndefine('DB_HOST', 'localhost');\n", "WordPress wp-config.php secret"},
		{"ordinary page", "<html><body><h1>Welcome</h1><p>Please enter your password to continue.</p></body></html>", ""},
		{"env example placeholder page", "<p>this article discusses api keys and passwords in general terms</p>", ""},
		// Real false positive caught live against dts.dotsquares.com: a
		// stock, unmodified Laravel .env.example template ships every
		// optional secret as the literal placeholder word "null" --
		// not a real credential, but the old check (any non-whitespace
		// after "=") treated it exactly like one.
		{"laravel .env.example with null placeholders", "APP_NAME=Laravel\nAPP_KEY=\nDB_PASSWORD=\nREDIS_PASSWORD=null\nMAIL_PASSWORD=null\nMAIL_USERNAME=null\n", ""},
		// The same placeholder-riddled file with ONE real secret mixed
		// in must still be caught -- proves the fix doesn't overcorrect
		// into ignoring the whole check.
		{"laravel .env with one real secret among placeholders", "APP_KEY=\nREDIS_PASSWORD=null\nMAIL_PASSWORD=null\nDB_PASSWORD=Sup3rSecret!\n", "database/application secret (.env-style assignment)"},
		// A template AWS CLI config (the same real false-positive
		// class caught live alongside the .env.example bug): the
		// [default]/aws_access_key_id SHAPE is present, but the value
		// is placeholder text, not a real AWS-format key ID.
		{"aws credentials template placeholder", "[default]\naws_access_key_id = YOUR_ACCESS_KEY_ID\naws_secret_access_key = YOUR_SECRET_ACCESS_KEY\n", ""},
		{"github fine-grained PAT", "const token = \"github_pat_11ABCDEFGHIJKLMNOPQRST_1234567890abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghij\";", "live API token/secret"},
		{"sendgrid api key", "SENDGRID_KEY = 'SG.abcdefghijklmnopqrst.abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ'", "live API token/secret"},
		{"npm token", "//registry.npmjs.org/:_authToken=npm_abcdefghijklmnopqrstuvwxyzABCDEF1234", "live API token/secret"},
		{"stripe restricted key", "var stripeKey = \"rk_live_51H8xyzABCDEFGHIJKLMNOP\";", "live API token/secret"},
		{"slack webhook url", "fetch('https://hooks.slack.com/services/T012ABCDEF/B012ABCDEF/abcdefghijklmnopqrstuvwx')", "Slack incoming webhook URL"},
		{"google maps api key alone is not flagged by the shared classifier", "var key = \"AIzaSyABCDEFGHIJKLMNOPQRSTUVWXYZ1234567\";", ""},
		// Real false positive caught live (rain.xyz, 2026-10-19): two
		// unrelated JS bundles (a public npm package on a public CDN,
		// and a separate support-portal site) both ship highlight.js's
		// own bundled SQL language grammar -- a plain array of reserved-
		// word STRINGS for syntax highlighting, not any kind of dump.
		// Minified single- and double-quote variants both seen live.
		{"highlight.js SQL keyword array (double-quoted, minified)", `b=["create table","insert into","primary key","foreign key","not null","alter table"]`, ""},
		{"highlight.js SQL keyword array (backtick-quoted, minified)", "f=[`create table`,`insert into`,`primary key`,`foreign key`,`not null`]", ""},
		// "IF NOT EXISTS" is extremely common in real dumps (mysqldump
		// and hand-written migrations both use it) -- must still match.
		{"sql dump with IF NOT EXISTS", "CREATE TABLE IF NOT EXISTS `users` (`id` int(11) NOT NULL);\nINSERT INTO `users` VALUES (1);\n", "SQL database dump"},
		// AWS's own canonical doc placeholder (AKIAIOSFODNN7EXAMPLE) --
		// appears verbatim in countless official SDK tutorials/sample
		// code. internal/modules/cloudstorage already excludes this
		// exact value (found live there: misreported as a real exposed
		// key); ported into this shared classifier (2026-10-19) so every
		// consumer gets the same protection. All three ways this
		// classifier can match a key ID must reject it.
		{"AWS example key in credentials file", "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\nregion = us-east-1\n", ""},
		{"AWS example key as .env-style assignment", "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\n", ""},
		{"AWS example key bare in a tutorial snippet", "const example = 'aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE';", ""},
		// wp-config-sample.php's own stock literal values, shipped
		// verbatim by WordPress and copied unmodified onto countless
		// real (misconfigured) sites that never ran the setup wizard.
		{"wp-config-sample.php stock placeholders", "<?php\ndefine('DB_NAME', 'database_name_here');\ndefine('DB_USER', 'username_here');\ndefine('DB_PASSWORD', 'password_here');\ndefine('AUTH_KEY', 'put your unique phrase here');\ndefine('NONCE_SALT', 'put your unique phrase here');\n", ""},
		// The same file with ONE real secret mixed into the placeholder
		// noise must still be caught -- proves this doesn't overcorrect
		// into ignoring the whole check (same discipline as the Laravel
		// .env placeholder test above).
		{"wp-config.php with one real secret among placeholders", "<?php\ndefine('DB_NAME', 'database_name_here');\ndefine('DB_USER', 'username_here');\ndefine('DB_PASSWORD', 'Tr0ub4dor&3xyz789');\ndefine('AUTH_KEY', 'put your unique phrase here');\n", "WordPress wp-config.php secret"},
		// A tutorial/blog post quoting real BEGIN/END marker lines
		// around its own explanatory prose, not real key material --
		// the 2026-09-23 fix already required the END footer; this
		// closes the remaining gap (2026-10-19) by requiring the
		// CONTENT between the markers to actually be base64-shaped.
		{"private key tutorial prose between real markers", "-----BEGIN RSA PRIVATE KEY-----\n" +
			"Paste the contents of your downloaded .pem file here, it should look something like this example.\n" +
			"-----END RSA PRIVATE KEY-----\n", ""},
		// htpasswd/Slack-webhook placeholder gaps a project self-audit
		// found (2026-10-23): neither check had ANY placeholder-value
		// protection, unlike every other entry in this list.
		{"htpasswd tutorial example line", "admin:$apr1$examplesalt$yourhashhere\n", ""},
		{"slack webhook placeholder from official docs", "fetch('https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX')", ""},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, ok := ClassifySensitiveContent(tc.body)
			if tc.want == "" {
				if ok {
					t.Fatalf("expected no match for benign content, got kind=%q snippet=%q", m.Kind, m.Snippet)
				}
				return
			}
			if !ok {
				t.Fatalf("expected a match (%s), got none", tc.want)
			}
			if m.Kind != tc.want {
				t.Fatalf("expected kind %q, got %q", tc.want, m.Kind)
			}
			if m.Snippet == "" {
				t.Fatal("expected a non-empty snippet")
			}
		})
	}
}

// TestClassifySensitiveContent_BareAWSKeyIsUnconfirmed locks in a real
// bug found while wiring the example-key exclusion onto this check
// (2026-10-19): ClassifySensitiveContent's valueGroup>0 branch never
// propagated c.unconfirmed into the returned SensitiveContentMatch at
// all -- harmless while "AWS access key ID" was the only
// unconfirmed==true check and it used valueGroup==0 (the OTHER branch,
// which did set it), but giving it a validate function (valueGroup=1,
// to check against the example placeholder) would have silently
// started reporting a bare key ID as fully CONFIRMED instead -- exactly
// the overclaim this check's own doc comment explains must never
// happen (an access key ID alone authenticates nothing).
func TestClassifySensitiveContent_BareAWSKeyIsUnconfirmed(t *testing.T) {
	m, ok := ClassifySensitiveContent("some log line mentioning key AKIAABCDEFGHIJKLMNOP was used")
	if !ok || m.Kind != "AWS access key ID" {
		t.Fatalf("expected an AWS access key ID match, got kind=%q ok=%v", m.Kind, ok)
	}
	if !m.Unconfirmed {
		t.Error("a bare AWS access key ID (no paired secret key) must always be Unconfirmed=true")
	}
}
