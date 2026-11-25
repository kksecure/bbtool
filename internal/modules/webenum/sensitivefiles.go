package webenum

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"bbtool/internal/httpcheck"
)

// sensitivePath is one curated path check. severity applies when the
// path is confirmed present (not a soft-404/WAF block page). validate,
// when non-nil, is an extra content-signature check run on top of the
// baseline/shared-signature presence filters -- required for any path
// whose mere "didn't look like a soft-404" survival isn't itself proof
// of the claimed content (a status/length match alone doesn't confirm a
// path genuinely IS a phpinfo() page, a real ZIP archive, etc. -- an app
// that happens to render distinct, unrelated content at that exact URL
// would otherwise still be reported). nil is reserved for a path whose
// filename/location is specific enough that a coincidental unrelated 200
// surviving the baseline is genuinely implausible (e.g. the various
// dependency-manifest paths below, each with their own distinctive
// required top-level field checked elsewhere) -- every path with a real,
// cheap structural signature available gets a validate func, on top of
// (not instead of) httpcheck.ClassifySensitiveContent's separate, much
// narrower "confirmed real secret value" upgrade in findingsFromResults.
type sensitivePath struct {
	path     string
	title    string
	severity string
	desc     string
	validate func(body string) bool
}

// curatedPaths is intentionally small and conservative -- this is a
// recon check, not a content-discovery fuzzer.
var curatedPaths = []sensitivePath{
	{path: "/.git/HEAD", title: "Exposed .git directory", severity: SeverityHigh, desc: "The .git directory appears to be publicly accessible, which can allow reconstruction of the full source code history, including past secrets.", validate: isGitHEADBody},
	{path: "/.git/config", title: "Exposed .git directory", severity: SeverityHigh, desc: "The .git directory appears to be publicly accessible, which can allow reconstruction of the full source code history, including past secrets.", validate: isGitConfigBody},
	{path: "/.env", title: "Exposed .env file", severity: SeverityHigh, desc: "An environment file appears to be publicly accessible; these commonly contain database credentials, API keys, and secrets.", validate: isDotEnvBody},
	// No validate func, deliberately: unlike a real /.env (see above), a
	// genuine .env.example template is commonly ALL commented-out example
	// lines with no active assignment at all -- isDotEnvBody's shape check
	// would wrongly reject exactly the normal case here. Already Info
	// severity, so presence alone is proportionate.
	{path: "/.env.example", title: "Exposed .env.example file", severity: SeverityInfo, desc: "A .env.example template is exposed. Usually not sensitive itself, but confirms the framework/config layout and may hint at required secrets."},
	{path: "/.aws/credentials", title: "Exposed AWS credentials file", severity: SeverityHigh, desc: "An AWS credentials file appears to be publicly accessible.", validate: isAWSCredentialsFileBody},
	{path: "/.htpasswd", title: "Exposed .htpasswd file", severity: SeverityHigh, desc: "An .htpasswd file appears to be publicly accessible, potentially exposing password hashes.", validate: isHtpasswdBody},
	// .htaccess itself (not .htpasswd, already above) discloses Apache
	// rewrite rules, access-control directives, and sometimes an
	// AuthUserFile path or inline credentials -- a real, common exposed-
	// file finding this project's own curated list was missing entirely
	// (found live: a real target had one reachable at a discovered
	// subdirectory, which this list not even trying the FILENAME at all,
	// regardless of directory, meant bbtool could never have found even
	// at the root).
	{path: "/.htaccess", title: "Exposed .htaccess file", severity: SeverityMedium, desc: "An .htaccess file appears to be publicly accessible, which can disclose Apache rewrite rules, access-control directives, and sometimes inline credentials or an AuthUserFile path.", validate: isHtaccessBody},
	{path: "/web.config", title: "Exposed web.config file", severity: SeverityMedium, desc: "An IIS web.config file appears to be publicly accessible -- the ASP.NET/IIS equivalent of .htaccess, which can disclose connection strings, app settings, and sometimes inline credentials.", validate: isWebConfigBody},
	// Log files: PHP's own default error_log filename (when log_errors
	// is on with no explicit error_log path configured, a common default/
	// misconfiguration) is literally "error_log" -- a real, common
	// exposed-file finding (stack traces, file-system paths, sometimes
	// query values/credentials logged in a caught exception) this
	// project's own curated list was missing entirely until found live.
	// The rest are the same idea under the other common conventional
	// names real deployments actually use.
	{path: "/error_log", title: "Exposed PHP error log", severity: SeverityMedium, desc: "A PHP error log appears to be publicly accessible (PHP's own default error_log filename when log_errors is on with no explicit path configured) -- these commonly disclose file-system paths, stack traces, and sometimes credentials/query values logged from a caught exception.", validate: isPHPErrorLogBody},
	{path: "/error.log", title: "Exposed error log", severity: SeverityMedium, desc: "An error log appears to be publicly accessible, which commonly discloses file-system paths, stack traces, and sometimes sensitive data logged from a caught exception.", validate: isPHPErrorLogBody},
	{path: "/debug.log", title: "Exposed debug log", severity: SeverityMedium, desc: "A debug log appears to be publicly accessible, which commonly discloses internal application state, file-system paths, and sometimes sensitive data.", validate: isPHPErrorLogBody},
	{path: "/access.log", title: "Exposed access log", severity: SeverityLow, desc: "A web server access log appears to be publicly accessible, disclosing visitor IPs, requested URLs (including any secrets accidentally placed in a query string), and User-Agents.", validate: isAccessLogBody},
	{path: "/access_log", title: "Exposed access log", severity: SeverityLow, desc: "A web server access log appears to be publicly accessible, disclosing visitor IPs, requested URLs (including any secrets accidentally placed in a query string), and User-Agents.", validate: isAccessLogBody},
	{path: "/backup.zip", title: "Exposed backup archive", severity: SeverityHigh, desc: "A backup archive appears to be publicly accessible, which may contain source code, configuration, or data.", validate: isZipMagicBody},
	{path: "/backup.sql", title: "Exposed database backup", severity: SeverityHigh, desc: "A SQL backup file appears to be publicly accessible, which may contain sensitive data.", validate: isSQLDumpBody},
	{path: "/phpinfo.php", title: "Exposed phpinfo() page", severity: SeverityMedium, desc: "A phpinfo() page is publicly accessible, disclosing detailed server configuration useful for further attacks.", validate: isPHPInfoBody},
	{path: "/server-status", title: "Exposed Apache server-status", severity: SeverityMedium, desc: "The Apache mod_status page is publicly accessible, potentially disclosing internal request/URL details.", validate: isApacheServerStatusBody},
	{path: "/actuator/env", title: "Exposed Spring Boot Actuator env endpoint", severity: SeverityHigh, desc: "The Spring Boot Actuator /env endpoint is publicly accessible, which can disclose environment variables and secrets.", validate: isActuatorEnvBody},
	{path: "/actuator/health", title: "Exposed Spring Boot Actuator health endpoint", severity: SeverityInfo, desc: "The Actuator health endpoint is exposed. Typically low-sensitivity, but confirms Actuator is reachable -- verify other actuator endpoints are not also exposed."},
	// /metrics (and its Spring Boot Actuator equivalent) is a real,
	// disclosed HackerOne report shape (Basecamp/HEY.com's own
	// gopher.hey.com/metrics leaking internal GC/performance data,
	// publicly reachable with no auth at all): a Prometheus-exposition-
	// format endpoint most metrics libraries (prometheus/client_golang,
	// prom-client, Micrometer's own Prometheus registry, ...) mount at
	// this exact conventional path, commonly left unauthenticated since
	// it's meant for an internal scrape target, not a public one.
	{path: "/metrics", title: "Exposed metrics endpoint", severity: SeverityLow, desc: "A Prometheus-style metrics endpoint is publicly accessible, disclosing internal operational data (GC/performance counters, request rates, internal route names, ...) with no authentication -- useful reconnaissance value for planning further attacks.", validate: isPrometheusMetricsBody},
	{path: "/actuator/metrics", title: "Exposed Spring Boot Actuator metrics endpoint", severity: SeverityLow, desc: "The Spring Boot Actuator /metrics endpoint is publicly accessible, disclosing internal operational data with no authentication.", validate: isActuatorMetricsBody},
	{path: "/swagger.json", title: "Exposed API documentation (Swagger)", severity: SeverityInfo, desc: "API documentation is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	{path: "/swagger-ui.html", title: "Exposed API documentation (Swagger UI)", severity: SeverityInfo, desc: "Swagger UI is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isSwaggerUIHTMLBody},
	{path: "/openapi.json", title: "Exposed API documentation (OpenAPI)", severity: SeverityInfo, desc: "API documentation is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	// The next few are real, common framework conventions for the raw
	// JSON spec (as opposed to the Swagger UI HTML page, which by
	// itself isn't machine-parseable) -- NestJS auto-serves the raw
	// doc at "<mount>-json" next to wherever SwaggerModule.setup() puts
	// the UI (very commonly "/api/docs", hence "/api/docs-json"), while
	// springfox/springdoc-openapi (Spring Boot) use "/v2/api-docs",
	// "/v3/api-docs", or "/api-docs" depending on version.
	{path: "/api/docs-json", title: "Exposed API documentation (NestJS Swagger JSON)", severity: SeverityInfo, desc: "The raw OpenAPI/Swagger JSON document is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	{path: "/api-docs", title: "Exposed API documentation (Spring/springdoc)", severity: SeverityInfo, desc: "The raw OpenAPI/Swagger JSON document is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	{path: "/v2/api-docs", title: "Exposed API documentation (Spring/springfox)", severity: SeverityInfo, desc: "The raw OpenAPI/Swagger JSON document is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	{path: "/v3/api-docs", title: "Exposed API documentation (Spring/springdoc)", severity: SeverityInfo, desc: "The raw OpenAPI/Swagger JSON document is publicly accessible, which is useful recon for an attacker but not itself a vulnerability unless it exposes internal-only endpoints.", validate: isAPIDocJSONBody},
	{path: "/graphql", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	// The rest of these are real, common alternate mount points for a
	// GraphQL endpoint (per HackTricks' own GraphQL discovery path list)
	// -- a bare "/api" is deliberately excluded, since it's far too
	// generic and would false-positive against any ordinary REST API.
	{path: "/graphiql", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint (GraphiQL IDE mount) responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	{path: "/graphql.php", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	{path: "/graphql/console", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint (console mount) responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	{path: "/api/graphql", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	{path: "/graphql/api", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	{path: "/graphql/graphql", title: "Exposed GraphQL endpoint", severity: SeverityInfo, desc: "A GraphQL endpoint responded. Worth manual follow-up for introspection being enabled and for BOLA/authorization issues, which are out of scope for automated detection here.", validate: isGraphQLLikeBody},
	// Dependency manifests: not sensitive the way a credential file is,
	// but they name the exact runtime/library versions in use, which is
	// exactly what an attacker needs to go looking for a matching known
	// CVE (e.g. HackerOne report #988103 / CVE-2020-8265, a Node.js
	// core use-after-free -- detecting that class of bug at all
	// requires first knowing the target's declared Node/dependency
	// versions, which bbtool otherwise has no way to observe). When one
	// of these is found, scan.go additionally parses it and correlates
	// the versions it names through cvematch's NVD lookup. Each has its
	// own lightweight shape check below -- lower stakes than the
	// Medium/High paths above (Info/Low severity already limits the
	// blast radius of a miss), but a false "manifest exists" hit still
	// feeds a real downstream cvematch correlation, so it's worth
	// closing too.
	{path: "/package.json", title: "Exposed dependency manifest (package.json)", severity: SeverityLow, desc: "The Node.js package manifest is publicly accessible, disclosing the exact application/dependency versions and (via \"engines\") the intended Node.js runtime version -- useful recon for matching a known CVE.", validate: isPackageJSONBody},
	{path: "/package-lock.json", title: "Exposed dependency manifest (package-lock.json)", severity: SeverityLow, desc: "The npm lockfile is publicly accessible, disclosing the exact resolved version of every dependency (more precise than package.json's version ranges) -- useful recon for matching a known CVE.", validate: isPackageLockJSONBody},
	{path: "/yarn.lock", title: "Exposed dependency manifest (yarn.lock)", severity: SeverityLow, desc: "The Yarn lockfile is publicly accessible, disclosing the exact resolved version of every dependency.", validate: isYarnLockBody},
	{path: "/composer.json", title: "Exposed dependency manifest (composer.json)", severity: SeverityLow, desc: "The PHP Composer manifest is publicly accessible, disclosing the application's declared PHP package dependencies and version constraints.", validate: isComposerJSONBody},
	{path: "/composer.lock", title: "Exposed dependency manifest (composer.lock)", severity: SeverityLow, desc: "The PHP Composer lockfile is publicly accessible, disclosing the exact resolved version of every PHP dependency.", validate: isComposerLockBody},
	{path: "/Gemfile", title: "Exposed dependency manifest (Gemfile)", severity: SeverityLow, desc: "The Ruby Gemfile is publicly accessible, disclosing the application's declared gem dependencies and version constraints.", validate: isGemfileBody},
	{path: "/Gemfile.lock", title: "Exposed dependency manifest (Gemfile.lock)", severity: SeverityLow, desc: "The Ruby Gemfile.lock is publicly accessible, disclosing the exact resolved version of every gem dependency, plus the Ruby version in use.", validate: isGemfileLockBody},
	{path: "/requirements.txt", title: "Exposed dependency manifest (requirements.txt)", severity: SeverityLow, desc: "The Python requirements file is publicly accessible, disclosing the application's Python package dependencies and version constraints.", validate: isRequirementsTxtBody},
	{path: "/Pipfile.lock", title: "Exposed dependency manifest (Pipfile.lock)", severity: SeverityLow, desc: "The Python Pipfile.lock is publicly accessible, disclosing the exact resolved version of every Python dependency.", validate: isPipfileLockBody},
	{path: "/go.sum", title: "Exposed dependency manifest (go.sum)", severity: SeverityLow, desc: "The Go module checksum file is publicly accessible, disclosing the exact version of every Go module dependency.", validate: isGoSumBody},
	// The following were added 2026-10-23 (a project self-audit fork
	// review): each has real, documented incident precedent and fits
	// this list's existing path+validate shape cleanly.
	{path: "/_ignition/execute-solution", title: "Laravel Ignition execute-solution route reachable (potential CVE-2021-3129 unauthenticated RCE)", severity: SeverityHigh, desc: "Laravel Ignition's /_ignition/execute-solution route is registered and reachable. When the application's debug mode is enabled (APP_DEBUG=true) and the installed facade/ignition or spatie/laravel-ignition version is vulnerable, an unauthenticated POST to this exact route achieves remote code execution (CVE-2021-3129). This finding only confirms the route exists (via Laravel's own \"method not supported for this route\" response to a GET) -- it does not attempt the exploit.", validate: isIgnitionRouteBody},
	{path: "/terraform.tfstate", title: "Exposed Terraform state file", severity: SeverityHigh, desc: "A Terraform state file is publicly accessible -- these routinely contain plaintext cloud credentials, database passwords, and other secrets for every resource Terraform manages, a recurring real-world finding class.", validate: isTerraformStateBody},
	{path: "/.npmrc", title: "Exposed .npmrc file with an auth token", severity: SeverityHigh, desc: "An .npmrc file containing an auth token is publicly accessible -- this can grant publish/read access to private npm packages.", validate: isNpmrcWithTokenBody},
	{path: "/.DS_Store", title: "Exposed .DS_Store file", severity: SeverityLow, desc: "A macOS .DS_Store directory-metadata file is publicly accessible -- these commonly leak the names of other files/directories in the same folder that aren't otherwise linked anywhere, a common real-world directory-enumeration technique.", validate: isDSStoreBody},
	{path: "/.gitlab-ci.yml", title: "Exposed GitLab CI/CD configuration", severity: SeverityMedium, desc: "A .gitlab-ci.yml file is publicly accessible, disclosing the CI/CD pipeline configuration -- a recurring source of hardcoded deploy secrets, internal registry URLs, and infrastructure details in real bug-bounty reports.", validate: isGitlabCIBody},
	{path: "/.travis.yml", title: "Exposed Travis CI configuration", severity: SeverityMedium, desc: "A .travis.yml file is publicly accessible, disclosing the CI pipeline configuration -- a recurring source of hardcoded deploy secrets and infrastructure details.", validate: isTravisCIBody},
	{path: "/Jenkinsfile", title: "Exposed Jenkinsfile", severity: SeverityMedium, desc: "A Jenkinsfile is publicly accessible, disclosing the CI/CD pipeline configuration -- a recurring source of hardcoded deploy secrets, internal hostnames, and infrastructure details.", validate: isJenkinsfileBody},
	{path: "/.circleci/config.yml", title: "Exposed CircleCI configuration", severity: SeverityMedium, desc: "A CircleCI config.yml file is publicly accessible, disclosing the CI/CD pipeline configuration -- a recurring source of hardcoded deploy secrets and infrastructure details.", validate: isCircleCIBody},
}

// isPHPInfoBody confirms a body genuinely looks like real phpinfo()
// output, not just a 200 at a path named phpinfo.php -- a status/soft-404
// baseline survival alone doesn't prove the content is actually phpinfo's
// own output (found live, 2026-09-08: no content check existed here at
// all before this fix).
func isPHPInfoBody(body string) bool {
	return strings.Contains(body, "phpinfo()") || strings.Contains(body, "PHP Version")
}

// isApacheServerStatusBody confirms real Apache mod_status output via its
// own characteristic header text, rather than trusting presence alone.
func isApacheServerStatusBody(body string) bool {
	return strings.Contains(body, "Apache Server Status for") || strings.Contains(body, "Current Time:")
}

// isIgnitionRouteBody confirms Laravel's own "method not supported for
// this route" response actually names the Ignition route (rather than
// trusting an ordinary 404/405 against this path alone, which
// LooksPresentAgainstBaselines' own baseline comparison already guards
// against, but a second, structural confirmation costs nothing here).
func isIgnitionRouteBody(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "_ignition/execute-solution") || strings.Contains(lower, "ignition")
}

// isTerraformStateBody confirms real Terraform state JSON via its own
// top-level keys, rather than trusting presence alone -- a stock
// Terraform state file always has both.
func isTerraformStateBody(body string) bool {
	return strings.Contains(body, `"terraform_version"`) && strings.Contains(body, `"resources"`)
}

// isNpmrcWithTokenBody deliberately requires an actual auth-token-shaped
// line, not just "this looks like an .npmrc file" -- an .npmrc with
// only registry/proxy settings and no token isn't itself a secret leak.
func isNpmrcWithTokenBody(body string) bool {
	return strings.Contains(strings.ToLower(body), "_authtoken")
}

// isDSStoreBody checks for the real .DS_Store format magic string
// ("Bud1") near the start of the file -- the same magic-byte/magic-
// string validation pattern isZipMagicBody uses, applied to a text-safe
// signature here since .DS_Store's own magic bytes aren't a fixed
// 4-byte prefix the way ZIP's are.
func isDSStoreBody(body string) bool {
	head := body
	if len(head) > 32 {
		head = head[:32]
	}
	return strings.Contains(head, "Bud1")
}

// isGitlabCIBody/isTravisCIBody/isJenkinsfileBody/isCircleCIBody each
// check for that CI system's own distinctive structural keys, not a
// bare keyword -- the same "real shape, not prose" discipline every
// other validate function in this file already follows.
func isGitlabCIBody(body string) bool {
	lower := strings.ToLower(body)
	return (strings.Contains(lower, "stages:") || strings.Contains(lower, "stage:")) && strings.Contains(lower, "script:")
}

func isTravisCIBody(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "language:") && (strings.Contains(lower, "script:") || strings.Contains(lower, "install:"))
}

func isJenkinsfileBody(body string) bool {
	return strings.Contains(body, "pipeline") && strings.Contains(body, "stages") && strings.Contains(body, "agent")
}

func isCircleCIBody(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "version:") && strings.Contains(lower, "jobs:")
}

// isZipMagicBody checks the body's own first bytes for the real ZIP
// local-file-header magic number -- the same magic-byte validation
// pattern certfiles.go's classifyCertBody already uses for JKS/DER
// content, applied here since backup.zip previously had no content
// check at all despite being High severity.
func isZipMagicBody(body string) bool {
	b := []byte(body)
	return len(b) >= 4 && b[0] == 0x50 && b[1] == 0x4B && b[2] == 0x03 && b[3] == 0x04
}

// dotEnvAssignmentRe matches a plain KEY=VALUE line in the shape every
// .env file actually uses -- a structural check, distinct from
// httpcheck.ClassifySensitiveContent's much narrower "does this contain
// one of a specific list of sensitive variable names with a non-
// placeholder value" check. This exists to gate the "Exposed .env file"
// finding itself on SOMETHING looking like a real .env file at all
// (rather than presence alone), even for a real .env whose variable
// names ClassifySensitiveContent doesn't specifically track.
var dotEnvAssignmentRe = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*=`)

func isDotEnvBody(body string) bool {
	// A real .env is plain-text KEY=VALUE lines -- never an HTML/JS/XML
	// document. A catch-all landing page / SPA shell / error page commonly
	// carries a minified-JS or inline line that starts "word=" and matched
	// the bare assignment regex on its own, filing a bogus "Exposed .env
	// file" HIGH (confirmed live 2026-11-17, amazon.fr: a www.amazon.fr
	// homepage reached via a /.env -> homepage redirect passed this check).
	// Reject anything that looks like markup, and require at least two
	// assignment lines -- a real .env always has several, while a lone
	// stray "x=" inside prose/markup does not make a config file.
	lower := strings.ToLower(body)
	for _, m := range []string{"<!doctype", "<html", "<head", "<body", "<script", "<div", "<?xml"} {
		if strings.Contains(lower, m) {
			return false
		}
	}
	return len(dotEnvAssignmentRe.FindAllString(body, 2)) >= 2
}

// gitHeadRe matches .git/HEAD's own tiny, fixed content shape: either a
// symbolic ref line or a detached 40-char hex commit SHA, never
// arbitrary page content that happened to survive the soft-404 baseline.
var gitHeadRe = regexp.MustCompile(`(?m)^(?:ref:\s*refs/|[0-9a-f]{40}\s*$)`)

func isGitHEADBody(body string) bool {
	return gitHeadRe.MatchString(body)
}

// isGitConfigBody confirms genuine git config INI shape via its own
// required [core] section header, rather than trusting any 200 at this
// conventional path.
func isGitConfigBody(body string) bool {
	return strings.Contains(body, "[core]")
}

// htpasswdLineRe matches htpasswd's own fixed "user:hash" line shape
// (the same hash-prefix set httpcheck's own htpasswd content check
// uses), gating the finding on the file actually looking like htpasswd
// rather than presence alone.
var htpasswdLineRe = regexp.MustCompile(`(?m)^[^:\s]+:(?:\$(?:apr1|2a|2b|2y)\$|\{SHA\})`)

func isHtpasswdBody(body string) bool {
	return htpasswdLineRe.MatchString(body)
}

// htaccessDirectiveRe matches a real Apache config directive, anchored
// at line start -- .htaccess/web.config/the 3 log-file paths below had
// no validate func at all (found live, 2026-09-23 audit: relying purely
// on the soft-404 baseline + cross-path dedup, which a catch-all/SPA
// page that renders genuinely distinct content per path could still
// pass). Not every one of these has a strong structural signature the
// way a JSON manifest or PEM file does, but a real .htaccess always has
// at least one of these directives -- ordinary page content never does.
var htaccessDirectiveRe = regexp.MustCompile(`(?im)^\s*(?:RewriteEngine|RewriteRule|RewriteCond|RewriteBase|AuthType|AuthName|AuthUserFile|AuthGroupFile|Require\s+(?:valid-user|all|user)|Order\s+(?:allow|deny)|Deny\s+from|Allow\s+from|Options\s+[+-]?Indexes|<Files|<FilesMatch|<Directory|ErrorDocument|DirectoryIndex)\b`)

func isHtaccessBody(body string) bool {
	return htaccessDirectiveRe.MatchString(body)
}

// webConfigRe matches web.config's own required XML root element and
// at least one of its common child sections -- an IIS-specific shape
// ordinary page content never has.
var webConfigRe = regexp.MustCompile(`(?is)<configuration[\s>].*?(?:<system\.web|<system\.webServer|<connectionStrings|<appSettings)`)

func isWebConfigBody(body string) bool {
	return webConfigRe.MatchString(body)
}

// phpErrorLogLineRe matches PHP's own error_log line shape: a bracketed
// date/time (its default log_errors format) followed by one of PHP's
// fixed error-level labels -- covers error_log/error.log/debug.log,
// which all commonly hold PHP's own error output regardless of which
// of the three filenames a given site's config happens to use.
var phpErrorLogLineRe = regexp.MustCompile(`(?m)^\[\d{1,2}-\w{3}-\d{4}[^\]]*\]\s+PHP\s+(?:Fatal error|Warning|Notice|Deprecated|Parse error)`)

func isPHPErrorLogBody(body string) bool {
	return phpErrorLogLineRe.MatchString(body)
}

// accessLogLineRe matches the Common/Combined Log Format every real
// Apache/Nginx access log uses -- an IP, an identity/user field, a
// bracketed timestamp, and a quoted HTTP request line. Ordinary page
// content essentially never has this exact shape.
var accessLogLineRe = regexp.MustCompile(`(?m)^\S+ \S+ \S+ \[[^\]]+\] "(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE) `)

func isAccessLogBody(body string) bool {
	return accessLogLineRe.MatchString(body)
}

// isAWSCredentialsFileBody confirms the response at least has the AWS
// credentials file's own required section/key-name shape -- a
// structural check, distinct from httpcheck.ClassifySensitiveContent's
// stricter check that the VALUE is a real AWS-format key ID (a
// template file with a placeholder value still genuinely IS an AWS
// credentials file, just not itself proof of a real leaked key).
func isAWSCredentialsFileBody(body string) bool {
	lower := strings.ToLower(body)
	return strings.Contains(lower, "[default]") && strings.Contains(lower, "aws_access_key_id")
}

// isSQLDumpBody confirms the body contains real SQL DDL/DML syntax
// rather than trusting presence alone at this conventional backup
// filename.
func isSQLDumpBody(body string) bool {
	upper := strings.ToUpper(body)
	return strings.Contains(upper, "CREATE TABLE") || strings.Contains(upper, "INSERT INTO")
}

// isActuatorEnvBody confirms the response is genuinely Spring Boot
// Actuator's /env JSON shape via its own characteristic top-level field,
// not just any 200 JSON response at this path.
func isActuatorEnvBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"propertySources"`)
}

// isPrometheusMetricsBody confirms the response is genuinely Prometheus
// exposition-format text via its own characteristic "# HELP"/"# TYPE"
// comment lines -- rather than trusting any 200 response at this
// generic, commonly-reused path name, which an ordinary app could
// easily also serve unrelated content at.
func isPrometheusMetricsBody(body string) bool {
	return strings.Contains(body, "# HELP ") && strings.Contains(body, "# TYPE ")
}

// isActuatorMetricsBody confirms genuine Spring Boot Actuator /metrics
// JSON shape via its own required top-level field, the same standard
// isActuatorEnvBody already holds itself to for the sibling endpoint.
func isActuatorMetricsBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"names"`) || strings.Contains(body, `"availableTags"`)
}

// isSwaggerUIHTMLBody confirms the page is genuinely the Swagger UI
// bundle (an HTML/JS page, not JSON) via its own distinctive marker.
func isSwaggerUIHTMLBody(body string) bool {
	return strings.Contains(strings.ToLower(body), "swagger-ui")
}

// isAPIDocJSONBody confirms a body is a real, parseable OpenAPI/Swagger
// JSON document via one of its own required top-level keys, rather than
// trusting any JSON (or non-JSON) 200 response at these conventional
// paths.
func isAPIDocJSONBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"swagger"`) || strings.Contains(body, `"openapi"`) || strings.Contains(body, `"paths"`)
}

// isGraphQLLikeBody confirms the response looks like a real GraphQL
// engine reply (a JSON body with "data" or "errors" at the top level --
// the two keys the GraphQL spec requires a well-formed response to use)
// or a GraphiQL IDE page, rather than trusting presence at a
// conventionally-named path alone.
func isGraphQLLikeBody(body string) bool {
	if json.Valid([]byte(body)) && (strings.Contains(body, `"data"`) || strings.Contains(body, `"errors"`)) {
		return true
	}
	return strings.Contains(strings.ToLower(body), "graphiql")
}

// isPackageJSONBody / isPackageLockJSONBody / isComposerJSONBody /
// isComposerLockBody / isPipfileLockBody confirm a JSON manifest's own
// characteristic top-level key, rather than trusting any JSON response
// at these conventional filenames.
func isPackageJSONBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"name"`) || strings.Contains(body, `"dependencies"`) || strings.Contains(body, `"devDependencies"`)
}

func isPackageLockJSONBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"lockfileVersion"`) || strings.Contains(body, `"packages"`)
}

func isComposerJSONBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"require"`) || strings.Contains(body, `"autoload"`)
}

// LaravelFrameworkVersion extracts the exact resolved laravel/framework
// version from an exposed Composer lockfile -- the only remote source
// that reveals a Laravel application's precise version (Laravel exposes
// it nowhere else: not in headers, not on the welcome page, not in any
// cookie). Returns "" unless fileURL is a composer.lock whose JSON names
// the laravel/framework package. A composer.json carries only a version
// CONSTRAINT ("^11.0"), never an exact version, so it is deliberately
// not used here -- showing an approximate constraint as an exact version
// would be misleading.
func LaravelFrameworkVersion(fileURL, body string) string {
	if !strings.HasSuffix(strings.ToLower(fileURL), "/composer.lock") {
		return ""
	}
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
	}
	if err := json.Unmarshal([]byte(body), &lock); err != nil {
		return ""
	}
	for _, p := range lock.Packages {
		if strings.EqualFold(strings.TrimSpace(p.Name), "laravel/framework") {
			return strings.TrimPrefix(strings.TrimSpace(p.Version), "v")
		}
	}
	return ""
}

func isComposerLockBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"content-hash"`) || strings.Contains(body, `"packages"`)
}

func isPipfileLockBody(body string) bool {
	if !json.Valid([]byte(body)) {
		return false
	}
	return strings.Contains(body, `"_meta"`) || strings.Contains(body, `"pipfile-spec"`)
}

// isYarnLockBody / isGemfileBody / isGemfileLockBody / isRequirementsTxtBody
// / isGoSumBody confirm a non-JSON manifest's own characteristic line
// shape, since these formats have no generic "is this valid X" parser
// readily at hand the way JSON does.
func isYarnLockBody(body string) bool {
	return strings.Contains(body, "yarn lockfile") || strings.Contains(body, "resolved \"")
}

func isGemfileBody(body string) bool {
	return strings.Contains(body, "source \"https://rubygems.org\"") || strings.Contains(body, "gem \"")
}

func isGemfileLockBody(body string) bool {
	return strings.Contains(body, "GEM\n") && strings.Contains(body, "remote:")
}

var pipFreezeLineRe = regexp.MustCompile(`(?m)^[A-Za-z0-9_.\-]+==\d`)

func isRequirementsTxtBody(body string) bool {
	return pipFreezeLineRe.MatchString(body)
}

var goSumLineRe = regexp.MustCompile(`(?m)\S+\s+v\d+\.\d+\.\d+.*\sh1:`)

func isGoSumBody(body string) bool {
	return goSumLineRe.MatchString(body)
}

// SensitivePathCount returns how many curated paths CheckSensitivePaths
// checks per host, for callers that want to report progress/scope.
func SensitivePathCount() int {
	return len(curatedPaths)
}

// pathCheckResult is one curated path's raw HTTP outcome, kept around
// long enough to compare against every other path checked on the same
// host before deciding which (if any) look genuine.
type pathCheckResult struct {
	spec   sensitivePath
	status int
	length int
	body   string
	rawReq string
}

// CheckSensitivePaths probes a curated list of common sensitive paths
// under baseURL (scheme://host, no trailing slash) and returns findings
// for paths that appear to genuinely exist. Two independent
// false-positive filters are applied: a soft-404 check against a random
// nonexistent path (catches apps that return 200 for everything), and a
// cross-path check that drops any result sharing its exact
// status+length+body signature with another curated path on the same
// host (catches WAF/CDN rules that return one identical block page for
// every dotfile-looking or "suspicious" path, regardless of whether the
// underlying file exists -- a real, commonly-seen false positive: two
// genuinely different files essentially never produce byte-identical
// responses, but a shared block page always does).
//
// onCheck, if non-nil, is called before each path is requested so callers
// can surface live per-path progress.
func CheckSensitivePaths(ctx context.Context, client *http.Client, baseURL string, onCheck func(path string)) []Finding {
	baseline := httpcheck.FetchBaseline(ctx, client, baseURL)
	// extBaselines caches one extra baseline PER DISTINCT FILE
	// EXTENSION among curatedPaths (fetched once, reused by every
	// curated path sharing that extension) -- found live: some targets
	// serve a completely different generic "not found" page for a
	// .json/.html/.txt-shaped path than for baseline's own extensionless
	// one (a static-asset middleware's own catch-all vs. an SPA's
	// client-side-routing shell fallback), which baseline alone can't
	// catch. See httpcheck.LooksPresentAgainstBaselines' doc comment.
	extBaselines := map[string]httpcheck.Baseline{}

	results := make([]pathCheckResult, 0, len(curatedPaths))
	for _, sp := range curatedPaths {
		select {
		case <-ctx.Done():
			return findingsFromResults(results, baseURL, nil)
		default:
		}

		if onCheck != nil {
			onCheck(sp.path)
		}
		requestedURL := baseURL + sp.path
		res := httpcheck.FetchPathDetailed(ctx, client, requestedURL)
		status, length, body, rawReq := res.Status, res.Length, res.Body, res.RawReq

		baselines := []httpcheck.Baseline{baseline}
		if ext := path.Ext(sp.path); ext != "" {
			extBaseline, cached := extBaselines[ext]
			if !cached {
				if fetched, ok := httpcheck.FetchExtensionBaseline(ctx, client, baseURL, sp.path); ok {
					extBaseline = fetched
					extBaselines[ext] = fetched
					cached = true
				}
			}
			if cached {
				baselines = append(baselines, extBaseline)
			}
		}

		// A curated sensitive path that got silently redirected to a
		// different host/path entirely is NOT served at the requested path
		// -- the server bounced the request to a catch-all landing page, and
		// following that redirect to its final 200 is exactly what filed two
		// bogus HIGH "Exposed .env file" findings (plus ten .env.example and
		// the actuator hits) in a live amazon.fr scan: every subdomain 301'd
		// /.env (and every other path) to www.amazon.fr/<section>. See
		// httpcheck.RedirectedAway. The PathIsLoginShaped carve-out keeps a
		// login-shaped curated path whose redirect-to-login is itself the
		// interesting result (the older login-wall-only check it subsumes).
		if status != 0 &&
			!(httpcheck.RedirectedAway(requestedURL, res.FinalURL) && !httpcheck.PathIsLoginShaped(requestedURL)) &&
			httpcheck.LooksPresentAgainstBaselines(status, length, body, baselines...) {
			if sp.validate == nil || sp.validate(body) {
				results = append(results, pathCheckResult{
					spec: sp, status: status, length: length, body: body, rawReq: rawReq,
				})
			}
		}

		// Be a polite scanner: small stagger between requests to the same host.
		time.Sleep(150 * time.Millisecond)
	}

	lengths := make([]int, len(results))
	bodies := make([]string, len(results))
	for i, r := range results {
		lengths[i] = r.length
		bodies[i] = r.body
	}
	return findingsFromResults(results, baseURL, httpcheck.GroupSimilarCounts(lengths, bodies))
}

func findingsFromResults(results []pathCheckResult, baseURL string, sharedCounts []int) []Finding {
	var out []Finding
	for i, r := range results {
		if sharedCounts != nil && sharedCounts[i] >= 2 {
			// Two or more different curated paths returned a closely-
			// resembling response -- almost certainly a shared WAF/error/
			// block/login-wall page template, not evidence that either
			// file actually exists.
			continue
		}
		evidence := fmt.Sprintf("HTTP %d %s", r.status, http.StatusText(r.status))
		severity := r.spec.severity
		exploited := false
		// A path merely returning 200 is "reachable" -- inspecting the
		// actual body for a real, confirmed secret shape (not a bare
		// keyword) turns this into a genuinely verified exploited
		// finding instead of one that only guesses from status/length.
		if match, ok := httpcheck.ClassifySensitiveContent(r.body); ok {
			if match.Unconfirmed {
				// See SensitiveContentMatch.Unconfirmed's own doc comment --
				// an ID-only fragment, not a confirmed exploit.
				severity = SeverityMedium
				evidence = fmt.Sprintf("HTTP %d %s -- possible %s in response body (unconfirmed): %q", r.status, http.StatusText(r.status), match.Kind, match.Snippet)
			} else {
				exploited = true
				severity = SeverityHigh
				evidence = fmt.Sprintf("HTTP %d %s -- confirmed %s in response body: %q", r.status, http.StatusText(r.status), match.Kind, match.Snippet)
			}
		}
		out = append(out, Finding{
			Title:       r.spec.title,
			Severity:    severity,
			Description: r.spec.desc,
			Evidence:    evidence,
			URL:         baseURL + r.spec.path, RawRequest: r.rawReq, Exploited: exploited,
		})
	}
	return out
}
