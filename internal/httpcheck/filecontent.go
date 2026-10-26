package httpcheck

import "regexp"

// linuxPasswdRootLineRe/linuxPasswdOtherEntryRe are checked TOGETHER by
// LooksLikeLinuxPasswdFile below -- a real /etc/passwd always has the
// root entry AND several other standard low-UID system account lines,
// but the root line alone is weaker: a security tutorial/blog post
// explaining "this is what a passwd entry looks like" plausibly quotes
// just that one line as example text. Exported so every module that
// proves a real file read (LFI, XXE, SSRF-to-file, upload-triggered
// XXE) via this exact file's content shares one copy instead of
// hand-maintaining its own -- found live (2026-09-23 audit): 4 separate
// packages (lfirce, ssrf, uploadtest, xxe) each duplicated the same
// weaker, single-marker version of this check.
//
// Deliberately NOT anchored to the start of a response line (no `(?m)^`
// on the root line): a real leaked /etc/passwd is almost always
// embedded WITHIN a wrapper (an HTML page, a JSON field, an XML
// <result> tag), not served as the entire raw response body, so the
// root line itself is rarely first on its own response-body line.
// linuxPasswdOtherEntryRe still requires a real preceding newline
// though, which the file's OWN internal line break (preserved even
// inside a wrapper) always provides for genuine content -- a doc/blog
// post quoting a lone root line, with no second real account entry
// following it on its own line, still won't match.
var linuxPasswdRootLineRe = regexp.MustCompile(`root:[^:\n]*:0:0:`)
var linuxPasswdOtherEntryRe = regexp.MustCompile(`\n(?:daemon|bin|sys|sync|games|man|nobody):[^:\n]*:\d+:\d+:`)

// LooksLikeLinuxPasswdFile reports whether body contains real
// /etc/passwd content -- see linuxPasswdRootLineRe's own doc comment
// for why both markers are required together.
func LooksLikeLinuxPasswdFile(body string) bool {
	return linuxPasswdRootLineRe.MatchString(body) && linuxPasswdOtherEntryRe.MatchString(body)
}
