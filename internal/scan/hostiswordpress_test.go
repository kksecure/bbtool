package scan

import (
	"testing"

	"bbtool/internal/modules/probe"
)

// TestHostIsWordPress_TechSignalAloneIsEnough locks in a real, live-
// caught bug: probe.go's res.WordPress only regex-matches wp-content/
// wp-includes/a generator meta tag against the first 64KB of the
// homepage body, which mygreenlab.org and act.mygreenlab.org both
// slipped past even though webanalyze's real Wappalyzer-database scan
// (merged into tech) correctly tagged them "WordPress" -- wpscan
// silently skipped both hosts as a result. hostIsWordPress must treat
// either signal as sufficient.
func TestHostIsWordPress_TechSignalAloneIsEnough(t *testing.T) {
	res := probe.Result{WordPress: false}
	tech := []string{"PHP", "MySQL", "WordPress", "Amazon CloudFront"}
	if !hostIsWordPress(res, tech) {
		t.Error("expected hostIsWordPress to be true when tech contains \"WordPress\" even though res.WordPress is false")
	}
}

func TestHostIsWordPress_BodyRegexSignalAloneIsEnough(t *testing.T) {
	res := probe.Result{WordPress: true}
	if !hostIsWordPress(res, nil) {
		t.Error("expected hostIsWordPress to be true when res.WordPress is true even with no tech list (e.g. a resumed scan's reconstructed probe.Result)")
	}
}

func TestHostIsWordPress_NeitherSignalPresent(t *testing.T) {
	res := probe.Result{WordPress: false}
	tech := []string{"PHP", "nginx", "React"}
	if hostIsWordPress(res, tech) {
		t.Error("expected hostIsWordPress to be false when neither res.WordPress nor tech mentions WordPress")
	}
}
