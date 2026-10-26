package authcrawl

import (
	"context"
	"testing"

	"github.com/go-rod/rod/lib/proto"
)

// TestAutoDismissFileChoosers_EnablesInterceptionWithoutError is a
// cheap smoke test: calling autoDismissFileChoosers's underlying CDP
// command on a real page must not error out (Page.setInterceptFileChooserDialog
// must actually exist and be callable on this project's own pinned
// go-rod/Chrome version). This does NOT reproduce a real file-chooser
// hang -- a direct attempt to do so (a decorative button whose onclick
// re-clicks a file input) completed instantly in this project's own
// headless Chrome build whether or not interception was enabled, so
// autoDismissFileChoosers is precautionary insurance per CDP's own
// documented design, not a fix confirmed against a live-reproduced hang
// -- see its own doc comment in login.go for what WAS confirmed instead
// (uploadtest/jsupload.go's boundedContext, which has its own real,
// live-reproduced regression test).
func TestAutoDismissFileChoosers_EnablesInterceptionWithoutError(t *testing.T) {
	if testBrowser == nil {
		t.Skip("no browser available")
	}
	page, release, err := testBrowser.openPage(context.Background())
	if err != nil {
		t.Fatalf("openPage: %v", err)
	}
	defer release()

	if err := (proto.PageSetInterceptFileChooserDialog{Enabled: true}).Call(page); err != nil {
		t.Errorf("expected Page.setInterceptFileChooserDialog to succeed, got: %v", err)
	}
}
