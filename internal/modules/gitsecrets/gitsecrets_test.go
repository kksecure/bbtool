package gitsecrets

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// buildFixtureRepo creates a real, throwaway git repository: commit 1
// adds a file containing an obviously-fake-but-classifiable AWS secret,
// commit 2 deletes that file entirely. This is the exact real-world
// scenario gitsecrets exists for -- the secret is gone from the
// current working tree (a plain "fetch current files" check sees
// nothing) but still fully recoverable from history. If gc is true,
// `git gc` + `git update-server-info` are run afterward so the repo's
// objects end up in a packfile with a dumb-http-servable listing
// (objects/info/packs), exercising the fast path; if false, objects
// are left as loose files, exercising the BFS fallback.
func buildFixtureRepo(t *testing.T, gc bool) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}

	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "test")

	secretPath := filepath.Join(dir, "config.env")
	if err := os.WriteFile(secretPath, []byte("AWS_SECRET_ACCESS_KEY=AKIAABCDEFGHIJKLMNOP\n"), 0o644); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	run("add", "config.env")
	run("commit", "-m", "add config with secret")

	if err := os.Remove(secretPath); err != nil {
		t.Fatalf("remove secret file: %v", err)
	}
	run("add", "-A")
	run("commit", "-m", "remove config (secret still lives in history)")

	if gc {
		run("gc", "--aggressive")
		run("update-server-info")
	}

	return filepath.Join(dir, ".git")
}

// buildCleanFixtureRepo is buildFixtureRepo's negative-case sibling: a
// repo with a normal commit and no secret anywhere in its history.
func buildCleanFixtureRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=test", "GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test", "GIT_COMMITTER_EMAIL=test@example.com",
		)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "test@example.com")
	run("config", "user.name", "test")
	if err := os.WriteFile(filepath.Join(dir, "readme.md"), []byte("nothing secret here\n"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	run("add", "readme.md")
	run("commit", "-m", "initial commit")
	return filepath.Join(dir, ".git")
}

// serveGitDir starts an httptest server exposing gitDir at "/.git/...",
// simulating a misconfigured web server that accidentally serves a
// repository's .git directory as static files -- exactly the real-
// world vulnerability this package exists for.
func serveGitDir(t *testing.T, gitDir string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("/.git/", http.StripPrefix("/.git/", http.FileServer(http.Dir(gitDir))))
	return httptest.NewServer(mux)
}

func titles(findings []Finding) []string {
	out := make([]string, len(findings))
	for i, f := range findings {
		out[i] = f.Title
	}
	return out
}

func containsSubstr(list []string, substr string) bool {
	for _, s := range list {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

func TestScan_FindsDeletedSecretInHistory_LooseObjects(t *testing.T) {
	gitDir := buildFixtureRepo(t, false)
	srv := serveGitDir(t, gitDir)
	defer srv.Close()

	var progress []string
	findings := Scan(context.Background(), srv.Client(), srv.URL, func(msg string) { progress = append(progress, msg) })

	if len(findings) == 0 {
		t.Fatalf("expected at least one finding recovering the deleted secret, got none. progress: %v", progress)
	}
	if !containsSubstr(titles(findings), "Secret recovered from git history") {
		t.Errorf("expected a 'Secret recovered from git history' finding, got %v", titles(findings))
	}
	found := false
	for _, f := range findings {
		if strings.Contains(f.Evidence, "AKIAABCDEFGHIJKLMNOP") || strings.Contains(f.Description, "AWS") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected the finding to reference the actual recovered AWS secret, got findings: %+v", findings)
	}
}

func TestScan_FindsDeletedSecretInHistory_Packfile(t *testing.T) {
	gitDir := buildFixtureRepo(t, true)
	srv := serveGitDir(t, gitDir)
	defer srv.Close()

	// Sanity-check the fixture actually produced a dumb-http-servable
	// pack listing -- if this is empty the test would silently fall
	// back to the loose-object path and not actually exercise the
	// packfile code at all.
	packsResp, err := srv.Client().Get(srv.URL + "/.git/objects/info/packs")
	if err != nil || packsResp.StatusCode != http.StatusOK {
		t.Fatalf("fixture setup problem: objects/info/packs not servable (err=%v, status=%v) -- git gc/update-server-info didn't produce it", err, packsResp)
	}

	var progress []string
	findings := Scan(context.Background(), srv.Client(), srv.URL, func(msg string) { progress = append(progress, msg) })

	if !containsSubstr(progress, "packfile") {
		t.Errorf("expected progress messages to mention the packfile path, got %v", progress)
	}
	if len(findings) == 0 {
		t.Fatalf("expected at least one finding recovering the deleted secret via the packfile path, got none. progress: %v", progress)
	}
	if !containsSubstr(titles(findings), "Secret recovered from git history") {
		t.Errorf("expected a 'Secret recovered from git history' finding, got %v", titles(findings))
	}
}

func TestScan_NoFindingsForCleanRepo(t *testing.T) {
	gitDir := buildCleanFixtureRepo(t)
	srv := serveGitDir(t, gitDir)
	defer srv.Close()

	findings := Scan(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) != 0 {
		t.Errorf("expected no findings for a repo with no secrets anywhere in history, got %v", titles(findings))
	}
}

func TestScan_DescriptionStatesBoundedRecovery(t *testing.T) {
	gitDir := buildFixtureRepo(t, false)
	srv := serveGitDir(t, gitDir)
	defer srv.Close()

	findings := Scan(context.Background(), srv.Client(), srv.URL, nil)
	if len(findings) == 0 {
		t.Fatal("expected at least one finding to check its description wording")
	}
	if !strings.Contains(findings[0].Description, "bounded") && !strings.Contains(findings[0].Description, "best-effort") {
		t.Errorf("expected the finding's description to honestly state this is a bounded/best-effort recovery, got: %s", findings[0].Description)
	}
}
