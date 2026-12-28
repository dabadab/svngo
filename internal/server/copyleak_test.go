package server

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"svngo/internal/svn"
)

// A diff of a copied file or directory is computed against the copy source.
// Users who cannot read the source must not see its content or path.
func TestDiffHidesUnreadableCopySource(t *testing.T) {
	requireSVN(t)
	cfg := testConfig(t, t.TempDir())
	e := startEnv(t, cfg)
	admin := e.client()
	admin.login("admin", "Admin-Pass-1")
	admin.get("/admin/")
	admin.postOK("/admin/users", url.Values{"username": {"bob"}, "password": {"Bob-Pass-123"}, "password2": {"Bob-Pass-123"}})
	admin.postOK("/admin/repos", url.Values{"name": {"proj"}})
	admin.postOK("/admin/repos/proj/perms", url.Values{"path": {"/pub"}, "subject": {"user:bob"}, "access": {"r"}})

	repo := svn.FileURL(filepath.Join(cfg.ReposDir, "proj"), "/", -1)
	wd := t.TempDir()
	wc := filepath.Join(wd, "wc")
	write := func(name, content string) {
		t.Helper()
		p := filepath.Join(wc, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	commit := func(msg string) {
		t.Helper()
		run(t, wd, "svn", "commit", "-q", "-m", msg, wc)
		run(t, wd, "svn", "update", "-q", wc)
	}
	run(t, wd, "svn", "checkout", "-q", repo, wc)
	write("secret/file.txt", "a\nFILE-SECRET\n")
	write("secret/dir/mod.txt", "a\nDIR-SECRET\n")
	write("secret/dir/gone.txt", "GONE-SECRET\n")
	write("pub/plain.txt", "one\n")
	run(t, wd, "svn", "add", "-q", filepath.Join(wc, "secret"), filepath.Join(wc, "pub"))
	commit("base")

	run(t, wd, "svn", "copy", "-q", filepath.Join(wc, "secret/file.txt"), filepath.Join(wc, "pub/file.txt"))
	run(t, wd, "svn", "copy", "-q", filepath.Join(wc, "secret/dir"), filepath.Join(wc, "pub/dir"))
	write("pub/file.txt", "a\nredacted\n")
	write("pub/dir/mod.txt", "a\nredacted\n")
	run(t, wd, "svn", "delete", "-q", filepath.Join(wc, "pub/dir/gone.txt"))
	run(t, wd, "svn", "propset", "-q", "note", "x", filepath.Join(wc, "pub/dir"))
	write("pub/plain.txt", "one\nPLAIN-CHANGE\n")
	commit("publish COMMIT-MESSAGE")

	// a copy inside /pub keeps its full diff
	run(t, wd, "svn", "copy", "-q", filepath.Join(wc, "pub/plain.txt"), filepath.Join(wc, "pub/plain2.txt"))
	write("pub/plain2.txt", "one\nREADABLE-COPY\n")
	commit("readable")

	bob := e.client()
	bob.login("bob", "Bob-Pass-123")
	for _, p := range []string{"/admin/repos/proj/diff/2", "/admin/repos/proj/commits/2", "/admin/repos/proj/commits", "/admin/repos/proj"} {
		st, body := bob.get(p)
		if st != 200 {
			t.Fatalf("%s: status %d", p, st)
		}
		for _, s := range []string{"FILE-SECRET", "DIR-SECRET", "GONE-SECRET", "secret/", "COMMIT-MESSAGE"} {
			if strings.Contains(body, s) {
				t.Errorf("%s shows %q to a user without access to the copy source", p, s)
			}
		}
		if strings.HasSuffix(p, "/2") && (!strings.Contains(body, "PLAIN-CHANGE") || !strings.Contains(body, "pub/dir/mod.txt")) {
			t.Errorf("%s: readable changes are missing", p)
		}
	}
	if _, body := bob.get("/admin/repos/proj/diff/3"); !strings.Contains(body, "READABLE-COPY") || !strings.Contains(body, "Copied: pub/plain2.txt (from rev 2, pub/plain.txt)") {
		t.Errorf("diff of a copy with a readable source is incomplete:\n%s", body)
	}
	if _, body := admin.get("/admin/repos/proj/diff/2"); !strings.Contains(body, "FILE-SECRET") || !strings.Contains(body, "DIR-SECRET") {
		t.Error("the administrator's diff must stay complete")
	}
}
