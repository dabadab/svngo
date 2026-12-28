package server

import (
	"context"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"svngo/internal/apache"
)

// The map Apache uses to decide which folders it serves follows the database.
func TestRepoMapFollowsRegistrations(t *testing.T) {
	requireSVN(t)
	cfg := testConfig(t, t.TempDir())
	e := startEnv(t, cfg)
	want := func(repos ...string) {
		t.Helper()
		b, err := os.ReadFile(apache.RepoMapFile(cfg.RunDir))
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if !strings.HasPrefix(l, "#") {
				got = append(got, strings.TrimSuffix(l, " 1"))
			}
		}
		if strings.Join(got, " ") != strings.Join(repos, " ") {
			t.Fatalf("map lists %v, want %v", got, repos)
		}
	}
	want()
	admin := e.client()
	admin.login("admin", "Admin-Pass-1")
	admin.get("/admin/")
	admin.postOK("/admin/system/locations", url.Values{"name": {"android"}})
	admin.postOK("/admin/repos", url.Values{"name": {"app"}})
	want("svn/app")

	// a folder with the name of a registered repository stays unregistered
	run(t, "", cfg.SvnAdmin, "create", filepath.Join(cfg.ReposDir, "android", "app"))
	admin.postOK("/admin/system/scan", nil)
	want("svn/app")

	admin.postOK("/admin/repos/app/rename", url.Values{"new_name": {"app2"}, "location": {"android"}})
	want("android/app2")
	errStop := errors.New("stop")
	if err := e.app.mutate(context.Background(), "t", "", "", func(tx *sql.Tx) error {
		tx.Exec("DELETE FROM repos")
		return errStop
	}); !errors.Is(err, errStop) {
		t.Fatal(err)
	}
	want("android/app2")
	admin.postOK("/admin/repos/app2/delete", url.Values{"confirm": {"app2"}})
	want()
}
