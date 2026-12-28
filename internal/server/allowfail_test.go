package server

import (
	"context"
	"testing"

	"svngo/internal/store"
)

// An unreadable settings table must never turn into "no restriction".
func TestAllowListFailsClosed(t *testing.T) {
	requireSVN(t)
	ctx := context.Background()
	const inside, outside = "10.1.2.3", "203.0.113.5"

	e := startEnv(t, testConfig(t, t.TempDir()))
	if !ipAllowed(e.app.adminAllowList(ctx), outside) {
		t.Fatal("no list stored: every address must be allowed")
	}
	for _, k := range []string{settingAdminAllow, settingSvnAllow} {
		if err := store.SetSetting(ctx, e.app.db, k, "10.0.0.0/8"); err != nil {
			t.Fatal(err)
		}
	}
	e.app.adminAllowList(ctx) // cache the admin list; the SVN list was never read
	if _, err := e.app.db.Exec("ALTER TABLE settings RENAME TO settings_x"); err != nil {
		t.Fatal(err)
	}
	if l := e.app.adminAllowList(ctx); ipAllowed(l, outside) || !ipAllowed(l, inside) {
		t.Errorf("admin list with unreadable settings: %q, want the last known list", l.String())
	}
	if l := e.app.svnAllowList(ctx); ipAllowed(l, outside) || ipAllowed(l, inside) || !ipAllowed(l, "127.0.0.1") {
		t.Errorf("SVN list with unreadable settings: %q, want loopback only", l.String())
	}
	if _, err := e.app.db.Exec("ALTER TABLE settings_x RENAME TO settings"); err != nil {
		t.Fatal(err)
	}
	if l := e.app.svnAllowList(ctx); !ipAllowed(l, inside) || ipAllowed(l, outside) {
		t.Errorf("SVN list after recovery: %q", l.String())
	}
}
