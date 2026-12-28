package store

import (
	"context"
	"path/filepath"
	"testing"
)

// Entries users can create themselves must not push out administrative ones.
func TestAuditQuotas(t *testing.T) {
	ctx := context.Background()
	db, err := Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count := func(where string) (n int) {
		t.Helper()
		if err := db.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit WHERE "+where).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	fill := func(n int, actor, action, detail string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM c WHERE i<?)
			INSERT INTO audit(at, actor, action, detail) SELECT 0, ?, ?, ? FROM c`, n, actor, action, detail); err != nil {
			t.Fatal(err)
		}
		if err := Audit(ctx, db, actor, action, detail); err != nil {
			t.Fatal(err)
		}
	}
	if err := Audit(ctx, db, "admin", "admin.create", "mallory"); err != nil {
		t.Fatal(err)
	}
	fill(25000, "bob", "login.user", "10.0.0.1")
	fill(25000, "bob", "user.passwd", "bob")
	fill(25000, "system", "svn.block", "10.0.0.1 (20 failures)")
	if count("action='admin.create'") != 1 {
		t.Error("routine entries pushed out an administrative one")
	}
	if n := count(auditRoutine); n != auditKeepRoutine {
		t.Errorf("%d routine entries kept, want %d", n, auditKeepRoutine)
	}
	fill(25000, "admin", "user.passwd", "bob")
	if n := count("NOT " + auditRoutine); n != auditKeep {
		t.Errorf("%d other entries kept, want %d", n, auditKeep)
	}
	if n := count(auditRoutine); n != auditKeepRoutine {
		t.Errorf("administrative entries pushed out routine ones: %d left", n)
	}
}
