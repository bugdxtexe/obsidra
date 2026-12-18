package server

import (
	"strings"
	"testing"
	"time"
)

// PLAT-08: password rotation updates the hash and bumps the session epoch.
// If the epoch write fails, neither write may survive: a changed password with
// an unchanged epoch leaves stolen sessions valid while the old password no
// longer works. Force the epoch statement to fail with a trigger and verify
// the password hash is rolled back with it.
func TestPasswordRotationRollsBackHashWhenEpochWriteFails(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	restore := snapshotAuthSettings(t, m)
	t.Cleanup(restore)

	if err := m.pg.SetSetting(authPassKey, "old-hash"); err != nil {
		t.Fatalf("seed password hash: %v", err)
	}
	if err := m.pg.SetSetting(authSessionEpochKey, "1"); err != nil {
		t.Fatalf("seed session epoch: %v", err)
	}
	if _, err := m.pg.Exec(`CREATE OR REPLACE FUNCTION audit_r12_epoch_fail() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
	IF NEW.key = 'auth.session_epoch' THEN
		RAISE EXCEPTION 'forced epoch write failure';
	END IF;
	RETURN NEW;
END $$`); err != nil {
		t.Fatalf("create failure trigger function: %v", err)
	}
	if _, err := m.pg.Exec(`DROP TRIGGER IF EXISTS audit_r12_epoch_fail_trg ON settings`); err != nil {
		t.Fatalf("drop old failure trigger: %v", err)
	}
	if _, err := m.pg.Exec(`CREATE TRIGGER audit_r12_epoch_fail_trg BEFORE INSERT OR UPDATE ON settings FOR EACH ROW EXECUTE FUNCTION audit_r12_epoch_fail()`); err != nil {
		t.Fatalf("create failure trigger: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DROP TRIGGER IF EXISTS audit_r12_epoch_fail_trg ON settings`)
		_, _ = m.pg.Exec(`DROP FUNCTION IF EXISTS audit_r12_epoch_fail()`)
	})

	err = rotatePasswordHash(m.pg, "new-hash", time.Unix(1_700_000_100, 0))
	if err == nil {
		t.Fatal("rotatePasswordHash succeeded despite forced epoch failure")
	}
	if !strings.Contains(err.Error(), "forced epoch write failure") {
		t.Fatalf("rotatePasswordHash error = %v, want the forced epoch failure", err)
	}
	hash, _, err := m.pg.GetSetting(authPassKey)
	if err != nil {
		t.Fatalf("read password hash after failed rotation: %v", err)
	}
	if hash != "old-hash" {
		t.Fatalf("password hash after failed rotation = %q, want old-hash (partial rotation left the new password live)", hash)
	}
	epoch, _, err := m.pg.GetSetting(authSessionEpochKey)
	if err != nil {
		t.Fatalf("read session epoch after failed rotation: %v", err)
	}
	if epoch != "1" {
		t.Fatalf("session epoch after failed rotation = %q, want 1", epoch)
	}
}
