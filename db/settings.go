package db

import (
	"database/sql"
	"errors"
	"fmt"
)

// Settings is a tiny key-value store for global app config the UI toggles at
// runtime (e.g. traffic_capture). Missing keys fall back to caller defaults.

// GetSetting returns the stored value and ok=false when the key is unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if isSecretSettingKey(key) {
		if value, err = d.decryptStored(value); err != nil {
			return "", false, fmt.Errorf("decrypt setting %s: %w", key, err)
		}
	}
	return value, true, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	if isSecretSettingKey(key) {
		var err error
		if value, err = d.encryptStored(value); err != nil {
			return fmt.Errorf("encrypt setting %s: %w", key, err)
		}
	}
	_, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value)
	return err
}

// InsertSettingIfAbsent writes only when the key does not exist yet; otherwise it keeps the
// value intact and returns inserted=false. Meant for "set once only" keys such as
// auth.password_hash: the decision lives in the database primary-key constraint, so a caller
// that does GetSetting-then-write is only on a fast-fail path — when the read errors or two
// requests race, the existing value is not clobbered by an ON CONFLICT DO UPDATE.
func (d *DB) InsertSettingIfAbsent(key, value string) (inserted bool, err error) {
	// Seal secret values exactly like SetSetting (DB-4): set-once must not be
	// a plaintext side door for credential keys. Non-secret keys (such as
	// auth.password_hash, a one-way hash) keep their stored form.
	if isSecretSettingKey(key) {
		if value, err = d.encryptStored(value); err != nil {
			return false, fmt.Errorf("encrypt setting %s: %w", key, err)
		}
	}
	res, err := d.Exec(`
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	if val {
		return d.SetSetting(key, "true")
	}
	return d.SetSetting(key, "false")
}

// Setting reads one stored setting value through a store handle, so a component that
// only holds an *AssetStore can persist small pieces of process state without a
// second connection. found is false when the key has never been written.
func (s *AssetStore) Setting(key string) (value string, found bool, err error) {
	if s == nil || s.db == nil {
		return "", false, errors.New("asset store is not initialized")
	}
	return s.db.GetSetting(key)
}

// PutSetting writes one setting value through a store handle.
func (s *AssetStore) PutSetting(key, value string) error {
	if s == nil || s.db == nil {
		return errors.New("asset store is not initialized")
	}
	return s.db.SetSetting(key, value)
}
