package db

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// secretTestDB opens a database dedicated to the secret-at-rest tests, so the
// profiles they create and migrate cannot leak into the shared test database.
func secretTestDB(t *testing.T) *DB {
	t.Helper()
	return openScratchDB(t, "_secrets_it")
}

// uniqueProfileName keeps repeated runs against the same derived database from
// colliding on the llm_profiles name unique constraint.
func uniqueProfileName(t *testing.T, d *DB, prefix string) string {
	t.Helper()
	name := fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM llm_profiles WHERE name LIKE $1`, name+"%")
	})
	return name
}

func newTestProfile(name, apiKey string) *LLMProfile {
	return &LLMProfile{Name: name, Format: "anthropic", Model: "claude-test", APIKey: apiKey}
}

// TestProfileAPIKeyIsEncryptedAtRest: with a master key configured, the column
// holds ciphertext while callers still read the plaintext.
func TestProfileAPIKeyIsEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	name := uniqueProfileName(t, d, "secret-at-rest")
	const plain = "sk-live-encrypted-123456"
	id, err := d.SaveProfile(newTestProfile(name, plain))
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT COALESCE(api_key,'') FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatalf("read raw column: %v", err)
	}
	if !isSealed(stored) || strings.Contains(stored, plain) {
		t.Fatalf("stored api_key is not sealed ciphertext: %q", stored)
	}
	got, err := d.ProfileByID(id)
	if err != nil || got == nil {
		t.Fatalf("ProfileByID = (%v, %v)", got, err)
	}
	if got.APIKey != plain {
		t.Fatalf("ProfileByID api key = %q, want the plaintext", got.APIKey)
	}
}

// TestProfileAPIKeySurvivesAnUpdateThatOmitsIt: the UI sends an empty key to mean
// "keep the stored one", and the stored one is ciphertext now.
func TestProfileAPIKeySurvivesAnUpdateThatOmitsIt(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	name := uniqueProfileName(t, d, "secret-update")
	const plain = "sk-live-keep-me-9876"
	id, err := d.SaveProfile(newTestProfile(name, plain))
	if err != nil {
		t.Fatalf("SaveProfile insert: %v", err)
	}
	update := newTestProfile(name+"-renamed", "")
	update.ID = id
	if _, err := d.SaveProfile(update); err != nil {
		t.Fatalf("SaveProfile update: %v", err)
	}
	got, err := d.ProfileByID(id)
	if err != nil || got == nil {
		t.Fatalf("ProfileByID = (%v, %v)", got, err)
	}
	if got.Name != name+"-renamed" {
		t.Fatalf("rename did not apply: %+v", got)
	}
	if got.APIKey != plain {
		t.Fatalf("api key after an update without one = %q, want %q", got.APIKey, plain)
	}
}

// TestPlaintextProfileKeysAreMigrated: rows written before a master key existed
// are re-sealed in place, remain readable, and a second run is a no-op.
func TestPlaintextProfileKeysAreMigrated(t *testing.T) {
	d := secretTestDB(t)
	name := uniqueProfileName(t, d, "secret-migrate")
	const plain = "sk-legacy-plaintext-4321"
	id, err := d.SaveProfile(newTestProfile(name, plain)) // no master key yet
	if err != nil {
		t.Fatalf("SaveProfile: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != plain {
		t.Fatalf("precondition failed: row was not plaintext before migration (%q)", stored)
	}

	d.SetMasterKey(secretKey(7))
	n, err := d.EncryptPlaintextSecrets()
	if err != nil {
		t.Fatalf("EncryptPlaintextSecrets: %v", err)
	}
	if n < 1 {
		t.Fatalf("migrated %d rows, want at least the one created here", n)
	}
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !isSealed(stored) {
		t.Fatalf("row was not sealed by the migration: %q", stored)
	}
	got, err := d.ProfileByID(id)
	if err != nil || got == nil || got.APIKey != plain {
		t.Fatalf("after migration ProfileByID = (%+v, %v), want the plaintext back", got, err)
	}

	again, err := d.EncryptPlaintextSecrets()
	if err != nil {
		t.Fatalf("second EncryptPlaintextSecrets: %v", err)
	}
	if again != 0 {
		t.Fatalf("second migration re-encrypted %d rows, want 0", again)
	}
}

// TestProfileAPIKeyStaysPlaintextWithoutMasterKey pins the opt-in default: no
// configured key means no format change, so existing deployments keep working.
func TestProfileAPIKeyStaysPlaintextWithoutMasterKey(t *testing.T) {
	d := secretTestDB(t)
	name := uniqueProfileName(t, d, "secret-no-key")
	const plain = "sk-plain-no-key"
	id, err := d.SaveProfile(newTestProfile(name, plain))
	if err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := d.QueryRow(`SELECT api_key FROM llm_profiles WHERE id=$1`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != plain {
		t.Fatalf("stored api_key = %q, want the plaintext when no master key is configured", stored)
	}
	if d.HasMasterKey() {
		t.Fatal("HasMasterKey = true without SetMasterKey")
	}
}

// --- settings and notification channel secrets ---

func TestWebSearchKeysAreEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	const keyName = "brave_search_api_key"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, keyName) })

	const plain = "BSA-live-secret-1234"
	if err := d.SetSetting(keyName, plain); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	var stored string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, keyName).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if !isSealed(stored) || strings.Contains(stored, plain) {
		t.Fatalf("stored setting is not sealed ciphertext: %q", stored)
	}
	got, ok, err := d.GetSetting(keyName)
	if err != nil || !ok || got != plain {
		t.Fatalf("GetSetting = (%q, %v, %v), want the plaintext back", got, ok, err)
	}

	// A non-secret setting keeps its plaintext form.
	if err := d.SetSetting("traffic_capture", "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key='traffic_capture'`) })
	if err := d.QueryRow(`SELECT value FROM settings WHERE key='traffic_capture'`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if stored != "true" {
		t.Fatalf("non-secret setting = %q, want it left plaintext", stored)
	}
}

func TestNotificationChannelConfigIsEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	const plain = `{"webhook":"https://hooks.example/T123/SECRET","secret":"signing-key"}`
	id, err := d.SaveNotificationChannel(t.Context(), &NotificationChannel{
		Name: "secret-channel", Kind: "webhook", Config: json.RawMessage(plain),
	})
	if err != nil {
		t.Fatalf("SaveNotificationChannel: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteNotificationChannel(t.Context(), id) })

	var rawType string
	var stored string
	if err := d.QueryRow(`SELECT jsonb_typeof(config), config::text FROM notification_channels WHERE id=$1`, id).Scan(&rawType, &stored); err != nil {
		t.Fatal(err)
	}
	if rawType != "string" || !strings.Contains(stored, sealedSecretPrefix) || strings.Contains(stored, "SECRET") {
		t.Fatalf("stored config is not a sealed JSON string: type=%q value=%q", rawType, stored)
	}

	got, err := d.NotificationChannelByID(t.Context(), id)
	if err != nil || got == nil {
		t.Fatalf("NotificationChannelByID = (%v, %v)", got, err)
	}
	var decoded map[string]string
	if err := json.Unmarshal(got.Config, &decoded); err != nil {
		t.Fatalf("config did not come back as the original JSON: %v (%s)", err, got.Config)
	}
	if decoded["secret"] != "signing-key" {
		t.Fatalf("config = %s", got.Config)
	}

	list, err := d.ListNotificationChannels(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range list {
		if c.ID == id {
			found = true
			var m map[string]string
			if err := json.Unmarshal(c.Config, &m); err != nil || m["webhook"] == "" {
				t.Fatalf("listed config = %s (%v)", c.Config, err)
			}
		}
	}
	if !found {
		t.Fatal("channel missing from the list")
	}
}

func TestExistingSettingsAndChannelSecretsAreMigrated(t *testing.T) {
	d := secretTestDB(t)
	const keyName = "tavily_search_api_key"
	const keyPlain = "tvly-legacy-secret"
	const channelPlain = `{"webhook":"https://legacy.example/hook"}`
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key=$1`, keyName) })

	// Written before a key exists: settings value and channel config are plaintext.
	if err := d.SetSetting(keyName, keyPlain); err != nil {
		t.Fatal(err)
	}
	id, err := d.SaveNotificationChannel(t.Context(), &NotificationChannel{
		Name: "legacy-channel", Kind: "webhook", Config: json.RawMessage(channelPlain),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteNotificationChannel(t.Context(), id) })

	d.SetMasterKey(secretKey(7))
	if _, err := d.EncryptPlaintextSecrets(); err != nil {
		t.Fatalf("EncryptPlaintextSecrets: %v", err)
	}
	var storedSetting, storedConfig string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, keyName).Scan(&storedSetting); err != nil {
		t.Fatal(err)
	}
	if !isSealed(storedSetting) {
		t.Fatalf("setting was not sealed by the migration: %q", storedSetting)
	}
	if err := d.QueryRow(`SELECT config::text FROM notification_channels WHERE id=$1`, id).Scan(&storedConfig); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(storedConfig, sealedSecretPrefix) {
		t.Fatalf("channel config was not sealed by the migration: %q", storedConfig)
	}

	if got, _, _ := d.GetSetting(keyName); got != keyPlain {
		t.Fatalf("setting after migration = %q, want %q", got, keyPlain)
	}
	got, err := d.NotificationChannelByID(t.Context(), id)
	if err != nil || got == nil {
		t.Fatalf("channel after migration = (%v, %v)", got, err)
	}
	// JSONB normalises whitespace on the way in, so compare the document, not bytes.
	var wantMap, gotMap map[string]any
	if err := json.Unmarshal([]byte(channelPlain), &wantMap); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(got.Config, &gotMap); err != nil {
		t.Fatalf("channel config after migration is not JSON: %v (%s)", err, got.Config)
	}
	if len(gotMap) != len(wantMap) || gotMap["webhook"] != wantMap["webhook"] {
		t.Fatalf("channel config after migration = %s, want %s", got.Config, channelPlain)
	}

	again, err := d.EncryptPlaintextSecrets()
	if err != nil {
		t.Fatalf("second migration: %v", err)
	}
	if again != 0 {
		t.Fatalf("second migration re-encrypted %d rows", again)
	}
}

// TestProgramCredentialsAreEncryptedAtRest: the program-source credentials are
// the same kind of secret as an API key, so they are sealed like the search
// keys even though their setting namespace looks like ordinary config.
func TestProgramCredentialsAreEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	cases := map[string]string{
		"programs.hackerone.token":  "h1-token-plain-abc",
		"programs.bugcrowd.session": "bc-session-plain-xyz",
	}
	for key, plain := range cases {
		if err := d.SetSetting(key, plain); err != nil {
			t.Fatalf("SetSetting(%s): %v", key, err)
		}
		var raw string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&raw); err != nil {
			t.Fatalf("read raw %s: %v", key, err)
		}
		if !isSealed(raw) || strings.Contains(raw, plain) {
			t.Fatalf("%s stored unsealed: %q", key, raw)
		}
		got, ok, err := d.GetSetting(key)
		if err != nil || !ok || got != plain {
			t.Fatalf("GetSetting(%s) = (%q, %v, %v), want plaintext", key, got, ok, err)
		}
	}
}

// TestStoredProgramCredentialIsSealedByMigration covers rows written before the
// key was in the list: the startup migration must re-seal them in place.
func TestStoredProgramCredentialIsSealedByMigration(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	const key, plain = "programs.bugcrowd.session", "bc-plain-before-migration"
	if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES ($1,$2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value`, key, plain); err != nil {
		t.Fatal(err)
	}
	if n, err := d.EncryptPlaintextSecrets(); err != nil || n < 1 {
		t.Fatalf("EncryptPlaintextSecrets = (%d, %v), want at least 1", n, err)
	}
	var raw string
	_ = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&raw)
	if !isSealed(raw) {
		t.Fatalf("migration left %s plaintext", key)
	}
	if got, _, _ := d.GetSetting(key); got != plain {
		t.Fatalf("GetSetting after migration = %q, want %q", got, plain)
	}
}

// Provider API keys are credentials and follow the same at-rest policy as every other
// secret setting: sealed on write, and sealed at startup for a database that predates the
// policy. They used to be written plaintext even with a master key, because only a fixed
// list is sealed and they were not on it.
func TestProviderAPIKeysAreEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(9))
	const key = "shodan_api_keys"
	const plain = "shodan-alpha,shodan-beta"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, key) })

	if err := d.SetSetting(key, plain); err != nil {
		t.Fatalf("set: %v", err)
	}
	if stored := storedSetting(t, d, key); !isSealed(stored) {
		t.Fatalf("provider key stored unsealed: %q", stored)
	}
	if got, ok, err := d.GetSetting(key); err != nil || !ok || got != plain {
		t.Fatalf("round trip = %q / %v / %v", got, ok, err)
	}

	// A row written before the policy existed must be re-sealed by startup.
	if _, err := d.Exec(`UPDATE settings SET value = $1 WHERE key = $2`, "legacy-plaintext-key", key); err != nil {
		t.Fatalf("seed legacy row: %v", err)
	}
	if n, err := d.EncryptPlaintextSecrets(); err != nil {
		t.Fatalf("re-seal: %v", err)
	} else if n < 1 {
		t.Fatalf("re-seal reported %d rows, want at least this one", n)
	}
	if stored := storedSetting(t, d, key); !isSealed(stored) {
		t.Fatalf("legacy provider key still unsealed: %q", stored)
	}
	if got, _, err := d.GetSetting(key); err != nil || got != "legacy-plaintext-key" {
		t.Fatalf("re-sealed value reads back as %q / %v", got, err)
	}
}

// TestMobileSettingsAreEncryptedAtRest: mobile bearer credentials seal on
// write and re-seal on migration, like every other secret setting (DB-4).
func TestMobileSettingsAreEncryptedAtRest(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	for _, key := range []string{
		"mobile_device_agent_token",
		"mobile_vsphone_token",
		"mobile_vsphone_access_key",
		"mobile_vsphone_secret_key",
	} {
		plain := "mobile-plain-" + key
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, key) })
		if err := d.SetSetting(key, plain); err != nil {
			t.Fatalf("SetSetting(%s): %v", key, err)
		}
		if stored := storedSetting(t, d, key); !isSealed(stored) || strings.Contains(stored, plain) {
			t.Fatalf("%s stored unsealed: %q", key, stored)
		}
		if got, ok, err := d.GetSetting(key); err != nil || !ok || got != plain {
			t.Fatalf("GetSetting(%s) = (%q, %v, %v), want plaintext", key, got, ok, err)
		}
	}
	// A row written before the key was listed must be re-sealed by startup.
	const key = "mobile_vsphone_token"
	if _, err := d.Exec(`UPDATE settings SET value = $1 WHERE key = $2`, "legacy-vsphone-token", key); err != nil {
		t.Fatal(err)
	}
	if n, err := d.EncryptPlaintextSecrets(); err != nil || n < 1 {
		t.Fatalf("EncryptPlaintextSecrets = (%d, %v), want at least 1", n, err)
	}
	if stored := storedSetting(t, d, key); !isSealed(stored) {
		t.Fatalf("migration left %s plaintext: %q", key, stored)
	}
}

// TestMailProfileSecretAndTaskCredentialsAreCountedAndResealed: the count and
// the re-seal pass must cover the mail_profile_secret.* prefix and
// task_credentials, not only the enumerated setting keys (DB-4). Otherwise
// diagnostics under-reports plaintext secrets and startup migration skips
// them forever.
func TestMailProfileSecretAndTaskCredentialsAreCountedAndResealed(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	mailKey := fmt.Sprintf("mail_profile_secret.reseal-%d.imap_password", time.Now().UnixNano())
	const mailPlain = "imap-plain-before-migration"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, mailKey) })
	if _, err := d.Exec(`INSERT INTO settings(key, value) VALUES ($1, $2)`, mailKey, mailPlain); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTask("reseal credentials", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	const credPlain = "task-cred-plain-before-migration"
	var credID int64
	if err := d.QueryRow(`INSERT INTO task_credentials(task_id, domain, username, password, source, note)
		VALUES ($1, 'reseal.example', 'alice', $2, 'user', '') RETURNING id`, task.ID, credPlain).Scan(&credID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM task_credentials WHERE id = $1`, credID) })

	before, err := d.PlaintextSecretCount()
	if err != nil {
		t.Fatalf("PlaintextSecretCount: %v", err)
	}
	if before < 2 {
		t.Fatalf("PlaintextSecretCount = %d, want at least the mail secret and the task credential", before)
	}
	if n, err := d.EncryptPlaintextSecrets(); err != nil || n < 2 {
		t.Fatalf("EncryptPlaintextSecrets = (%d, %v), want at least 2", n, err)
	}
	if stored := storedSetting(t, d, mailKey); !isSealed(stored) || strings.Contains(stored, mailPlain) {
		t.Fatalf("mail_profile_secret row left plaintext: %q", stored)
	}
	if got, _, err := d.GetSetting(mailKey); err != nil || got != mailPlain {
		t.Fatalf("GetSetting(mail secret) = (%q, %v), want the plaintext back", got, err)
	}
	var storedCred string
	if err := d.QueryRow(`SELECT password FROM task_credentials WHERE id = $1`, credID).Scan(&storedCred); err != nil {
		t.Fatal(err)
	}
	if !isSealed(storedCred) || strings.Contains(storedCred, credPlain) {
		t.Fatalf("task credential left plaintext: %q", storedCred)
	}
	creds, err := d.TaskCredentials(task.ID)
	if err != nil || len(creds) != 1 || creds[0].Password != credPlain {
		t.Fatalf("TaskCredentials = (%+v, %v), want the plaintext back", creds, err)
	}
}

// TestInsertSettingIfAbsentSealsSecretSettings: the set-once write path must
// seal secret values like SetSetting does (DB-4); a non-secret key stays
// plaintext.
func TestInsertSettingIfAbsentSealsSecretSettings(t *testing.T) {
	d := secretTestDB(t)
	d.SetMasterKey(secretKey(7))
	const key = "mobile_vsphone_token"
	const plain = "insert-if-absent-secret"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM settings WHERE key = $1`, key) })
	inserted, err := d.InsertSettingIfAbsent(key, plain)
	if err != nil || !inserted {
		t.Fatalf("InsertSettingIfAbsent = (%v, %v), want (true, nil)", inserted, err)
	}
	if stored := storedSetting(t, d, key); !isSealed(stored) || strings.Contains(stored, plain) {
		t.Fatalf("InsertSettingIfAbsent stored unsealed: %q", stored)
	}
	if got, ok, err := d.GetSetting(key); err != nil || !ok || got != plain {
		t.Fatalf("GetSetting = (%q, %v, %v), want the plaintext back", got, ok, err)
	}
	inserted, err = d.InsertSettingIfAbsent(key, "second")
	if err != nil || inserted {
		t.Fatalf("second InsertSettingIfAbsent = (%v, %v), want (false, nil)", inserted, err)
	}
	if got, _, _ := d.GetSetting(key); got != plain {
		t.Fatalf("value changed to %q, want the first value kept", got)
	}
}

// storedSetting reads a settings value exactly as it sits in the table.
func storedSetting(t *testing.T, d *DB, key string) string {
	t.Helper()
	var stored string
	if err := d.QueryRow(`SELECT value FROM settings WHERE key = $1`, key).Scan(&stored); err != nil {
		t.Fatalf("read stored %q: %v", key, err)
	}
	return stored
}
