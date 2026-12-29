package db

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"strings"
)

// Secrets at rest. When a master key is configured (config.MasterKeyFileEnv),
// secret columns hold AES-256-GCM ciphertext with a version prefix; without one
// they hold the plaintext as before, and the diagnostics endpoint says so.
//
// The prefix is what makes the upgrade path work: rows written before a key was
// configured are plaintext, the migration pass re-seals them in place, and a
// value without the prefix keeps being readable as plaintext.

const sealedSecretPrefix = "enc:v1:"

// secretSettingKeys are the settings-KV entries that hold credentials. The KV
// is generic, so the list lives here rather than at every call site.
var secretSettingKeys = []string{
	"brave_search_api_key", "tavily_search_api_key",
	// Recon/intel provider keys are credentials too. They were written plaintext even
	// with a master key configured, because only a fixed list is sealed and these were
	// missing from it; the startup re-seal covers nothing that is not listed here.
	"shodan_api_keys", "virustotal_api_keys", "securitytrails_api_key",
	"urlscan_api_key", "leakix_api_key", "netlas_api_key", "fofa_api_key", "chaos_api_key", "serper_api_key",
	// Platform credentials: a token or session cookie is as sensitive as any API
	// key, and their setting namespace would otherwise look like ordinary config.
	"programs.hackerone.token", "programs.bugcrowd.api_token", "programs.bugcrowd.session",
	// Recon intel-session tokens: a ZoomEye web JWT or REST API key is a bearer
	// credential.
	"zoomeye_jwt", "zoomeye_api_key",
	// The test-email IMAP password is a credential like any other.
	"test_email.imap_password",
	// Multi-mailbox profiles carry IMAP/SMTP passwords and optional proxy credentials.
	"mail_profiles_v1",
	// Mobile fleet credentials: the device-agent bearer token and the VSPhone
	// API token/access/secret keys (server/mobile_provision.go,
	// server/mobile_cloud_api.go). All reads and writes go through
	// GetSetting/SetSetting, so listing them here seals them at rest (DB-4).
	"mobile_device_agent_token", "mobile_vsphone_token",
	"mobile_vsphone_access_key", "mobile_vsphone_secret_key",
	// Photon SMS provider key (read-only inbound messages).
	"photon_api_key",
}

// secretSettingsPredicate matches every settings row isSecretSettingKey
// classifies as secret: the enumerated keys plus the mail_profile_secret.*
// prefix. The count and re-seal queries must use this predicate, not only
// the enumerated list, or prefix-classified secrets are never counted or
// migrated even though SetSetting seals them on write (DB-4).
const secretSettingsPredicate = `(key = ANY($1) OR key LIKE 'mail_profile_secret.%')`

func isSecretSettingKey(key string) bool {
	if strings.HasPrefix(key, "mail_profile_secret.") {
		return true
	}
	for _, k := range secretSettingKeys {
		if k == key {
			return true
		}
	}
	return false
}

func isSealed(stored string) bool { return strings.HasPrefix(stored, sealedSecretPrefix) }

// sealSecret encrypts plain with AES-256-GCM. The nonce is random per call and
// stored in front of the ciphertext, so sealing the same plaintext twice gives
// different output.
func sealSecret(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return sealedSecretPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// openSecret reverses sealSecret. A value without the prefix is returned
// unchanged (plaintext row, or the feature is off). A sealed value without a
// configured key is an error: serving the ciphertext as an API key would fail
// later in a far less obvious place.
func openSecret(key []byte, stored string) (string, error) {
	if !isSealed(stored) {
		return stored, nil
	}
	if len(key) == 0 {
		return "", errors.New("secret is encrypted at rest but no master key is configured")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, sealedSecretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode sealed secret: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("sealed secret is truncated")
	}
	plain, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", fmt.Errorf("open sealed secret: %w", err)
	}
	return string(plain), nil
}

// sealJSON seals a JSON document for storage in a JSONB column. The ciphertext is
// stored as a JSON string scalar, so the column type stays JSONB and the value is
// recognisable as sealed by its prefix.
func (d *DB) sealJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || !d.HasMasterKey() {
		return raw, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil && isSealed(s) {
		return raw, nil // already sealed
	}
	sealed, err := sealSecret(d.masterKey, string(raw))
	if err != nil {
		return nil, err
	}
	return json.Marshal(sealed)
}

// openJSON reverses sealJSON. A JSON object or array is a plaintext config from
// before the key existed and is returned unchanged.
//
// DB-23: a value that LOOKS sealed (a JSON string starting with the enc:v1:
// prefix, or a truncated quoted form of one) but fails to open is an error —
// returning the corrupt ciphertext as if it were the config silently breaks
// the credential. Plaintext objects/arrays still pass through.
func (d *DB) openJSON(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 {
		return raw, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		trimmed := strings.TrimSpace(string(raw))
		if strings.HasPrefix(trimmed, `"`+sealedSecretPrefix) {
			return nil, fmt.Errorf("decode sealed JSON secret: %w", err)
		}
		return raw, nil
	}
	if !isSealed(s) {
		return raw, nil
	}
	plain, err := openSecret(d.masterKey, s)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(plain), nil
}

// SetMasterKey installs the key used for at-rest encryption. Call before the
// database serves requests; an empty key leaves the feature off.
func (d *DB) SetMasterKey(key []byte) { d.masterKey = key }

// HasMasterKey reports whether at-rest encryption is configured for this process.
func (d *DB) HasMasterKey() bool { return len(d.masterKey) > 0 }

// encryptStored seals a secret for storage, or returns it unchanged when the
// feature is off.
func (d *DB) encryptStored(plain string) (string, error) {
	if plain == "" || !d.HasMasterKey() {
		return plain, nil
	}
	return sealSecret(d.masterKey, plain)
}

// decryptStored opens a stored secret. See openSecret for the error cases.
func (d *DB) decryptStored(stored string) (string, error) {
	return openSecret(d.masterKey, stored)
}

// PlaintextSecretCount counts stored secrets that are still plaintext. Zero when
// the feature is off and nothing is stored.
func (d *DB) PlaintextSecretCount() (int, error) {
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM llm_profiles
		WHERE COALESCE(api_key,'') <> '' AND api_key NOT LIKE '` + sealedSecretPrefix + `%'`).Scan(&n); err != nil {
		return 0, err
	}
	var settings int
	if err := d.QueryRow(`SELECT count(*) FROM settings
		WHERE `+secretSettingsPredicate+` AND value NOT LIKE '`+sealedSecretPrefix+`%'`, secretSettingKeys).Scan(&settings); err != nil {
		return 0, err
	}
	var channels int
	if err := d.QueryRow(`SELECT count(*) FROM notification_channels
		WHERE COALESCE(jsonb_typeof(config),'') <> 'string'`).Scan(&channels); err != nil {
		return 0, err
	}
	var credentials int
	if err := d.QueryRow(`SELECT count(*) FROM task_credentials
		WHERE COALESCE(password,'') <> '' AND password NOT LIKE '` + sealedSecretPrefix + `%'`).Scan(&credentials); err != nil {
		return 0, err
	}
	var bridges int
	if err := d.QueryRow(`SELECT count(*) FROM chat_bridges
		WHERE COALESCE(jsonb_typeof(config),'') <> 'string'`).Scan(&bridges); err != nil {
		return 0, err
	}
	var smsBodies int
	if err := d.QueryRow(`SELECT count(*) FROM sms_messages
		WHERE COALESCE(body,'') <> '' AND body NOT LIKE '` + sealedSecretPrefix + `%'`).Scan(&smsBodies); err != nil {
		return 0, err
	}
	return n + settings + channels + credentials + bridges + smsBodies, nil
}

// EncryptPlaintextSecrets re-seals every stored secret that is still plaintext,
// so switching the master key on upgrades an existing deployment in place. Safe
// to call on every start: already-sealed rows are skipped.
func (d *DB) EncryptPlaintextSecrets() (int, error) {
	if !d.HasMasterKey() {
		return 0, nil
	}
	rows, err := d.Query(`SELECT id, COALESCE(api_key,'') FROM llm_profiles
		WHERE COALESCE(api_key,'') <> '' AND api_key NOT LIKE '` + sealedSecretPrefix + `%'`)
	if err != nil {
		return 0, err
	}
	type pending struct {
		id    int64
		plain string
	}
	var todo []pending
	for rows.Next() {
		var p pending
		if err := rows.Scan(&p.id, &p.plain); err != nil {
			rows.Close()
			return 0, err
		}
		todo = append(todo, p)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, err
	}
	rows.Close()

	n := 0
	// Settings-KV credentials: only the known secret keys, and only values that
	// are still plaintext.
	rows2, err := d.Query(`SELECT key, value FROM settings
		WHERE `+secretSettingsPredicate+` AND value NOT LIKE '`+sealedSecretPrefix+`%'`, secretSettingKeys)
	if err != nil {
		return 0, err
	}
	type settingRow struct{ key, value string }
	var settingsTodo []settingRow
	for rows2.Next() {
		var r settingRow
		if err := rows2.Scan(&r.key, &r.value); err != nil {
			rows2.Close()
			return 0, err
		}
		settingsTodo = append(settingsTodo, r)
	}
	if err := rows2.Err(); err != nil {
		rows2.Close()
		return 0, err
	}
	rows2.Close()

	// Notification channel configs: a sealed config is a JSON string scalar; any
	// other JSON type is a plaintext config from before the key existed.
	rows3, err := d.Query(`SELECT id, config::text FROM notification_channels
		WHERE COALESCE(jsonb_typeof(config),'') <> 'string'`)
	if err != nil {
		return 0, err
	}
	type channelRow struct {
		id     int64
		config string
	}
	var channelsTodo []channelRow
	for rows3.Next() {
		var r channelRow
		if err := rows3.Scan(&r.id, &r.config); err != nil {
			rows3.Close()
			return 0, err
		}
		channelsTodo = append(channelsTodo, r)
	}
	if err := rows3.Err(); err != nil {
		rows3.Close()
		return 0, err
	}
	rows3.Close()

	// Per-task credentials: passwords are sealed on write by
	// UpsertTaskCredential, but rows stored before a master key existed (or
	// written plaintext by older code) must join the migration too (DB-4).
	rows4, err := d.Query(`SELECT id, password FROM task_credentials
		WHERE COALESCE(password,'') <> '' AND password NOT LIKE '` + sealedSecretPrefix + `%'`)
	if err != nil {
		return 0, err
	}
	type credentialRow struct {
		id       int64
		password string
	}
	var credentialsTodo []credentialRow
	for rows4.Next() {
		var r credentialRow
		if err := rows4.Scan(&r.id, &r.password); err != nil {
			rows4.Close()
			return 0, err
		}
		credentialsTodo = append(credentialsTodo, r)
	}
	if err := rows4.Err(); err != nil {
		rows4.Close()
		return 0, err
	}
	rows4.Close()

	// Chat bridge configs: same sealed-JSON-string shape as channel configs.
	rows5, err := d.Query(`SELECT kind, config::text FROM chat_bridges
		WHERE COALESCE(jsonb_typeof(config),'') <> 'string'`)
	if err != nil {
		return 0, err
	}
	type bridgeRow struct {
		kind   string
		config string
	}
	var bridgesTodo []bridgeRow
	for rows5.Next() {
		var r bridgeRow
		if err := rows5.Scan(&r.kind, &r.config); err != nil {
			rows5.Close()
			return 0, err
		}
		bridgesTodo = append(bridgesTodo, r)
	}
	if err := rows5.Err(); err != nil {
		rows5.Close()
		return 0, err
	}
	rows5.Close()

	// Cached SMS bodies: UpsertSMSMessages seals new writes, but rows cached
	// before a master key was enabled must be re-sealed by this migration too.
	rows6, err := d.Query(`SELECT id, body FROM sms_messages
		WHERE COALESCE(body,'') <> '' AND body NOT LIKE '` + sealedSecretPrefix + `%'`)
	if err != nil {
		return 0, err
	}
	type smsBodyRow struct {
		id   int64
		body string
	}
	var smsTodo []smsBodyRow
	for rows6.Next() {
		var r smsBodyRow
		if err := rows6.Scan(&r.id, &r.body); err != nil {
			rows6.Close()
			return 0, err
		}
		smsTodo = append(smsTodo, r)
	}
	if err := rows6.Err(); err != nil {
		rows6.Close()
		return 0, err
	}
	rows6.Close()

	for _, r := range settingsTodo {
		sealed, err := sealSecret(d.masterKey, r.value)
		if err != nil {
			return n, fmt.Errorf("seal setting %s: %w", r.key, err)
		}
		res, err := d.Exec(`UPDATE settings SET value=$2, updated_at=now() WHERE key=$1 AND value=$3`, r.key, sealed, r.value)
		if err != nil {
			return n, fmt.Errorf("update setting %s: %w", r.key, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}
	for _, r := range channelsTodo {
		sealed, err := sealSecret(d.masterKey, r.config)
		if err != nil {
			return n, fmt.Errorf("seal notification channel %d: %w", r.id, err)
		}
		encoded, err := json.Marshal(sealed)
		if err != nil {
			return n, err
		}
		// DB-23: CAS on the config we read — an unconditional UPDATE would
		// overwrite an operator edit made between the read and this write
		// with a sealed copy of the stale config. Count only rows actually
		// resealed (a lost CAS race means the row changed; a later pass or
		// the next SaveNotificationChannel will seal the current value).
		res, err := d.Exec(`UPDATE notification_channels SET config=$2::jsonb WHERE id=$1 AND config::text=$3`, r.id, string(encoded), r.config)
		if err != nil {
			return n, fmt.Errorf("update notification channel %d: %w", r.id, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}

	for _, r := range bridgesTodo {
		sealed, err := sealSecret(d.masterKey, r.config)
		if err != nil {
			return n, fmt.Errorf("seal chat bridge %s: %w", r.kind, err)
		}
		encoded, err := json.Marshal(sealed)
		if err != nil {
			return n, err
		}
		res, err := d.Exec(`UPDATE chat_bridges SET config=$2::jsonb WHERE kind=$1 AND config::text=$3`, r.kind, string(encoded), r.config)
		if err != nil {
			return n, fmt.Errorf("update chat bridge %s: %w", r.kind, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}
	for _, r := range credentialsTodo {
		sealed, err := sealSecret(d.masterKey, r.password)
		if err != nil {
			return n, fmt.Errorf("seal task credential %d: %w", r.id, err)
		}
		res, err := d.Exec(`UPDATE task_credentials SET password=$2 WHERE id=$1 AND password=$3`, r.id, sealed, r.password)
		if err != nil {
			return n, fmt.Errorf("update task credential %d: %w", r.id, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}
	for _, r := range smsTodo {
		sealed, err := sealSecret(d.masterKey, r.body)
		if err != nil {
			return n, fmt.Errorf("seal sms message %d: %w", r.id, err)
		}
		res, err := d.Exec(`UPDATE sms_messages SET body=$2 WHERE id=$1 AND body=$3`, r.id, sealed, r.body)
		if err != nil {
			return n, fmt.Errorf("update sms message %d: %w", r.id, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}
	for _, p := range todo {
		sealed, err := sealSecret(d.masterKey, p.plain)
		if err != nil {
			return n, fmt.Errorf("seal profile %d: %w", p.id, err)
		}
		res, err := d.Exec(`UPDATE llm_profiles SET api_key=$2 WHERE id=$1 AND api_key=$3`, p.id, sealed, p.plain)
		if err != nil {
			return n, fmt.Errorf("update profile %d: %w", p.id, err)
		}
		if affected, rerr := res.RowsAffected(); rerr == nil && affected == 1 {
			n++
		}
	}
	if n > 0 {
		log.Printf("[secrets] encrypted %d plaintext secret(s) at rest", n)
	}
	return n, nil
}
