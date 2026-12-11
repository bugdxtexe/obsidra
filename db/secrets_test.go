package db

import (
	"strings"
	"testing"
)

func secretKey(fill byte) []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = fill
	}
	return key
}

func TestSealAndOpenRoundTrip(t *testing.T) {
	key := secretKey(7)
	sealed, err := sealSecret(key, "sk-live-abcdef123456")
	if err != nil {
		t.Fatalf("sealSecret: %v", err)
	}
	if !isSealed(sealed) {
		t.Fatalf("sealed value %q is not marked as sealed", sealed)
	}
	if strings.Contains(sealed, "sk-live") {
		t.Fatal("sealed value still contains the plaintext")
	}
	got, err := openSecret(key, sealed)
	if err != nil {
		t.Fatalf("openSecret: %v", err)
	}
	if got != "sk-live-abcdef123456" {
		t.Fatalf("round trip = %q", got)
	}
}

func TestSealedValuesAreNotDeterministic(t *testing.T) {
	key := secretKey(7)
	a, _ := sealSecret(key, "same-plaintext")
	b, _ := sealSecret(key, "same-plaintext")
	if a == b {
		t.Fatal("two seals of the same plaintext are identical; the nonce is not random")
	}
}

func TestOpenRejectsWrongKey(t *testing.T) {
	sealed, err := sealSecret(secretKey(7), "sk-live")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(secretKey(9), sealed); err == nil {
		t.Fatal("a sealed value opened under the wrong key, want an error")
	}
}

// TestOpenPassesThroughPlaintext keeps the upgrade path working: rows written
// before a master key existed are plaintext and must stay readable.
func TestOpenPassesThroughPlaintext(t *testing.T) {
	got, err := openSecret(secretKey(7), "sk-plain-legacy")
	if err != nil || got != "sk-plain-legacy" {
		t.Fatalf("openSecret(plaintext) = (%q, %v)", got, err)
	}
	got, err = openSecret(nil, "sk-plain-legacy")
	if err != nil || got != "sk-plain-legacy" {
		t.Fatalf("openSecret(plaintext, no key) = (%q, %v)", got, err)
	}
}

// TestMobileSettingsAreSecretKeys: the mobile device-agent and VSPhone
// credentials are bearer secrets stored in the settings KV. They must be on
// the sealing list, or they stay plaintext even with a master key (DB-4).
// Key strings verified against server/mobile_provision.go and
// server/mobile_cloud_api.go setting-name constants.
func TestMobileSettingsAreSecretKeys(t *testing.T) {
	for _, key := range []string{
		"mobile_device_agent_token",
		"mobile_vsphone_token",
		"mobile_vsphone_access_key",
		"mobile_vsphone_secret_key",
	} {
		if !isSecretSettingKey(key) {
			t.Fatalf("isSecretSettingKey(%q) = false, want true", key)
		}
	}
	if !isSecretSettingKey("mail_profile_secret.profile-1.imap_password") {
		t.Fatal("mail_profile_secret.* prefix must stay a secret key")
	}
	if isSecretSettingKey("traffic_capture") {
		t.Fatal("a non-secret setting must not be classified as a secret key")
	}
}

// TestOpenSealedWithoutKeyIsAnError: removing the key must fail loudly for
// encrypted rows instead of serving a truncated ciphertext as an API key.
func TestOpenSealedWithoutKeyIsAnError(t *testing.T) {
	sealed, err := sealSecret(secretKey(7), "sk-live")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := openSecret(nil, sealed); err == nil {
		t.Fatal("a sealed value opened without a master key, want an error")
	}
}
