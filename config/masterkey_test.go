package config

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func masterKeyBytes() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func writeKeyFile(t *testing.T, content []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestMasterKeyUnsetIsDisabled: the feature is opt-in. No file means the process
// behaves as before, with a warning rather than a startup failure.
func TestMasterKeyUnsetIsDisabled(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", "")
	key, err := MasterKey()
	if err != nil {
		t.Fatalf("unset master key = %v, want no error", err)
	}
	if key != nil {
		t.Fatalf("unset master key = %x, want nil", key)
	}
}

func TestMasterKeyFromBase64File(t *testing.T) {
	want := masterKeyBytes()
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte(base64.StdEncoding.EncodeToString(want))))
	got, err := MasterKey()
	if err != nil {
		t.Fatalf("MasterKey: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("key mismatch: got %x want %x", got, want)
	}
}

func TestMasterKeyFromHexFile(t *testing.T) {
	want := masterKeyBytes()
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte(hex.EncodeToString(want))))
	got, err := MasterKey()
	if err != nil {
		t.Fatalf("MasterKey: %v", err)
	}
	if string(got) != string(want) {
		t.Fatalf("key mismatch: got %x want %x", got, want)
	}
}

func TestMasterKeyWrongLengthIsAnError(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", writeKeyFile(t, []byte("too-short")))
	if _, err := MasterKey(); err == nil {
		t.Fatal("a short master key was accepted, want an error")
	}
}

// TestDecodeMasterKeyExactLengthOnly: the decoder must accept exactly the
// documented shapes (64 hex chars, base64 of 32 bytes, raw 32 bytes) and
// reject everything else. Accepting a longer file's first 32 bytes silently
// turned an arbitrary passphrase file into a truncated key (DB-9).
func TestDecodeMasterKeyExactLengthOnly(t *testing.T) {
	key := masterKeyBytes()
	hexKey := []byte(hex.EncodeToString(key))
	b64Key := []byte(base64.StdEncoding.EncodeToString(key))
	if len(b64Key) != 44 {
		t.Fatalf("test setup: base64 of 32 bytes is %d chars, want 44", len(b64Key))
	}
	// A binary key whose edge bytes are whitespace: TrimSpace-first decoding
	// would corrupt it, so the raw-32 path must win before any trimming.
	edgeKey := make([]byte, 32)
	for i := range edgeKey {
		edgeKey[i] = byte(i + 1)
	}
	edgeKey[0] = ' '
	edgeKey[31] = '\n'

	tests := []struct {
		name    string
		content []byte
		want    []byte // nil means want an error
	}{
		{"hex64", hexKey, key},
		{"hex64 trailing newline", append(append([]byte{}, hexKey...), '\n'), key},
		{"base64 44", b64Key, key},
		{"base64 44 trailing newline", append(append([]byte{}, b64Key...), '\n'), key},
		{"raw exactly 32", key, key},
		{"raw 32 with whitespace edges", edgeKey, edgeKey},
		{"overlong passphrase", []byte("correct horse battery staple extra!"), nil},
		{"33 raw bytes", append(append([]byte{}, key...), 0xEE), nil},
		{"31 raw bytes", key[:31], nil},
		{"hex64 plus extra char", append(append([]byte{}, hexKey...), 'a'), nil},
		{"44 chars not base64", []byte("!!!!not-base64!!!!not-base64!!!!not-base64!!"), nil},
		{"32 char passphrase with newline", []byte("12345678901234567890123456789012\n"), nil},
		{"empty", []byte{}, nil},
		{"too short text", []byte("too-short"), nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeMasterKey(tc.content)
			if tc.want == nil {
				if err == nil {
					t.Fatalf("decodeMasterKey(%q) = %x, want an error", tc.content, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("decodeMasterKey: %v, want key %x", err, tc.want)
			}
			if string(got) != string(tc.want) {
				t.Fatalf("key mismatch: got %x want %x", got, tc.want)
			}
		})
	}
}

func TestMasterKeyMissingFileIsAnError(t *testing.T) {
	t.Setenv("OBSIDRA_MASTER_KEY_FILE", filepath.Join(t.TempDir(), "absent.key"))
	if _, err := MasterKey(); err == nil {
		t.Fatal("a configured but missing master key file was ignored, want an error")
	}
}
