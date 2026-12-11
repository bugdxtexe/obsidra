package config

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// MasterKeyFileEnv names the file that holds the 32-byte AES-256 key used to
// encrypt stored secrets (LLM API keys) at rest.
const MasterKeyFileEnv = "OBSIDRA_MASTER_KEY_FILE"

const masterKeyLen = 32

// MasterKey reads the master key. A nil key with no error means the feature is
// not configured: the process keeps working and stores secrets in plaintext,
// which the diagnostics endpoint reports. A path that is configured but cannot
// be read or decoded is an error, because running half-configured would quietly
// stop being able to open values this key already encrypted.
func MasterKey() ([]byte, error) {
	path := strings.TrimSpace(os.Getenv(MasterKeyFileEnv))
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read master key %s: %w", path, err)
	}
	key, err := decodeMasterKey(raw)
	if err != nil {
		return nil, fmt.Errorf("master key %s: %w", path, err)
	}
	return key, nil
}

// decodeMasterKey accepts exactly three file shapes, at exactly their
// documented lengths: 64 hex characters, standard base64 of 32 bytes (44
// characters), or a raw binary file of exactly 32 bytes. Anything else is an
// error: a longer file must never be silently truncated into a key, or a
// passphrase file would quietly become its own first-32-bytes key (DB-9).
// The raw path is checked before trimming so a binary key whose edge bytes
// happen to be whitespace is preserved verbatim. Hex/base64 files may carry
// surrounding whitespace such as a trailing newline.
func decodeMasterKey(raw []byte) ([]byte, error) {
	if len(raw) == masterKeyLen {
		key := make([]byte, masterKeyLen)
		copy(key, raw)
		return key, nil
	}
	text := strings.TrimSpace(string(raw))
	switch len(text) {
	case 2 * masterKeyLen:
		key, err := hex.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("decode %d-character master key as hex: %w", len(text), err)
		}
		return key, nil
	case 44: // standard base64 encoding of exactly 32 bytes
		key, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("decode master key as base64: %w", err)
		}
		if len(key) != masterKeyLen {
			return nil, fmt.Errorf("base64 master key decodes to %d bytes, want %d", len(key), masterKeyLen)
		}
		return key, nil
	}
	return nil, fmt.Errorf("want %d raw bytes, %d hex characters or base64 of %d bytes, got %d bytes",
		masterKeyLen, 2*masterKeyLen, masterKeyLen, len(raw))
}
