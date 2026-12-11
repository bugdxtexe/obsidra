package main

// One-off operator helper: add an LLM profile through the same code path the
// server uses (config.MasterKey + db.SaveProfile), so the api key is sealed
// with the live master key instead of hand-written ciphertext.
//
// The API key is read from (in precedence order) -key-file, the env var named
// by -key-env (default OBSIDRA_LLM_API_KEY), or -key-stdin — never only from
// argv, where it is visible in ps output and shell history (IN-26). The old
// -key flag still works but is deprecated and warns.
//
//	OBSIDRA_PG_DSN=... OBSIDRA_MASTER_KEY_FILE=... OBSIDRA_LLM_API_KEY=... \
//	  ./addprofile -name ... -base ... -model ... [-session-header ...] [-stream=true]
//	printf '%s' "$KEY" | ./addprofile -name ... -model ... -key-stdin
import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"obsidra/config"
	"obsidra/db"
)

// resolveAPIKey picks the profile API key by precedence: file, env, stdin,
// then the deprecated -key flag. It returns the key, its source ("file",
// "env", "stdin", "flag"), and an error when a named source fails or no key
// is found anywhere. A named-but-unreadable key file is an error, not a
// silent fallthrough to a weaker source.
func resolveAPIKey(flagKey, envName, filePath string, stdin io.Reader) (string, string, error) {
	if filePath != "" {
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return "", "", fmt.Errorf("read key file: %w", err)
		}
		if key := strings.TrimSpace(string(raw)); key != "" {
			return key, "file", nil
		}
		return "", "", fmt.Errorf("key file %s is empty", filePath)
	}
	if envName != "" {
		if key := strings.TrimSpace(os.Getenv(envName)); key != "" {
			return key, "env", nil
		}
	}
	if stdin != nil {
		raw, err := io.ReadAll(stdin)
		if err == nil {
			if key := strings.TrimSpace(string(raw)); key != "" {
				return key, "stdin", nil
			}
		}
	}
	if flagKey != "" {
		return flagKey, "flag", nil
	}
	return "", "", fmt.Errorf("no API key supplied (use -key-file, -key-env, or -key-stdin; -key is deprecated)")
}

func main() {
	name := flag.String("name", "", "profile name")
	base := flag.String("base", "", "base url")
	model := flag.String("model", "", "model id")
	keyFlag := flag.String("key", "", "api key (DEPRECATED: visible in ps/shell history; prefer -key-file, -key-env, or -key-stdin)")
	keyEnv := flag.String("key-env", "OBSIDRA_LLM_API_KEY", "env var holding the api key")
	keyFile := flag.String("key-file", "", "file holding the api key")
	keyStdin := flag.Bool("key-stdin", false, "read the api key from stdin")
	format := flag.String("format", "openai", "wire format")
	sessionHeader := flag.String("session-header", "", "session header key (e.g. x-opencode-session)")
	stream := flag.Bool("stream", true, "streaming (SSE)")
	priority := flag.Int("priority", 5, "failover priority")
	contextK := flag.Int("context-k", 200, "context window in K")
	flag.Parse()

	var stdin io.Reader
	if *keyStdin {
		stdin = os.Stdin
	}
	apiKey, keySource, err := resolveAPIKey(*keyFlag, *keyEnv, *keyFile, stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "api key:", err)
		os.Exit(2)
	}
	if keySource == "flag" {
		fmt.Fprintln(os.Stderr, "warning: -key exposes the api key in ps output and shell history; prefer -key-file, -key-env, or -key-stdin")
	}
	if *name == "" || *model == "" {
		fmt.Fprintln(os.Stderr, "name, model and key are required")
		os.Exit(2)
	}

	dsn, _, err := db.DSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "dsn:", err)
		os.Exit(1)
	}
	d, err := db.Open(dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "open:", err)
		os.Exit(1)
	}
	defer d.Close()
	if mk, err := config.MasterKey(); err != nil {
		fmt.Fprintln(os.Stderr, "master key:", err)
		os.Exit(1)
	} else if len(mk) > 0 {
		d.SetMasterKey(mk)
	}

	id, err := d.SaveProfile(&db.LLMProfile{
		Name:             *name,
		Format:           *format,
		BaseURL:          *base,
		Model:            *model,
		APIKey:           apiKey,
		Streaming:        *stream,
		Priority:         *priority,
		ContextWindowK:   *contextK,
		SessionHeaderKey: *sessionHeader,
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "save:", err)
		os.Exit(1)
	}
	fmt.Printf("created profile %d\n", id)
}
