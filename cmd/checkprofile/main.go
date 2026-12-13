package main

// One-off operator tool: run the same prompt through a stored LLM profile
// using Obsidra's own provider stack (agent.ConfigFrom → NewProvider → Stream),
// so a profile is judged on the path the engine actually uses — not on curl.
//
//	OBSIDRA_PG_DSN=... OBSIDRA_MASTER_KEY_FILE=... ./checkprofile -id 374 -prompt "..." [-max 2000]
//
// It reports wall-clock latency, output tokens and throughput so two profiles
// can be compared on identical input.
import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	llm "obsidra-sdk/llm"
	"obsidra-sdk/transcript"
	"obsidra/agent"
	"obsidra/config"
	"obsidra/db"
)

func main() {
	id := flag.Int64("id", 0, "profile id")
	prompt := flag.String("prompt", "Reply with exactly: obsidra-ok", "user prompt")
	maxTok := flag.Int("max", 0, "max output tokens (0 = profile default)")
	mode := flag.String("mode", "stream", "stream = streaming call (engine default); complete = non-streaming call (what the compactor uses)")
	thinking := flag.String("thinking", "", "override Thinking (\"disabled\" matches the compactor's summarizer call)")
	flag.Parse()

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
	mk, err := config.MasterKey()
	if err != nil || len(mk) == 0 {
		fmt.Fprintf(os.Stderr, "master key: %v (len=%d)\n", err, len(mk))
		os.Exit(1)
	}
	d.SetMasterKey(mk)

	p, err := d.ProfileByID(*id)
	if err != nil || p == nil {
		fmt.Fprintf(os.Stderr, "profile %d: %v\n", *id, err)
		os.Exit(1)
	}

	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.Stream = p.Streaming
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.Options = p.Options
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField

	prov, err := cfg.NewProvider()
	if err != nil {
		fmt.Fprintf(os.Stderr, "provider: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Second)
	defer cancel()
	// Gateways such as OpenCode Zen require a per-session routing header
	// (x-opencode-session), and llmpolicy auto-resolution may supply one even
	// without a custom key. The engine attaches the session id from the
	// transcript on the request context; this tool must do the same or such
	// profiles 400 with MissingSessionID and look broken while the real engine
	// path works fine. Endpoints with no session header never read it.
	ctx = transcript.WithSessionID(ctx, fmt.Sprintf("checkprofile-session-%d", time.Now().UnixNano()))

	req := llm.CompletionRequest{
		System:    []string{"You are a terse assistant."},
		Messages:  []llm.Message{{Role: "user", Content: []llm.ContentBlock{{Type: "text", Text: *prompt}}}},
		MaxTokens: *maxTok,
	}
	if *thinking != "" {
		req.Thinking = *thinking
	}
	start := time.Now()
	var out string
	var inTok, outTok int
	if *mode == "complete" {
		msg, stop, usage, err := prov.Complete(ctx, req)
		if err != nil {
			fmt.Fprintf(os.Stderr, "complete error after %s: %v\n", time.Since(start).Round(time.Millisecond), err)
			os.Exit(2)
		}
		out, inTok, outTok = msg.Text(), usage.InputTokens, usage.OutputTokens
		el := time.Since(start)
		fmt.Printf("profile=%d name=%q model=%s base=%s mode=complete\n", p.ID, p.Name, p.Model, p.BaseURL)
		fmt.Printf("latency=%s in=%d out=%d stop=%q empty=%v\n", el.Round(time.Millisecond), inTok, outTok, stop, strings.TrimSpace(out) == "")
		fmt.Printf("text=%q\n", trim(out, 200))
		return
	}
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			fmt.Fprintf(os.Stderr, "stream error after %s: %v\n", time.Since(start).Round(time.Millisecond), err)
			os.Exit(2)
		}
		if ev.Type == "text" && ev.Text != "" {
			out += ev.Text
		}
		if ev.Type == "usage" {
			inTok, outTok = ev.Usage.InputTokens, ev.Usage.OutputTokens
		}
	}
	el := time.Since(start)
	tps := 0.0
	if el > 0 {
		tps = float64(outTok) / el.Seconds()
	}
	fmt.Printf("profile=%d name=%q model=%s base=%s\n", p.ID, p.Name, p.Model, p.BaseURL)
	fmt.Printf("latency=%s in=%d out=%d throughput=%.1f tok/s\n", el.Round(time.Millisecond), inTok, outTok, tps)
	fmt.Printf("text=%q\n", trim(out, 120))
}

func trim(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
