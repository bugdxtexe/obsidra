// Command retro produces the step/cost ledger for one Obsidra task.
//
// Database mode (default when -activity is empty):
//
//	go run ./cmd/retro -task 80 -out reports/retro/task80.md
//
// File mode (raw JSONL exported from psql row_to_json):
//
//	go run ./cmd/retro -task 80 -activity activity.jsonl -findings findings.jsonl \
//	  -llm-usage llm.jsonl -target-host app.example.test -format json
package main

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	_ "github.com/jackc/pgx/v5/stdlib"

	"obsidra/config"
	"obsidra/retro"
)

type stringsFlag []string

func (s *stringsFlag) String() string { return strings.Join(*s, ",") }
func (s *stringsFlag) Set(v string) error {
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			*s = append(*s, p)
		}
	}
	return nil
}

var hostRE = regexp.MustCompile(`https?://([^/\s"'<>]+)`)

func extractHosts(text string) []string {
	seen := map[string]bool{}
	for _, m := range hostRE.FindAllStringSubmatch(text, -1) {
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if i := strings.LastIndex(h, "@"); i >= 0 {
			h = h[i+1:]
		}
		h = strings.TrimRight(h, ".,;:)]}")
		if h == "" {
			continue
		}
		// Keep host:port when present, but drop the default port noise only
		// if it is an explicit :443/:80 suffix? Keep it simple: store host
		// without port for classification (commands usually mention host).
		if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i+1:], "]") {
			if port := h[i+1:]; port != "" {
				allDigits := true
				for _, r := range port {
					if r < '0' || r > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					h = h[:i]
				}
			}
		}
		if h != "" {
			seen[h] = true
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func readJSONL[T any](path string) ([]T, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 16*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var v T
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, line, err)
		}
		out = append(out, v)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func loadDB(dsn string, taskID int64) (retro.Input, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return retro.Input{}, err
	}
	defer db.Close()
	if err := db.Ping(); err != nil {
		return retro.Input{}, err
	}
	in := retro.Input{TaskID: taskID}
	var name, description, goal string
	if err := db.QueryRow(`SELECT COALESCE(name,''),COALESCE(description,''),COALESCE(goal,'') FROM tasks WHERE id=$1`, taskID).Scan(&name, &description, &goal); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return in, fmt.Errorf("task %d not found", taskID)
		}
		return in, err
	}
	in.Label = name
	in.TargetHosts = extractHosts(description + "\n" + goal)

	rows, err := db.Query(`SELECT row_to_json(x) FROM (
SELECT id,exploration_id,COALESCE(worker,'') AS worker,COALESCE(kind,'') AS kind,COALESCE(tool,'') AS tool,
COALESCE(summary,'') AS summary,COALESCE(detail,'') AS detail,COALESCE(is_error,false) AS is_error,
COALESCE(input_tokens,0) AS input_tokens,COALESCE(output_tokens,0) AS output_tokens,
COALESCE(cache_read_tokens,0) AS cache_read_tokens,COALESCE(cache_write_tokens,0) AS cache_write_tokens,
created_at
FROM activity WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1) ORDER BY id) x`, taskID)
	if err != nil {
		return in, err
	}
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			rows.Close()
			return in, err
		}
		var a retro.Activity
		if err := json.Unmarshal(raw, &a); err != nil {
			rows.Close()
			return in, err
		}
		in.Activities = append(in.Activities, a)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return in, err
	}

	frows, err := db.Query(`SELECT row_to_json(x) FROM (
SELECT id,COALESCE(status,'') AS status,COALESCE(name,'') AS name,COALESCE(poe_level,0) AS poe_level,COALESCE(worker,'') AS worker
FROM findings WHERE task_id=$1 ORDER BY id) x`, taskID)
	if err != nil {
		return in, err
	}
	for frows.Next() {
		var raw []byte
		if err := frows.Scan(&raw); err != nil {
			frows.Close()
			return in, err
		}
		var f retro.Finding
		if err := json.Unmarshal(raw, &f); err != nil {
			frows.Close()
			return in, err
		}
		in.Findings = append(in.Findings, f)
	}
	frows.Close()
	if err := frows.Err(); err != nil {
		return in, err
	}

	urows, err := db.Query(`SELECT row_to_json(x) FROM (
SELECT COALESCE(worker,'') AS worker,COALESCE(input_tokens,0) AS input_tokens,COALESCE(output_tokens,0) AS output_tokens,
COALESCE(cache_read,0) AS cache_read,COALESCE(cache_write,0) AS cache_write,COALESCE(cost_usd,0) AS cost_usd
FROM llm_usage WHERE task_id=$1::text) x`, taskID)
	if err != nil {
		return in, err
	}
	for urows.Next() {
		var raw []byte
		if err := urows.Scan(&raw); err != nil {
			urows.Close()
			return in, err
		}
		var u retro.LLMUsage
		if err := json.Unmarshal(raw, &u); err != nil {
			urows.Close()
			return in, err
		}
		in.LLMUsage = append(in.LLMUsage, u)
	}
	urows.Close()
	if err := urows.Err(); err != nil {
		return in, err
	}
	return in, nil
}

func main() {
	var (
		taskID      int64
		dsn         string
		activity    string
		findings    string
		llmUsage    string
		label       string
		format      string
		out         string
		comparePath string
		hosts       stringsFlag
	)
	flag.Int64Var(&taskID, "task", 0, "task id (DB mode; optional label in file mode)")
	flag.StringVar(&dsn, "dsn", "", "PostgreSQL DSN (default: config.PostgresDSN / OBSIDRA_PG_DSN)")
	flag.StringVar(&activity, "activity", "", "activity JSONL (file mode; skips DB)")
	flag.StringVar(&findings, "findings", "", "findings JSONL (file mode)")
	flag.StringVar(&llmUsage, "llm-usage", "", "llm_usage JSONL (file mode)")
	flag.StringVar(&label, "label", "", "report label override")
	flag.StringVar(&format, "format", "md", "output format: md or json")
	flag.StringVar(&out, "out", "", "output file (default stdout)")
	flag.StringVar(&comparePath, "compare", "", "optional base report JSON: render a base-vs-new A/B comparison instead of one report")
	flag.Var(&hosts, "target-host", "target host (repeatable/comma-separated; combined with hosts extracted from task description)")
	flag.Parse()

	var in retro.Input
	if activity != "" {
		acts, err := readJSONL[retro.Activity](activity)
		if err != nil {
			fmt.Fprintln(os.Stderr, "retro:", err)
			os.Exit(1)
		}
		in = retro.Input{TaskID: taskID, Label: label, TargetHosts: hosts, Activities: acts}
		if in.Findings, err = readJSONL[retro.Finding](findings); err != nil {
			fmt.Fprintln(os.Stderr, "retro:", err)
			os.Exit(1)
		}
		if in.LLMUsage, err = readJSONL[retro.LLMUsage](llmUsage); err != nil {
			fmt.Fprintln(os.Stderr, "retro:", err)
			os.Exit(1)
		}
		if len(in.TargetHosts) == 0 && label != "" {
			in.TargetHosts = extractHosts(label)
		}
	} else {
		if taskID == 0 {
			fmt.Fprintln(os.Stderr, "retro: either -activity or -task is required")
			os.Exit(2)
		}
		if dsn == "" {
			var err error
			dsn, _, err = config.PostgresDSN()
			if err != nil {
				fmt.Fprintln(os.Stderr, "retro:", err)
				os.Exit(1)
			}
		}
		var err error
		in, err = loadDB(dsn, taskID)
		if err != nil {
			fmt.Fprintln(os.Stderr, "retro:", err)
			os.Exit(1)
		}
		if label != "" {
			in.Label = label
		}
		in.TargetHosts = append(in.TargetHosts, hosts...)
	}
	if label != "" {
		in.Label = label
	}
	// Dedupe target hosts after merging flags/description.
	seen := map[string]bool{}
	var th []string
	for _, h := range in.TargetHosts {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !seen[h] {
			seen[h] = true
			th = append(th, h)
		}
	}
	sort.Strings(th)
	in.TargetHosts = th

	r := retro.BuildReport(in)
	var body []byte
	if comparePath != "" {
		rawBase, err := os.ReadFile(comparePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "retro: read base report:", err)
			os.Exit(1)
		}
		var base retro.Report
		if err := json.Unmarshal(rawBase, &base); err != nil {
			fmt.Fprintln(os.Stderr, "retro: parse base report:", err)
			os.Exit(1)
		}
		cmp := retro.Compare(base, r)
		switch format {
		case "md":
			body = []byte(cmp.Markdown())
		case "json":
			body, err = json.MarshalIndent(cmp, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "retro:", err)
				os.Exit(1)
			}
			body = append(body, '\n')
		default:
			fmt.Fprintf(os.Stderr, "retro: unknown format %q (want md or json)\n", format)
			os.Exit(2)
		}
	} else {
		switch format {
		case "md":
			body = []byte(r.Markdown())
		case "json":
			var err error
			body, err = json.MarshalIndent(r, "", "  ")
			if err != nil {
				fmt.Fprintln(os.Stderr, "retro:", err)
				os.Exit(1)
			}
			body = append(body, '\n')
		default:
			fmt.Fprintf(os.Stderr, "retro: unknown format %q (want md or json)\n", format)
			os.Exit(2)
		}
	}
	if out != "" {
		if err := os.WriteFile(out, body, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "retro:", err)
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "wrote", out)
		return
	}
	os.Stdout.Write(body)
}
