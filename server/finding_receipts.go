package server

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/netguard"
)

// The second evidence kind. A finding is verified when either
//
//   - a proof/verification HTTP traffic binding exists and every evidence quote appears
//     verbatim in a bound response body (assessFindingVerification), or
//   - the host itself executed a command that reads the finding's artifact and reproduced
//     the expected output from the real artifact bytes while failing to reproduce it from
//     a host-mutated copy (this file).
//
// The mutation is the negative control that keeps the receipt from being a way for the
// agent to author its own proof: a command that merely echoes the expected text prints it
// for the mutated copy too and is refused. The artifact bytes are fetched by the HOST from
// a URL that must be inside the finding's task scope, so the agent does not get to pick
// the bytes that prove its own claim.

const (
	receiptMaxArtifactBytes = 128 << 20 // one artifact: generous for an APK/IPA, bounded
	receiptMaxOutputBytes   = 1 << 20   // captured stdout+stderr per run
	receiptMaxCommandRunes  = 4 << 10   // command text is echoed back to the caller
	receiptDefaultTimeout   = 60 * time.Second
	receiptMaxTimeout       = 180 * time.Second
	receiptMinExpectedRunes = 3 // short constants ("1.2", "AKIA") are still real evidence
)

// artifactReceiptRun is one host-executed receipt experiment.
type artifactReceiptRun struct {
	ArtifactURL    string
	ArtifactSHA256 string
	Command        string
	Expected       string
	OriginalOutput string
	ControlOK      bool
	ControlOutput  string
}

// artifactReceiptTransport builds the fetch transport for host-fetched artifacts.
// netguard.CheckURL at the tool boundary is a point-in-time DNS/IP check; this
// transport wires netguard.ValidatingDialContext so every dial (initial request
// and same-origin redirect) re-resolves and refuses a blocked address. The
// process environment proxy is disabled: a proxied fetch would let the proxy
// resolve the target, bypassing the dial-time check.
func artifactReceiptTransport() *http.Transport {
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.DialContext = netguard.ValidatingDialContext(nil)
	return tr
}

// artifactReceiptHTTPClient is the production artifact-fetch client.
func artifactReceiptHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, Transport: artifactReceiptTransport()}
}

// fetchArtifact downloads the artifact with a byte cap and returns its bytes and sha256.
// It never follows a redirect off the original origin: an artifact URL that 302s elsewhere
// is not the artifact the operator scoped. A nil-transport (or default-transport) client
// gets the validating dialer, so a caller cannot accidentally reintroduce the
// check-time-only DNS gap.
func fetchArtifact(ctx context.Context, client *http.Client, rawURL string) ([]byte, string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return nil, "", fmt.Errorf("artifact_url is not an absolute URL")
	}
	if client == nil {
		client = artifactReceiptHTTPClient(receiptDefaultTimeout)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", fmt.Errorf("artifact_url is not a usable URL")
	}
	origin := parsed.Scheme + "://" + parsed.Host
	hc := *client
	if hc.Transport == nil || hc.Transport == http.DefaultTransport {
		hc.Transport = artifactReceiptTransport()
	}
	hc.CheckRedirect = func(next *http.Request, via []*http.Request) error {
		if len(via) == 0 {
			return nil
		}
		if next.URL.Scheme+"://"+next.URL.Host != origin {
			return fmt.Errorf("artifact fetch redirected off the scoped origin (%s)", next.URL.Host)
		}
		if len(via) >= 3 {
			return fmt.Errorf("artifact fetch redirected too many times")
		}
		return nil
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("artifact fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("artifact fetch returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, receiptMaxArtifactBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("artifact read failed")
	}
	if len(body) > receiptMaxArtifactBytes {
		return nil, "", fmt.Errorf("artifact is larger than %d bytes", receiptMaxArtifactBytes)
	}
	if len(body) == 0 {
		return nil, "", fmt.Errorf("artifact fetch returned no bytes")
	}
	sum := sha256.Sum256(body)
	return body, hex.EncodeToString(sum[:]), nil
}

// runArtifactCommand executes one command over one artifact file, with the artifact exposed
// only through $ARTIFACT_FILE / $ARTIFACT_SHA256, and returns the capped combined output.
// The command is authored by the reviewer and runs with the same authority the agent
// already has inside this container; the host's contribution is that IT runs it, records
// the output and compares it against the mutation.
func runArtifactCommand(ctx context.Context, artifactPath, artifactSHA, command string, timeout time.Duration, sandboxEnv []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-lc", command)
	cmd.Dir = filepath.Dir(artifactPath)
	// The command is authored by the reviewer MODEL, so this is an executor exactly
	// like the agent shell: never os.Environ() (that hands the server's LLM keys, PG
	// DSN and master-key path to model-written bash), and drop to the task's sandbox
	// uid so the run cannot read another task's evidence or the docker socket.
	cmd.Env = append(actool.ChildEnv(sandboxEnv), "ARTIFACT_FILE="+artifactPath, "ARTIFACT_SHA256="+artifactSHA)
	actool.ApplyToCommand(cmd, sandboxEnv)
	var out strings.Builder
	capped := &capsWriter{w: &out, limit: receiptMaxOutputBytes}
	cmd.Stdout = capped
	cmd.Stderr = capped
	runErr := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return "", fmt.Errorf("command exceeded the %s timeout", timeout)
	}
	if capped.truncated {
		return "", fmt.Errorf("command output is larger than %d bytes", receiptMaxOutputBytes)
	}
	// A non-zero exit is NOT a failure here: the mutated run is expected to fail for many
	// legitimate commands (unzip on a corrupted copy, a verification assertion that no
	// longer holds), and the missing expected output is the proof we want. Only an error
	// that prevented the command from running at all is a configuration problem.
	var exitErr *exec.ExitError
	if runErr != nil && !errors.As(runErr, &exitErr) {
		return "", fmt.Errorf("command could not run: %v", runErr)
	}
	return out.String(), nil
}

// capsWriter writes into sb until limit bytes, then swallows the rest and records that it
// truncated, so a runaway command cannot exhaust memory or the evidence table.
type capsWriter struct {
	w         *strings.Builder
	limit     int
	written   int
	truncated bool
}

func (c *capsWriter) Write(p []byte) (int, error) {
	if c.truncated {
		return len(p), nil
	}
	remain := c.limit - c.written
	if len(p) > remain {
		_, _ = c.w.Write(p[:remain])
		c.written = c.limit
		c.truncated = true
		return len(p), nil
	}
	n, err := c.w.Write(p)
	c.written += n
	return len(p), err
}

// decoyArtifact returns a deterministic pseudo-random replacement of the artifact with the
// same length. Earlier this was a handful of byte flips, and a live run on UnCrackable-Level1
// exposed why that is not enough: the flipped offsets landed outside the compressed member
// the command actually read, so the "control" reproduced the expected output and a legitimate
// command was refused. A decoy makes the dependency real for any command that reads artifact
// CONTENT (hash, unzip, decrypt, grep): the result changes. A command that never reads the
// artifact — echo-ing the claim, or only checking that the file exists — reproduces the claim
// from the decoy too and is refused, which is exactly the forged-proof case.
func decoyArtifact(src []byte) []byte {
	if len(src) == 0 {
		return src
	}
	seed := sha256.Sum256(src)
	out := make([]byte, len(src))
	var counter [4]byte
	for off := 0; off < len(out); off += sha256.Size {
		binary.BigEndian.PutUint32(counter[:], uint32(off/sha256.Size))
		h := sha256.New()
		h.Write(seed[:])
		h.Write(counter[:])
		copy(out[off:], h.Sum(nil))
	}
	return out
}

// executeArtifactReceipt runs the receipt experiment: fetch, prove the expected output from
// the real bytes, then prove the same command does NOT reproduce it from the mutated bytes.
func executeArtifactReceipt(ctx context.Context, client *http.Client, artifactURL, command, expected string, timeout time.Duration, sandboxEnv []string) (*artifactReceiptRun, error) {
	command = strings.TrimSpace(command)
	expected = strings.TrimSpace(expected)
	if command == "" {
		return nil, fmt.Errorf("command is required")
	}
	if strings.ContainsRune(command, 0) || len(command) > receiptMaxCommandRunes {
		return nil, fmt.Errorf("command is too large or contains NUL")
	}
	if utf8RuneLen(expected) < receiptMinExpectedRunes {
		return nil, fmt.Errorf("expected must be at least %d characters", receiptMinExpectedRunes)
	}
	artifact, artifactSHA, err := fetchArtifact(ctx, client, artifactURL)
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp("", "obsidra-receipt-")
	if err != nil {
		return nil, fmt.Errorf("receipt temp dir unavailable")
	}
	defer os.RemoveAll(dir)
	// Hand the staging dir to the sandbox uid before anything is written: the root
	// server stages the bytes, the sandboxed command reads and tests them.
	if sb := actool.SandboxFromEnv(sandboxEnv); sb != nil && os.Geteuid() == 0 {
		_ = os.Chown(dir, int(sb.UID), int(sb.GID))
	}
	realPath := filepath.Join(dir, "artifact")
	if err := os.WriteFile(realPath, artifact, 0o600); err != nil {
		return nil, fmt.Errorf("receipt artifact write failed")
	}
	actool.OwnSandboxPath(realPath, sandboxEnv)
	realOut, err := runArtifactCommand(ctx, realPath, artifactSHA, command, timeout, sandboxEnv)
	if err != nil {
		return nil, err
	}
	if !strings.Contains(realOut, expected) {
		return nil, fmt.Errorf("expected output was not produced by the real artifact")
	}
	decoy := decoyArtifact(artifact)
	decoyPath := filepath.Join(dir, "artifact.decoy")
	if err := os.WriteFile(decoyPath, decoy, 0o600); err != nil {
		return nil, fmt.Errorf("receipt control artifact write failed")
	}
	actool.OwnSandboxPath(decoyPath, sandboxEnv)
	decoySHA := sha256.Sum256(decoy)
	controlOut, err := runArtifactCommand(ctx, decoyPath, hex.EncodeToString(decoySHA[:]), command, timeout, sandboxEnv)
	if err != nil {
		return nil, fmt.Errorf("negative-control run failed: %w", err)
	}
	if strings.Contains(controlOut, expected) {
		return nil, fmt.Errorf("negative control failed: the command reproduced the expected output from a decoy artifact (same length, different bytes), so it does not actually read the artifact")
	}
	return &artifactReceiptRun{
		ArtifactURL:    artifactURL,
		ArtifactSHA256: artifactSHA,
		Command:        command,
		Expected:       expected,
		OriginalOutput: realOut,
		ControlOK:      true,
		ControlOutput:  controlOut,
	}, nil
}

// toolRecordArtifactReceipt is the reviewer's evidence tool for non-HTTP findings.
func (s *Server) toolRecordArtifactReceipt() actool.CoreTool {
	return wrTool("record_artifact_receipt",
		"Record host-verified artifact evidence for a finding whose proof is a file instead of HTTP traffic (APK/IPA static analysis, offline crypto, binary reversing). The host downloads artifact_url itself (it must be a host inside this finding's task scope), runs command twice — once against the real artifact, once against a host-mutated copy — and records the receipt only when the expected output appears from the real artifact AND disappears from the mutated one. The command must read the artifact through $ARTIFACT_FILE (and may rely on $ARTIFACT_SHA256) and print the evidence text as part of its output. A passing receipt verifies the finding (POE L3), so set_finding_triage accepted can then accept it. Not a substitute for traffic binding when the proof really is an HTTP response.",
		objSchema(map[string]any{
			"finding_id":      strParam("standalone finding record ID"),
			"artifact_url":    strParam("absolute http(s) URL of the artifact, on a host inside the task scope (e.g. the APK URL from the task description)"),
			"command":         strParam("command that reads $ARTIFACT_FILE and prints the evidence; it must actually depend on the artifact bytes (the mutation control catches echo-only commands)"),
			"expected":        strParam("the exact substring the real artifact's output must contain (and the mutated artifact's output must not)"),
			"timeout_seconds": map[string]any{"type": "integer", "description": "per-run timeout in seconds; default 60, max 180"},
		}, "finding_id", "artifact_url", "command", "expected"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID      json.RawMessage `json:"finding_id"`
				ArtifactURL    string          `json:"artifact_url"`
				Command        string          `json:"command"`
				Expected       string          `json:"expected"`
				TimeoutSeconds int64           `json:"timeout_seconds"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			findingID := parseProfileID(a.FindingID)
			if findingID <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			if err := s.agentFindingTrafficAccess(ctx, findingID, true); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			finding, err := s.m.pg.GetFinding(findingID)
			if err != nil || finding == nil {
				return actool.Errorf("finding not found"), nil
			}
			parsed, err := url.Parse(strings.TrimSpace(a.ArtifactURL))
			if err != nil || parsed.Hostname() == "" {
				return actool.Errorf("artifact_url is not an absolute URL"), nil
			}
			if parsed.Scheme != "http" && parsed.Scheme != "https" {
				return actool.Errorf("artifact_url must be http or https"), nil
			}
			if err := netguard.CheckURL(parsed.String()); err != nil {
				return actool.Errorf("artifact_url refused: " + err.Error()), nil
			}
			// The artifact must be on a host this task is authorized to touch. Without
			// this, the reviewer could prove a finding against bytes fetched from an
			// arbitrary unscoped server.
			assets := s.m.pg.Assets()
			taskID := int64(0)
			if finding.TaskID != nil {
				taskID = *finding.TaskID
			}
			if taskID <= 0 {
				return actool.Errorf("the finding has no task; artifact scope cannot be checked"), nil
			}
			allowed, scopeErr := assets.TaskAllowsHostAuthorized(taskID, parsed.Hostname())
			if scopeErr != nil {
				return actool.Errorf("the finding's task scope could not be checked; refusing the receipt"), nil
			}
			if !allowed {
				return actool.Errorf("artifact_url host is outside the finding's task scope"), nil
			}
			timeout := receiptDefaultTimeout
			if a.TimeoutSeconds > 0 {
				timeout = time.Duration(a.TimeoutSeconds) * time.Second
				if timeout > receiptMaxTimeout {
					return actool.Errorf(fmt.Sprintf("timeout_seconds is larger than %d", int64(receiptMaxTimeout/time.Second))), nil
				}
			}
			ownerTask := taskIDFromRunInfo(ctx)
			// Same authority the agent already has in this task, so the receipt
			// command inherits its uid sandbox rather than the server's root identity.
			sbEnv := agent.SandboxIdentityForTask(s.m.dir, taskID, "").Env()
			receipt, runErr := executeArtifactReceipt(ctx, artifactReceiptHTTPClient(timeout+15*time.Second), parsed.String(), a.Command, a.Expected, timeout, sbEnv)
			if runErr != nil {
				return actool.Errorf(runErr.Error()), nil
			}
			sum := sha256.Sum256([]byte(receipt.OriginalOutput))
			excerpt := receipt.OriginalOutput
			if len(excerpt) > 1000 {
				excerpt = excerpt[:1000] + "\n[truncated]"
			}
			id, err := s.m.pg.CreateFindingReceipt(ctx, db.FindingReceipt{
				FindingID:      findingID,
				ArtifactURL:    receipt.ArtifactURL,
				ArtifactSHA256: receipt.ArtifactSHA256,
				Command:        receipt.Command,
				Expected:       receipt.Expected,
				OutputDigest:   hex.EncodeToString(sum[:]),
				OutputExcerpt:  excerpt,
				ControlOK:      true,
				CreatedBy:      ownerTask,
			})
			if err != nil {
				return actool.Errorf("receipt could not be stored: " + err.Error()), nil
			}
			// The host, not the agent, turns a passing receipt into verification. This is
			// the same principle as POE derivation from bound traffic: the agent cannot
			// declare its own evidence level.
			if err := s.m.pg.SetFindingVerification(findingID, db.VerificationVerified, 3,
				fmt.Sprintf("host-executed artifact receipt #%d: command reproduced the expected output from the real artifact and not from the mutated copy (artifact sha256 %s)", id, receipt.ArtifactSHA256)); err != nil {
				return actool.Errorf("receipt stored but verification could not be updated: " + err.Error()), nil
			}
			auditErr := s.appendVerificationEvent(findingID, id, receipt.ArtifactURL)
			// A passing receipt is new evidence: put a finding that was waiting for
			// proof back in triage (no-op unless status is needs_evidence/needs_review,
			// and a pending finding is never reopened, so repeat calls cannot loop).
			s.rearmFindingTriageAfterEvidence(ctx, findingID, fmt.Sprintf("receipt#%d", id))
			result := map[string]any{
				"receipt_id":      id,
				"finding_id":      findingID,
				"artifact_url":    receipt.ArtifactURL,
				"artifact_sha256": receipt.ArtifactSHA256,
				"command":         receipt.Command,
				"expected":        receipt.Expected,
				"control":         "passed: the expected output is absent from a host-mutated copy",
				"verification":    db.VerificationVerified,
				"poe_level":       3,
				"next":            "call set_finding_triage with status=accepted (the report must already be written)",
			}
			// The verification is already committed, so a failed audit event cannot be
			// rolled back with it. Surface the failure instead of swallowing it: the
			// caller sees exactly why the trail has a gap, with no retry pressure on a
			// completed state change.
			if auditErr != nil {
				result["audit_event_error"] = auditErr.Error()
			}
			return jsonResult(result)
		})
}

// taskIDFromRunInfo records which task the receipt call belongs to, for audit.
func taskIDFromRunInfo(ctx context.Context) string {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return "triager"
	}
	return fmt.Sprintf("task-%d-triager", ri.TaskID)
}

// utf8RuneLen counts runes without importing unicode/utf8 just for a size check.
func utf8RuneLen(s string) int { return len([]rune(s)) }

// appendVerificationEvent records the audit event for a host-verified finding.
// The verification state change is already committed when this runs, so a sink
// failure cannot be rolled back with it; the caller must surface it (see the
// record_artifact_receipt tool result) rather than swallow it.
func (s *Server) appendVerificationEvent(findingID, receiptID int64, artifactURL string) error {
	return s.m.pg.AppendFindingEvent(db.FindingEvent{
		FindingID: findingID, Kind: "verification", Actor: "triager",
		Note: fmt.Sprintf("artifact receipt #%d verified: %s", receiptID, artifactURL),
	})
}
