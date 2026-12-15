package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	actool "obsidra-sdk/tool"
	"obsidra/mobilereverse"
	"obsidra/runctx"
)

const mobileReverseToolName = "mobile_reverse"

// mobileReverseQueues holds one in-process queue per data directory. The
// queue owns cross-task producer coalescing and the content-addressed cache;
// job state lives on disk under the task and cache roots, not in Postgres.
var mobileReverseQueues sync.Map // abs data dir -> *mobilereverse.Queue

type mobileReverseInput struct {
	Action  string   `json:"action"`
	TaskID  string   `json:"task_id,omitempty"`
	Path    string   `json:"path,omitempty"`
	Class   string   `json:"class,omitempty"`
	Classes []string `json:"classes,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Member  string   `json:"member,omitempty"`
	Retry   bool     `json:"retry,omitempty"`
	JobID   string   `json:"job_id,omitempty"`
}

func (s *Server) mobileReverseQueue() (*mobilereverse.Queue, error) {
	if s == nil || s.m == nil {
		return nil, errors.New("mobile reverse storage is unavailable")
	}
	dir := strings.TrimSpace(s.m.DataDir())
	if dir == "" {
		return nil, errors.New("Obsidra data directory is not configured")
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	if q, ok := mobileReverseQueues.Load(abs); ok {
		return q.(*mobilereverse.Queue), nil
	}
	q, err := mobilereverse.NewQueue(mobilereverse.Config{Root: abs})
	if err != nil {
		return nil, err
	}
	actual, loaded := mobileReverseQueues.LoadOrStore(abs, q)
	if loaded {
		q.Close()
	}
	return actual.(*mobilereverse.Queue), nil
}

// closeMobileReverseQueueForDir cancels and waits for the reverse queue bound
// to dataDir, if one exists. Manager.Close calls it so detached reverse jobs
// (goroutines and JVM children) cannot outlive the server or write cache/
// manifests after the rest of the process has shut down.
func closeMobileReverseQueueForDir(dataDir string) {
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		return
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return
	}
	if v, ok := mobileReverseQueues.LoadAndDelete(abs); ok {
		if q, ok := v.(*mobilereverse.Queue); ok && q != nil {
			q.Close()
		}
	}
}

// mobileReverseTaskRoot picks the task-scoped output directory. RunInfo wins
// for task-triggered conversations; an explicit task_id covers platform
// conversations and manual calls. Calls with neither use a shared mobile/reverse
// root and are still sample-cached across tasks.
func mobileReverseTaskRoot(dataDir string, ctx context.Context, explicit string) (root, taskID string, err error) {
	ri := runctx.From(ctx)
	id := ri.TaskID
	explicit = strings.TrimSpace(explicit)
	if explicit != "" {
		parsed, perr := strconv.ParseInt(explicit, 10, 64)
		if perr != nil || parsed <= 0 {
			return "", "", fmt.Errorf("task_id must be a positive integer")
		}
		if id <= 0 {
			id = parsed
		}
	}
	if id > 0 {
		taskID = strconv.FormatInt(id, 10)
		return filepath.Join(dataDir, "tasks", taskID, "reverse"), taskID, nil
	}
	return filepath.Join(dataDir, "mobile", "reverse"), "", nil
}

// toolMobileReverse runs the lite hosted reverse/decompile queue: a JVM-free
// DEX class->dex index, class-targeted or full JADX decompile, cached apktool
// decode, manifest tree, APK signature certs and native .so strings. Starts
// return immediately with a job record; the job runs detached from the tool
// call under per-job lane/memory/timeout limits and is polled with
// action:"status". Artifacts live under the task directory; a verified
// content-addressed cache is reused across tasks. Full passes are never the
// default: decompile without a class selector returns the class index unless
// mode:"full" is explicit.
func (s *Server) toolMobileReverse() actool.CoreTool {
	return wrTool(mobileReverseToolName,
		"Hosted, cached Android reverse jobs (Biaz-style lite queue). Start with action:'index' to build output/classes.tsv (class -> classesN.dex, no JVM), Grep it for class anchors, then action:'decompile' with class:<one dotted class> (single-class JADX) or mode:'full' only when global source is required (10m/4GiB; partial on OOM/timeout). Also apktool (manifest/resources/smali), manifest (aapt manifest print tree), signatures (apksigner --print-certs), native_strings (needs member lib/<ABI>/<name>.so). Starts return a job id/status/paths immediately; poll action:'status' with job_id (or omit job_id to list this task's recent jobs) at >=5-10s intervals and keep working meanwhile. Same sample+options share one producer and a verified cross-task cache; a class request can reuse a completed full/batch source without a new JVM. retry:true only for failed/interrupted targeted jobs (never full/index); old attempts are retained. Never run a full pass to 'finish' a partial result: request missing classes instead.",
		objSchema(map[string]any{
			"action":  map[string]any{"type": "string", "enum": []string{"index", "decompile", "apktool", "manifest", "signatures", "native_strings", "status"}},
			"path":    strParam("path to an .apk inside Obsidra's data directory (relative or absolute; symlinks/escapes rejected)"),
			"task_id": strParam("optional task id for artifact placement; defaults to the current run's task, else data/mobile/reverse"),
			"class":   strParam("one dotted class name for decompile (e.g. com.example.Entry), taken from the class index; mutually exclusive with classes/mode:full"),
			"classes": map[string]any{"type": "array", "maxItems": 32, "items": map[string]any{"type": "string"}, "description": "lite port accepts at most one class; use class instead"},
			"mode":    map[string]any{"type": "string", "enum": []string{"auto", "full"}, "description": "decompile only: full requires no class selector and is the only full-APK JADX pass"},
			"member":  strParam("only for native_strings: lib/<ABI>/<name>.so"),
			"retry":   map[string]any{"type": "boolean", "description": "retry a failed/interrupted targeted job into a fresh attempt directory; never valid for full or index"},
			"job_id":  strParam("for action:status; omit to list this task's recent jobs"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a mobileReverseInput
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				return actool.Errorf("action is required"), nil
			}
			q, err := s.mobileReverseQueue()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			dataDir := filepath.Clean(s.m.DataDir())
			taskRoot, taskID, err := mobileReverseTaskRoot(dataDir, ctx, a.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if action == "status" {
				if jobID := strings.TrimSpace(a.JobID); jobID != "" {
					job, serr := q.Status(taskRoot, jobID)
					if serr != nil {
						return actool.Errorf(serr.Error()), nil
					}
					return jsonResult(job)
				}
				jobs, lerr := q.List(taskRoot, 20)
				if lerr != nil {
					return actool.Errorf(lerr.Error()), nil
				}
				return jsonResult(map[string]any{"jobs": jobs, "task_id": taskID})
			}
			switch action {
			case "index", "decompile", "apktool", "manifest", "signatures", "native_strings":
			default:
				return actool.Errorf(fmt.Sprintf("unknown action %q", a.Action)), nil
			}
			if strings.TrimSpace(a.Path) == "" {
				return actool.Errorf("path is required for " + action), nil
			}
			absPath, _, cerr := confineMobileArtifactPath(dataDir, a.Path)
			if cerr != nil {
				return actool.Errorf(cerr.Error()), nil
			}
			job, serr := q.Start(ctx, mobilereverse.StartRequest{
				TaskRoot: taskRoot,
				Request: mobilereverse.Request{
					Action: action, TaskID: taskID, Path: absPath,
					Class: a.Class, Classes: a.Classes, Mode: a.Mode, Member: a.Member, Retry: a.Retry,
				},
			})
			if serr != nil {
				return actool.Errorf(serr.Error()), nil
			}
			return jsonResult(job)
		})
}
