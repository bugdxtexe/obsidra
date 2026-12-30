package browserapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
)

type dockerRunner interface {
	Run(ctx context.Context, args ...string) (string, error)
}

type execDockerRunner struct{}

func (execDockerRunner) Run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if len(detail) > 512 {
			detail = detail[:512] + "…"
		}
		if detail == "" {
			return "", fmt.Errorf("docker %s: %w", firstArg(args), err)
		}
		return "", fmt.Errorf("docker %s: %w: %s", firstArg(args), err, detail)
	}
	return stdout.String(), nil
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}

type worker struct {
	token string
	wsURL string
}

func stageEnvFile(env []string) (string, error) {
	if len(env) == 0 {
		return "", nil
	}
	f, err := os.CreateTemp("", "obsidra-browserapi-env-*")
	if err != nil {
		return "", err
	}
	path := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(path)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return "", err
	}
	for _, entry := range env {
		if strings.ContainsAny(entry, "\r\n") {
			cleanup()
			return "", errors.New("browser api: environment entry contains a newline")
		}
		if _, err := f.WriteString(entry + "\n"); err != nil {
			cleanup()
			return "", err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return "", err
	}
	return path, nil
}

func (s *Service) ensureProfileDir(profileRowID int64) (string, error) {
	dir := filepath.Join(s.cfg.ProfilesRoot, strconv.FormatInt(profileRowID, 10))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	// The Obscura image runs as uid/gid 65532 and silently skips persistence
	// when the profile directory is not writable by that uid. This applies to
	// both named-volume mounts and same-path bind mounts on a Linux host, so
	// chown every profile directory (the server container runs as root). On
	// platforms where chown is unavailable the error is non-fatal; Obscura's
	// own persistence logs remain the honest signal there.
	_ = os.Chown(dir, 65532, 65532)
	_ = os.Chmod(dir, 0o700)
	return dir, nil
}

func (s *Service) launchWorker(ctx context.Context, ls *liveSession, profile db.BrowserAPIProfile, proxy *url.URL) (worker, error) {
	profileDir, err := s.ensureProfileDir(profile.ID)
	if err != nil {
		return worker{}, fmt.Errorf("create profile dir: %w", err)
	}
	token := randomHex(32)
	env := []string{
		"OBSCURA_CDP_TOKEN=" + token,
		"RUST_LOG=warn",
	}
	if proxy != nil {
		env = append(env, "OBSCURA_PROXY="+proxy.String())
	}
	if v := strings.TrimSpace(profile.Timezone); v != "" {
		env = append(env, "OBSCURA_TIMEZONE="+v)
	}
	if v := strings.TrimSpace(profile.Geolocation); v != "" {
		env = append(env, "OBSCURA_GEOLOCATION="+v)
	}
	if profile.FingerprintSeed != nil {
		env = append(env, "OBSCURA_FINGERPRINT_SEED="+strconv.FormatInt(*profile.FingerprintSeed, 10))
	}
	envPath, err := stageEnvFile(env)
	if err != nil {
		return worker{}, err
	}
	defer os.Remove(envPath)

	args := []string{
		"run", "-d",
		"--name", ls.containerName,
		"--pull=never",
		"--label", "obsidra.browser-api=1",
		"--label", "obsidra.browser-api.session=" + strconv.FormatInt(ls.id, 10),
	}
	if s.cfg.Network != "" {
		args = append(args, "--network", s.cfg.Network)
	}
	if s.cfg.Memory != "" {
		args = append(args, "--memory", s.cfg.Memory)
	}
	if s.cfg.CPUs != "" {
		args = append(args, "--cpus", s.cfg.CPUs)
	}
	if s.cfg.PidsLimit > 0 {
		args = append(args, "--pids-limit", strconv.Itoa(s.cfg.PidsLimit))
	}
	if s.cfg.ProfilesVolume != "" {
		subdir := strings.Trim(s.cfg.ProfileSubdir, "/")
		if subdir == "" {
			subdir = "browser-api-profiles"
		}
		subpath := subdir + "/" + strconv.FormatInt(profile.ID, 10)
		args = append(args, "--mount", fmt.Sprintf(
			"type=volume,source=%s,target=%s,volume-subpath=%s",
			s.cfg.ProfilesVolume, containerProfileDir, subpath))
	} else {
		args = append(args, "-v", profileDir+":"+containerProfileDir)
	}
	if envPath != "" {
		args = append(args, "--env-file", envPath)
	}
	args = append(args,
		s.cfg.Image,
		"serve",
		"--host", "0.0.0.0",
		"--port", strconv.Itoa(containerCDPPort),
		"--stealth",
		"--quiet",
		"--storage-dir", containerProfileDir,
		"--max-connections", "1",
	)
	if s.cfg.AllowPrivateNetwork {
		args = append(args, "--allow-private-network")
	}
	runCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	_, err = s.runner.Run(runCtx, args...)
	cancel()
	if err != nil {
		return worker{}, err
	}
	wsURL := fmt.Sprintf("ws://%s:%d/devtools/browser", ls.containerName, containerCDPPort)
	if err := s.waitWorkerReady(ctx, ls.containerName, token); err != nil {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
		s.stopWorker(stopCtx, ls.containerName)
		stopCancel()
		return worker{}, err
	}
	return worker{token: token, wsURL: wsURL}, nil
}

func (s *Service) waitWorkerReady(ctx context.Context, containerName, token string) error {
	timeout := s.cfg.ReadyTimeout
	if timeout <= 0 {
		timeout = defaultReadyTimeout
	}
	deadline := time.Now().Add(timeout)
	client := &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: (&net.Dialer{
				Timeout:   2 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
	}
	url := fmt.Sprintf("http://%s:%d/json/version", containerName, containerCDPPort)
	var lastErr error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			lastErr = fmt.Errorf("discovery answered status %d", resp.StatusCode)
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("browser worker did not become ready: %w", lastErr)
			}
			return errors.New("browser worker did not become ready")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (s *Service) stopWorker(ctx context.Context, containerName string) {
	if strings.TrimSpace(containerName) == "" {
		return
	}
	stopCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	_, _ = s.runner.Run(stopCtx, "stop", "-t", "5", containerName)
	cancel()
	rmCtx, rmCancel := context.WithTimeout(ctx, 8*time.Second)
	_, _ = s.runner.Run(rmCtx, "rm", "-f", containerName)
	rmCancel()
}

func (s *Service) removeStaleContainers(ctx context.Context) {
	psCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	out, err := s.runner.Run(psCtx, "ps", "-aq", "--filter", "label=obsidra.browser-api=1")
	cancel()
	if err != nil {
		return
	}
	for _, id := range strings.Fields(out) {
		if id != "" {
			s.stopWorker(ctx, id)
		}
	}
}
