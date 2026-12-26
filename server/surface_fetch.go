package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"obsidra/agent"
	"obsidra/netguard"
)

var surfaceFetchCheckURL = func(ctx context.Context, rawURL string) error {
	allowHost, allowNets := browserReachAllowance(ctx)
	return netguard.CheckURLScoped(rawURL, allowHost, allowNets)
}

func buildCaptureProxyTransport(proxyRaw, caCertPath string, disableKeepAlives bool) *http.Transport {
	transport := &http.Transport{DisableKeepAlives: disableKeepAlives}
	if pu, err := url.Parse(proxyRaw); err == nil && pu.Host != "" {
		transport.Proxy = http.ProxyURL(pu)
		if caCertPath != "" {
			if pem, rerr := os.ReadFile(caCertPath); rerr == nil {
				pool, perr := x509.SystemCertPool()
				if perr != nil {
					pool = x509.NewCertPool()
				}
				if pool.AppendCertsFromPEM(pem) {
					transport.TLSClientConfig = &tls.Config{RootCAs: pool}
				}
			}
		}
	}
	return transport
}

// configureSurfaceFetch wires map_surface's egress fetcher through the capture proxy,
// using a browser-shaped user agent: the target WAF rejects scanner fingerprints
// (ffuf's default UA was 100% rejected on the live target) while browser/curl shapes
// passed. Bodies are capped so one bundle cannot exhaust memory.
func configureSurfaceFetch(m *Manager) {
	if m == nil || m.Traffic() == nil {
		agent.SurfaceFetch = nil
		agent.SurfaceFetchHeaders = nil
		return
	}
	store := m.Traffic()
	globalTransport := buildCaptureProxyTransport(store.ProxyAddr(), store.CACertPath(), false)
	checkRedirect := func(r *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		return surfaceFetchCheckURL(r.Context(), r.URL.String())
	}
	globalClient := &http.Client{
		Transport:     globalTransport,
		Timeout:       30 * time.Second,
		CheckRedirect: checkRedirect,
	}
	clientForCtx := func(ctx context.Context) *http.Client {
		if taskID := agent.RunInfoFrom(ctx).TaskID; taskID > 0 {
			if addr, ca, ok := m.TaskProxy(taskID); ok && addr != "" {
				return &http.Client{
					Transport:     buildCaptureProxyTransport("http://"+addr, ca, true),
					Timeout:       30 * time.Second,
					CheckRedirect: checkRedirect,
				}
			}
			if signed := m.CaptureProxyURLForTask(taskID, false); signed != "" {
				return &http.Client{
					Transport:     buildCaptureProxyTransport(signed, store.CACertPath(), true),
					Timeout:       30 * time.Second,
					CheckRedirect: checkRedirect,
				}
			}
		}
		return globalClient
	}
	const maxBody = 8 << 20
	fetch := func(ctx context.Context, rawURL string, extra map[string]string) (int, string, []byte, map[string][]string, error) {
		if err := surfaceFetchCheckURL(ctx, rawURL); err != nil {
			return 0, "", nil, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, "", nil, nil, err
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36")
		req.Header.Set("Accept", "*/*")
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		resp, err := clientForCtx(ctx).Do(req)
		if err != nil {
			return 0, "", nil, nil, err
		}
		defer resp.Body.Close()
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		if rerr != nil {
			return resp.StatusCode, resp.Header.Get("Content-Type"), body, resp.Header, fmt.Errorf("read body: %w", rerr)
		}
		return resp.StatusCode, resp.Header.Get("Content-Type"), body, resp.Header, nil
	}
	agent.SurfaceFetch = func(ctx context.Context, rawURL string) (int, string, []byte, error) {
		st, ct, body, _, err := fetch(ctx, rawURL, nil)
		return st, ct, body, err
	}
	agent.SurfaceFetchHeaders = fetch
}
