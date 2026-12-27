package tool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/html"
	"obsidra-sdk/permission"
)

// WebFetchConfig tunes the network behavior of a WebFetch tool.
type WebFetchConfig struct {
	// Proxy, when set, routes requests through this http(s) proxy URL. Empty = direct.
	Proxy string
	// URLPolicy, when set, is consulted before every fetch. A non-nil error
	// refuses the URL (the host installs obsidra/netguard here so an agent cannot
	// be used as a proxy into private ranges or cloud metadata).
	URLPolicy func(rawURL string) error
	// UserAgent overrides the User-Agent header. Empty uses one random entry from
	// UserAgents when the host supplied a pool, then OBSIDRA_HTTP_USER_AGENT,
	// then the common Chrome identity.
	UserAgent string
	// UserAgents is a pool of browser identities; each request picks one so
	// assessment traffic does not advertise a single fingerprint.
	UserAgents []string
	// Proxies is a pool of proxy URLs; each request picks one round-robin so
	// traffic is spread over egress points instead of pinning one address.
	Proxies []string
	// CACert, when set, is a path to a PEM CA certificate added to the system
	// trust pool. This lets WebFetch *verify* HTTPS fetched through a MITM/recording
	// proxy that re-signs certificates with its own CA — the proper alternative to
	// InsecureTLS, keeping verification on for every other connection. Preferred
	// over InsecureTLS; ignored when InsecureTLS is set.
	CACert string
	// InsecureTLS skips TLS certificate verification entirely (equivalent to
	// curl -k). A blunt fallback when no CA cert is available; prefer CACert.
	InsecureTLS bool
	// DialContext, when set, overrides the transport dialer. When nil and a
	// URLPolicy is wired, direct (non-proxy) connections use the validating
	// dialer (GD-11): it resolves the name, refuses blocked IPs, and dials
	// the validated address — closing the check-time/dial-time DNS rebinding
	// gap. The SDK cannot import obsidra/netguard (module boundary), so the
	// blocked categories mirror netguard.BlockedIP; keep them in sync.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// TransportWrapper, when set, wraps the fetch transport (e.g. with the
	// host's egress governor from obsidra/egress: per-host pacing, backoff and
	// bot-checkpoint detection). The SDK module cannot import the host module,
	// so the host injects it; nil leaves fetching unchanged. Wrapping resolves
	// the current governor per request when the wrapper is egress.Dynamic-based.
	TransportWrapper func(http.RoundTripper) http.RoundTripper
}

// NewWebFetch builds the WebFetch tool: fetches a URL over HTTP(S) and returns
// its content as Markdown (HTML is parsed and rendered; non-HTML is returned
// as-is). With extract=true it also appends a RECON section that preserves the
// signal HTML→Markdown normally discards — comments, <script> sources, inline
// endpoints, forms/inputs (including hidden) and meta tags — useful for security
// reconnaissance. cfg optionally routes requests through a proxy and/or skips
// TLS verification (see WebFetchConfig). It is network-facing, so it is not part
// of DefaultTools and requires permission to run.
func NewWebFetch(cfg WebFetchConfig) CoreTool {
	return Build(Spec{
		Name:        "WebFetch",
		Description: "Fetches an HTTP(S) HTML page, documentation page, or API response and returns it as Markdown. Do not use this tool for static assets, including JavaScript, CSS, source maps, images, fonts, audio, or video—even if their URLs are found in a fetched page or explicitly requested. Fetch the owning page instead. Set `extract=true` to list comments, scripts, stylesheets, endpoints, forms, links, and meta tags. Listed asset URLs are for inspection only and must not be fetched. Large responses may be truncated. This makes an external network request.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":     map[string]any{"type": "string", "description": "The absolute http(s) URL to fetch. JS/CSS/static-asset suffix URLs are not allowed."},
				"extract": map[string]any{"type": "boolean", "description": "When true, append a RECON section preserving HTML comments, <script src>, inline-script endpoints, forms/inputs (including hidden), links and meta tags. Default false."},
			},
			"required": []any{"url"},
		},
		// Network access is open-world: require approval rather than auto-allow.
		Permissions: func(_ context.Context, input json.RawMessage, _ permission.Context) permission.Decision {
			var in struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(input, &in)
			return permission.AskUser("fetch external URL: " + in.URL)
		},
		Run: webFetchRunner(cfg),
	})
}

const maxFetchBytes = 2 << 20 // 2 MiB

const defaultWebFetchUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

func resolveWebFetchUserAgent(explicit string, pool []string) string {
	if explicit = strings.TrimSpace(explicit); explicit != "" {
		return explicit
	}
	if len(pool) > 0 {
		// Keep one stable identity across fetches. Per-request UA rotation
		// matches the ARTEX web-scan diversity signature.
		return pool[0]
	}
	if userAgent, ok := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT"); ok {
		return userAgent
	}
	return defaultWebFetchUserAgent
}

func applyWebFetchUserAgent(req *http.Request, explicit string, pool []string) {
	for name := range req.Header {
		if strings.EqualFold(name, "User-Agent") {
			return
		}
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set("User-Agent", resolveWebFetchUserAgent(explicit, pool))
}

// newFetchClient returns an HTTP client honoring the proxy / TLS config and the
// egress policy on EVERY hop, not just the first URL.
//
// The URL policy used to be consulted once, before the first request, while Go's
// default redirect policy followed up to ten hops unchecked - so a public page
// could answer 302 and send the fetch to cloud metadata or an internal service
// the policy refuses when asked directly.
func newFetchClient(cfg WebFetchConfig) *http.Client {
	client := newFetchTransportClient(cfg)
	client.CheckRedirect = fetchRedirectPolicy(cfg.URLPolicy)
	return client
}

// fetchRedirectPolicy refuses a redirect target the URL policy blocks and keeps
// Go's ten-hop cap, which a custom CheckRedirect otherwise replaces.
func fetchRedirectPolicy(policy func(string) error) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if policy != nil {
			if err := policy(req.URL.String()); err != nil {
				return fmt.Errorf("redirect to %s refused: %w", req.URL.Host, err)
			}
		}
		// Go strips Authorization and Cookie when the host changes but forwards
		// every other header, which would hand an operator header (an API key,
		// say) to the redirect target.
		if len(via) > 0 && !strings.EqualFold(via[len(via)-1].URL.Host, req.URL.Host) {
			for name := range req.Header {
				switch strings.ToLower(name) {
				case "user-agent", "accept", "accept-encoding", "accept-language":
					continue
				default:
					req.Header.Del(name)
				}
			}
		}
		return nil
	}
}

// errTransport fails every request with a fixed configuration error. GD-17:
// a malformed proxy URL or an unloadable CA file must hard-fail the fetch;
// the previous code silently dropped the proxy/CA and dialed direct.
type errTransport struct{ err error }

func (t errTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, t.err }

// newFetchTransportClient builds the client without a redirect policy.
// Configuration failures (bad proxy URL, unreadable/unparseable CA) yield an
// erroring transport rather than a silent direct dial (GD-17).
func newFetchTransportClient(cfg WebFetchConfig) *http.Client {
	tr := &http.Transport{}
	if cfg.Proxy == "" && cfg.URLPolicy == nil {
		tr.Proxy = http.ProxyFromEnvironment // standalone SDK behavior, unchanged
	}
	if cfg.Proxy != "" {
		pu, err := url.Parse(cfg.Proxy)
		if err != nil || pu.Scheme == "" || pu.Host == "" {
			return &http.Client{Transport: errTransport{fmt.Errorf("invalid proxy URL %q: %v", cfg.Proxy, err)}}
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	switch {
	case cfg.InsecureTLS:
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	case cfg.CACert != "":
		// Trust the proxy's CA in addition to the system roots, so certs it
		// re-signs verify while every other connection stays fully checked.
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return &http.Client{Transport: errTransport{fmt.Errorf("load CA cert %q: %w", cfg.CACert, err)}}
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return &http.Client{Transport: errTransport{fmt.Errorf("CA cert %q contains no PEM certificates", cfg.CACert)}}
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	switch {
	case cfg.DialContext != nil:
		tr.DialContext = cfg.DialContext
	case cfg.Proxy == "" && cfg.URLPolicy != nil:
		// GD-11: validating dial for direct fetches under an egress policy.
		// Proxied fetches dial the operator's proxy (often a private recording
		// gateway by design) and check the target via URLPolicy instead.
		tr.DialContext = validatingDialContext
	}
	client := &http.Client{Transport: tr}
	if cfg.TransportWrapper != nil {
		client.Transport = cfg.TransportWrapper(tr)
	}
	return client
}

// blockedFetchIP mirrors obsidra/netguard.BlockedIP categories (the SDK module
// cannot import the parent module): unspecified, loopback, link-local,
// multicast, RFC1918 private, 0/8, CGNAT 100.64/10, the Azure wire-server
// / IETF protocol-assignment metadata literals, the Tailscale management
// overlay fd7a:115c:a1e0::/48, and NAT64 (64:ff9b::/96) / 6to4 (2002::/16)
// spellings of any blocked IPv4 address (incl. 100.100.100.200 metadata).
func blockedFetchIP(ip net.IP) (string, bool) {
	if ip == nil {
		return "", false
	}
	if reason, blocked := blockedEmbeddedFetchIP(ip); blocked {
		return reason, true
	}
	switch {
	case ip.IsUnspecified():
		return "unspecified address", true
	case ip.IsLoopback():
		return "loopback address", true
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local address", true
	case ip.IsInterfaceLocalMulticast(), ip.IsMulticast():
		return "multicast address", true
	case ip.IsPrivate():
		return "private address", true
	case ip.To4() != nil && ip.To4()[0] == 0:
		return "this-network address", true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return "carrier-grade NAT address", true
		}
		switch {
		case v4[0] == 168 && v4[1] == 63 && v4[2] == 129 && v4[3] == 16:
			return "cloud metadata endpoint (Azure wire server)", true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0 && v4[3] == 192:
			return "IETF protocol assignment address", true
		}
	}
	return "", false
}

// blockedEmbeddedFetchIP is the SDK mirror of netguard.blockedEmbeddedIP:
// Tailscale fd7a:115c:a1e0::/48, and NAT64 64:ff9b::/96 / 6to4 2002::/16 forms
// whose embedded IPv4 address blockedFetchIP refuses. A public embedded
// address stays allowed.
func blockedEmbeddedFetchIP(ip net.IP) (string, bool) {
	if ip.To4() != nil {
		return "", false
	}
	b := ip.To16()
	if b == nil {
		return "", false
	}
	if b[0] == 0xfd && b[1] == 0x7a && b[2] == 0x11 && b[3] == 0x5c && b[4] == 0xa1 && b[5] == 0xe0 {
		return "Tailscale management address", true
	}
	embedded := func(v4 net.IP) (string, bool) {
		if reason, blocked := blockedFetchIP(v4); blocked {
			return reason, true
		}
		return "", false
	}
	if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
		if reason, blocked := embedded(net.IPv4(b[12], b[13], b[14], b[15])); blocked {
			return "NAT64-embedded " + reason, true
		}
		return "", false
	}
	if b[0] == 0x20 && b[1] == 0x02 {
		if reason, blocked := embedded(net.IPv4(b[2], b[3], b[4], b[5])); blocked {
			return "6to4-embedded " + reason, true
		}
	}
	return "", false
}

// validatingDialContext resolves addr's host, refuses the dial when ANY
// resolved address is blocked (fail closed on resolution error or an empty
// result), and dials a validated IP directly. TLS ServerName still comes
// from the URL host because http.Transport derives it from the addr passed
// to DialContext, not from the IP we connect to.
func validatingDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("validating dial: bad address %q: %w", addr, err)
	}
	if ip := net.ParseIP(host); ip != nil {
		if reason, blocked := blockedFetchIP(ip); blocked {
			return nil, fmt.Errorf("refusing to dial %s: %s", host, reason)
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("validating dial: resolve %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("validating dial: resolve %s: no addresses", host)
	}
	for _, a := range addrs {
		if reason, blocked := blockedFetchIP(a.IP); blocked {
			return nil, fmt.Errorf("refusing to dial %s: it resolves to %s (%s)", host, a.IP, reason)
		}
	}
	d := &net.Dialer{Timeout: 30 * time.Second}
	var lastErr error
	for _, a := range addrs {
		target := net.JoinHostPort(a.IP.String(), port)
		if a.Zone != "" {
			// JoinHostPort strips/keeps zone only on the literal form; rebuild.
			target = net.JoinHostPort(a.IP.String()+"%"+a.Zone, port)
		}
		conn, derr := d.DialContext(ctx, network, target)
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

// proxyLikelyErr reports whether a fetch error looks proxy-caused. Retained
// for callers/tests that classify errors; it no longer drives any retry —
// GD-17 removed the direct fallback it used to trigger.
func proxyLikelyErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, n := range []string{"no such host", "context canceled", "context deadline", "timeout"} {
		if strings.Contains(s, n) {
			return false
		}
	}
	for _, p := range []string{
		"eof", "connection reset", "connection refused", "proxyconnect",
		"broken pipe", "forcibly closed", "malformed", "http2", "http/2",
		"tls:", "protocol error",
	} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// staticAssetExts are file extensions WebFetch refuses: linked resources (scripts,
// styles, source maps, images, fonts, media, wasm) that are not page content.
var staticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".wasm": true, ".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
}

// staticAssetExt returns the offending extension (with dot) if rawURL points at a
// static asset, or "" otherwise. The query string and fragment are ignored, so
// "/app.js?v=3" is still caught.
func staticAssetExt(rawURL string) string {
	path := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		path = u.Path
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:] // last segment only
	}
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 {
		return ""
	}
	if ext := strings.ToLower(path[dot:]); staticAssetExts[ext] {
		return ext
	}
	return ""
}

func webFetchRunner(cfg WebFetchConfig) func(context.Context, json.RawMessage, *ToolContext) (Result, error) {
	proxies := cfg.Proxies
	if len(proxies) == 0 && cfg.Proxy != "" {
		proxies = []string{cfg.Proxy}
	}
	clients := make([]*http.Client, 0, len(proxies))
	for _, proxy := range proxies {
		clients = append(clients, newFetchClient(WebFetchConfig{Proxy: proxy, CACert: cfg.CACert, InsecureTLS: cfg.InsecureTLS, URLPolicy: cfg.URLPolicy, DialContext: cfg.DialContext, TransportWrapper: cfg.TransportWrapper}))
	}
	if len(clients) == 0 {
		clients = []*http.Client{newFetchClient(WebFetchConfig{CACert: cfg.CACert, InsecureTLS: cfg.InsecureTLS, URLPolicy: cfg.URLPolicy, DialContext: cfg.DialContext, TransportWrapper: cfg.TransportWrapper})}
	}
	var rotate atomic.Uint64
	// GD-17: there is deliberately NO direct retry. A proxy-shaped failure
	// used to fall back to an unrecorded, unsanitized direct dial, bypassing
	// the egress gateway that exists precisely so fetches are captured and
	// policy-checked. Proxy failures now surface as errors; retrying is the
	// operator's/model's decision, through the proxy, never around it.
	return func(ctx context.Context, input json.RawMessage, _ *ToolContext) (Result, error) {
		var in struct {
			URL     string `json:"url"`
			Extract bool   `json:"extract"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return Result{}, err
		}
		if !strings.HasPrefix(in.URL, "http://") && !strings.HasPrefix(in.URL, "https://") {
			return Errorf("Error: url must start with http:// or https://"), nil
		}
		if ext := staticAssetExt(in.URL); ext != "" {
			return Errorf("Error: WebFetch does not fetch static assets (" + ext + " file). It reads HTML pages, documentation, and API responses — not linked resources like scripts, styles, images, or fonts. Fetch the page that references this asset instead."), nil
		}
		if cfg.URLPolicy != nil {
			if err := cfg.URLPolicy(in.URL); err != nil {
				return Errorf("Error: " + err.Error()), nil
			}
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, in.URL, nil)
		if err != nil {
			return Errorf("Error: " + err.Error()), nil
		}
		applyWebFetchUserAgent(req, cfg.UserAgent, cfg.UserAgents)
		client := clients[int((rotate.Add(1)-1)%uint64(len(clients)))]
		resp, err := client.Do(req)
		if err != nil {
			return Errorf("Error fetching URL: " + err.Error()), nil
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes))

		header := fmt.Sprintf("[%d %s] %s\n", resp.StatusCode, http.StatusText(resp.StatusCode), in.URL)
		// Cheap fingerprint signal that HTML→Markdown would otherwise hide.
		if sv := resp.Header.Get("Server"); sv != "" {
			header += "Server: " + sv + "\n"
		}
		if xp := resp.Header.Get("X-Powered-By"); xp != "" {
			header += "X-Powered-By: " + xp + "\n"
		}

		var out string
		if strings.Contains(strings.ToLower(resp.Header.Get("content-type")), "html") {
			doc, perr := html.Parse(strings.NewReader(string(body)))
			if perr != nil { // html.Parse is lenient; this is effectively unreachable
				out = string(body)
			} else {
				out = htmlToMarkdown(doc)
				if in.Extract {
					if recon := extractRecon(doc); recon != "" {
						out += "\n\n" + recon
					}
				}
			}
		} else {
			out = string(body)
		}
		return Text(truncate(header+strings.TrimSpace(out), 50000)), nil
	}
}

var (
	reWS         = regexp.MustCompile(`[ \t]+`)
	reLineTrim   = regexp.MustCompile(` *\n *`) // strip spaces hugging a newline
	reBlankLines = regexp.MustCompile(`\n{2,}`) // collapse blank lines → one newline
	// reEndpoint matches quoted absolute URLs and root-relative paths in inline JS.
	reEndpoint = regexp.MustCompile("[\"'`](https?://[^\"'`\\s]+|/[A-Za-z0-9._~$&'()*+,;=:@%/?#\\[\\]-]{2,})[\"'`]")
)

// skipMarkdown are elements whose subtree carries no readable prose.
var skipMarkdown = map[string]bool{"script": true, "style": true, "noscript": true, "svg": true, "template": true}

// htmlToMarkdown renders the visible content of a parsed document as Markdown.
// Text nodes are already entity-decoded by the parser, so no unescaping is needed.
func htmlToMarkdown(doc *html.Node) string {
	var b strings.Builder
	renderNode(&b, doc)
	s := reWS.ReplaceAllString(b.String(), " ")
	s = reLineTrim.ReplaceAllString(s, "\n")   // drop indentation / trailing spaces per line
	s = reBlankLines.ReplaceAllString(s, "\n") // no blank lines — compact, token-lean output
	return strings.TrimSpace(s)
}

func renderNode(b *strings.Builder, n *html.Node) {
	switch n.Type {
	case html.TextNode:
		b.WriteString(strings.ReplaceAll(n.Data, "\n", " "))
		return
	case html.ElementNode:
		if skipMarkdown[n.Data] {
			return
		}
	default:
		if n.Type != html.DocumentNode {
			return
		}
	}
	tag := ""
	if n.Type == html.ElementNode {
		tag = n.Data
	}
	switch tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		b.WriteString("\n\n" + strings.Repeat("#", int(tag[1]-'0')) + " ")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "title":
		b.WriteString("\n\n# ")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
		b.WriteString("\n\n")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "br":
		b.WriteString("\n")
	case "hr":
		b.WriteString("\n\n---\n\n")
	case "li":
		b.WriteString("\n- ")
		renderChildren(b, n)
	case "a":
		var inner strings.Builder
		renderChildren(&inner, n)
		text := strings.TrimSpace(inner.String())
		if href := attr(n, "href"); href != "" && text != "" {
			fmt.Fprintf(b, "[%s](%s)", text, href)
		} else {
			b.WriteString(text)
		}
	case "img":
		if src := attr(n, "src"); src != "" {
			fmt.Fprintf(b, "![%s](%s)", attr(n, "alt"), src)
		}
	case "strong", "b":
		b.WriteString("**")
		renderChildren(b, n)
		b.WriteString("**")
	case "em", "i":
		b.WriteString("*")
		renderChildren(b, n)
		b.WriteString("*")
	case "code":
		b.WriteString("`")
		renderChildren(b, n)
		b.WriteString("`")
	case "pre":
		var inner strings.Builder
		textOnly(&inner, n)
		b.WriteString("\n\n```\n" + strings.TrimSpace(inner.String()) + "\n```\n\n")
	default:
		renderChildren(b, n)
	}
}

func renderChildren(b *strings.Builder, n *html.Node) {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		renderNode(b, c)
	}
}

// extractRecon walks the document for security-relevant signal that Markdown
// rendering drops: comments, script sources, inline endpoints, forms, meta, links.
func extractRecon(doc *html.Node) string {
	var comments, scriptSrcs, inlineEndpoints, forms, metas, links []string
	seenLink := map[string]bool{}

	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.CommentNode:
			if c := oneLine(n.Data, 300); c != "" {
				comments = append(comments, c)
			}
		case html.ElementNode:
			switch n.Data {
			case "script":
				if src := attr(n, "src"); src != "" {
					scriptSrcs = append(scriptSrcs, src)
				} else {
					var body strings.Builder
					textOnly(&body, n)
					for _, m := range reEndpoint.FindAllStringSubmatch(body.String(), 40) {
						inlineEndpoints = append(inlineEndpoints, m[1])
					}
				}
			case "form":
				forms = append(forms, describeForm(n))
			case "meta":
				name := attr(n, "name")
				if name == "" {
					name = attr(n, "property")
				}
				if content := attr(n, "content"); name != "" && content != "" {
					metas = append(metas, name+"="+oneLine(content, 120))
				}
			case "a", "link":
				if h := attr(n, "href"); h != "" && !seenLink[h] {
					seenLink[h] = true
					links = append(links, h)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	var b strings.Builder
	b.WriteString("=== RECON ===")
	reconSection(&b, "COMMENTS", comments)
	reconSection(&b, "SCRIPTS (src)", dedup(scriptSrcs))
	reconSection(&b, "INLINE ENDPOINTS", dedup(inlineEndpoints))
	reconSection(&b, "FORMS", forms)
	reconSection(&b, "META", metas)
	reconSection(&b, "LINKS", capSlice(links, 100))
	if b.Len() == len("=== RECON ===") {
		return "" // nothing worth reporting
	}
	return b.String()
}

// describeForm summarizes a <form> as "METHOD action → name(type[=value]) …".
// Hidden inputs keep their value (CSRF tokens, parameter defaults matter in recon).
func describeForm(form *html.Node) string {
	method := strings.ToUpper(attr(form, "method"))
	if method == "" {
		method = "GET"
	}
	var inputs []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "input", "textarea", "select":
				typ := attr(n, "type")
				if typ == "" {
					typ = n.Data
				}
				desc := attr(n, "name") + "(" + typ
				if typ == "hidden" {
					if v := attr(n, "value"); v != "" {
						desc += "=" + oneLine(v, 60)
					}
				}
				inputs = append(inputs, desc+")")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return fmt.Sprintf("%s %s → %s", method, attr(form, "action"), strings.Join(inputs, " "))
}

// --- small helpers ---

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func textOnly(b *strings.Builder, n *html.Node) {
	if n.Type == html.TextNode {
		b.WriteString(n.Data)
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		textOnly(b, c)
	}
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func reconSection(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	b.WriteString("\n\n## " + title + "\n")
	for _, it := range items {
		b.WriteString("- " + it + "\n")
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func capSlice(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n:n], fmt.Sprintf("… (%d more)", len(in)-n))
}
