package server

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"obsidra/traffic"
)

// trafficHAR exports recorded exchanges as a HAR 1.2 document. This is the
// portable evidence format; replay stays a separate operation because a HAR
// import/export must not send traffic by itself.
func (s *Server) getTrafficHAR(w http.ResponseWriter, r *http.Request) {
	if !s.m.TrafficEnabled() {
		writeErr(w, 404, "traffic disabled")
		return
	}
	tr := s.m.traffic
	if tr == nil {
		writeErr(w, 503, "traffic store unavailable")
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		fmt.Sscanf(raw, "%d", &limit)
	}
	if limit < 1 || limit > 500 {
		limit = 100
	}
	rows, _, err := tr.Page(trafficPageQuery(r.URL.Query().Get("host")), 0, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	entries := make([]map[string]any, 0, len(rows))
	for _, row := range rows {
		rawReq, rawResp, err := tr.Get(row.ID)
		if err != nil {
			continue
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawReq)))
		if err != nil {
			continue
		}
		reqBody, _ := io.ReadAll(io.LimitReader(req.Body, 4<<20))
		req.Body.Close()
		resp, err := http.ReadResponse(bufio.NewReader(strings.NewReader(rawResp)), req)
		if err != nil {
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		reqHeaders := harHeaders(req.Header)
		respHeaders := harHeaders(resp.Header)
		entries = append(entries, map[string]any{
			"startedDateTime": time.Unix(row.TS, 0).UTC().Format(time.RFC3339Nano),
			"time":            0,
			"request": map[string]any{
				"method": row.Method, "url": row.URL,
				"httpVersion": "HTTP/1.1", "headers": reqHeaders,
				"queryString": []any{}, "cookies": []any{},
				"headersSize": -1, "bodySize": len(reqBody),
				"postData": map[string]any{"mimeType": req.Header.Get("Content-Type"), "text": string(reqBody)},
			},
			"response": map[string]any{
				"status": row.Status, "statusText": http.StatusText(row.Status),
				"httpVersion": "HTTP/1.1", "headers": respHeaders,
				"cookies": []any{}, "content": map[string]any{
					"size": len(respBody), "mimeType": resp.Header.Get("Content-Type"), "text": string(respBody),
				},
				"redirectURL": resp.Header.Get("Location"), "headersSize": -1, "bodySize": len(respBody),
			},
			"cache":   map[string]any{},
			"timings": map[string]any{"send": 0, "wait": 0, "receive": 0},
		})
	}
	out := map[string]any{"log": map[string]any{"version": "1.2", "creator": map[string]any{"name": "obsidra", "version": "1"}, "entries": entries}}
	writeJSON(w, 200, out)
}

func harHeaders(h http.Header) []map[string]string {
	out := make([]map[string]string, 0, len(h))
	for k, vs := range h {
		for _, v := range vs {
			out = append(out, map[string]string{"name": k, "value": v})
		}
	}
	return out
}

func trafficPageQuery(host string) traffic.PageQuery {
	return traffic.PageQuery{Host: host}
}

// replayTraffic re-sends one recorded request through the recording proxy, so
// the replay itself is captured as new evidence. It is deliberately narrow:
// no rewrite rules yet, no silent body mutation.
func (s *Server) replayTraffic(w http.ResponseWriter, r *http.Request) {
	if !s.m.TrafficEnabled() {
		writeErr(w, 404, "traffic disabled")
		return
	}
	tr := s.m.traffic
	if tr == nil {
		writeErr(w, 503, "traffic store unavailable")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "traffic id required")
		return
	}
	rawReq, _, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(rawReq)))
	if err != nil {
		writeErr(w, 400, "recorded request is not parseable: "+err.Error())
		return
	}
	body, _ := io.ReadAll(io.LimitReader(req.Body, 8<<20))
	req.Body.Close()
	target := req.URL
	if !target.IsAbs() {
		target = &url.URL{Scheme: "https", Host: req.Host, Path: req.URL.Path, RawQuery: req.URL.RawQuery}
	}
	out, err := http.NewRequest(req.Method, target.String(), bytes.NewReader(body))
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	out.Header = req.Header.Clone()
	out.Host = req.Host
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	proxyAddr := s.m.ProxyAddr()
	if owner, exists, oerr := tr.ExchangeOwnership(r.Context(), id); oerr == nil && exists && owner > 0 {
		proxyAddr = tr.TaskProxyURL(proxyAddr, owner, false)
	}
	if proxyAddr != "" {
		if u, err := url.Parse(proxyAddr); err == nil {
			transport.Proxy = http.ProxyURL(u)
		}
	}
	client := &http.Client{Transport: transport, Timeout: 45 * time.Second}
	resp, err := client.Do(out)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	writeJSON(w, 200, map[string]any{
		"traffic_id": id, "status": resp.StatusCode, "headers": resp.Header,
		"body": string(respBody), "body_len": len(respBody),
	})
}
