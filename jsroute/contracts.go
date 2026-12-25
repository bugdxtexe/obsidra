package jsroute

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"golang.org/x/net/publicsuffix"
)

var (
	sourceMapURLRe   = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"]+)`)
	lazyJSRefRe      = regexp.MustCompile(`["'\x60]([^"'\x60\s]{2,260}\.(?:js|mjs)(?:\?[^"'\x60\s]{0,80})?)["'\x60]`)
	bodyObjLiteralRe = regexp.MustCompile(`(?s)(?:JSON\.stringify\s*\(\s*\{|,\s*\{)([^{}]{2,320})\}`)
	jsObjKeyRe       = regexp.MustCompile(`(?:^|[,{]\s*)(?:["']([A-Za-z_][A-Za-z0-9_.-]{1,40})["']|([A-Za-z_][A-Za-z0-9_]{1,40}))\s*:`)
)

// ExtractLazyChunkAndMapURLs finds lazy-loaded JS/MJS chunk references (dynamic
// import(), Next.js/Vite/Webpack chunk paths) and sourceMappingURL declarations,
// resolving them relative to bundleURL.
func ExtractLazyChunkAndMapURLs(js []byte, bundleURL string) []string {
	base, err := url.Parse(strings.TrimSpace(bundleURL))
	if err != nil || base.Scheme == "" || base.Host == "" {
		return nil
	}
	seen := map[string]bool{base.String(): true}
	var out []string
	addRef := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || strings.HasPrefix(ref, "data:") || strings.ContainsAny(ref, "${} \t\n") {
			return
		}
		u, uerr := base.Parse(ref)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		u.Fragment = ""
		full := u.String()
		if seen[full] {
			return
		}
		seen[full] = true
		out = append(out, full)
	}

	for _, m := range lazyJSRefRe.FindAllSubmatch(js, 200) {
		if len(m) == 2 {
			ref := string(m[1])
			// Skip bare module names without path/dot prefix unless clearly a chunk filename.
			if strings.Contains(ref, "/") || strings.HasPrefix(ref, ".") || strings.Contains(ref, "chunk") || strings.Contains(ref, "bundle") {
				addRef(ref)
			}
		}
	}
	for _, m := range sourceMapURLRe.FindAllSubmatch(js, 4) {
		if len(m) == 2 {
			addRef(string(m[1]))
		}
	}
	return out
}

// inferCallSiteBodyParams extracts likely JSON body parameter names from
// JSON.stringify({...}) or axios.post/put/patch(url, {...}) near a route match.
func inferCallSiteBodyParams(js []byte, matchEnd int, method string) []string {
	if method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" {
		return nil
	}
	end := matchEnd + 360
	if end > len(js) {
		end = len(js)
	}
	window := js[matchEnd:end]
	m := bodyObjLiteralRe.FindSubmatch(window)
	if len(m) != 2 {
		return nil
	}
	bodyInner := string(m[1])
	reserved := map[string]bool{
		"method": true, "headers": true, "credentials": true, "mode": true,
		"cache": true, "redirect": true, "signal": true, "body": true,
		"params": true, "timeout": true, "responseType": true, "withCredentials": true,
	}
	seen := map[string]bool{}
	var out []string
	for _, km := range jsObjKeyRe.FindAllStringSubmatch(bodyInner, 25) {
		k := km[1]
		if k == "" {
			k = km[2]
		}
		k = strings.TrimSpace(k)
		if k == "" || reserved[k] || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// maxSourceMapRawBytes caps a raw .js.map payload before any JSON decoding
// (TR-23): an oversized map is rejected whole instead of being unmarshaled
// and only capped afterwards.
const maxSourceMapRawBytes = 8 << 20

// ExtractSourceMapContentRoutes extracts routes from embedded sourcesContent
// inside a standard v3 .js.map JSON payload.
func ExtractSourceMapContentRoutes(rawMap []byte, defaultHost, mapPath string) []RouteSpec {
	if len(rawMap) > maxSourceMapRawBytes {
		return nil
	}
	var sm struct {
		SourcesContent []string `json:"sourcesContent"`
	}
	if json.Unmarshal(rawMap, &sm) != nil || len(sm.SourcesContent) == 0 {
		return nil
	}
	var merged strings.Builder
	for _, src := range sm.SourcesContent {
		if strings.TrimSpace(src) == "" {
			continue
		}
		merged.WriteString(src)
		merged.WriteByte('\n')
		if merged.Len() > 4<<20 { // cap at 4MB per map
			break
		}
	}
	if merged.Len() == 0 {
		return nil
	}
	return ExtractRouteSpecs([]byte(merged.String()), defaultHost, mapPath)
}

// ExtractOpenAPIRouteSpecs parses OpenAPI 3.x and Swagger 2.0 JSON specifications
// into typed RouteSpecs preserving real HTTP verbs, path/query/header parameters,
// and JSON requestBody schema properties.
func ExtractOpenAPIRouteSpecs(body []byte, defaultHost string) []RouteSpec {
	var doc struct {
		OpenAPI  string `json:"openapi"`
		Swagger  string `json:"swagger"`
		Host     string `json:"host"`
		BasePath string `json:"basePath"`
		Servers  []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Parameters map[string]json.RawMessage `json:"parameters"`
			Schemas    map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if json.Unmarshal(body, &doc) != nil || (doc.OpenAPI == "" && doc.Swagger == "") || len(doc.Paths) == 0 {
		return nil
	}
	host := strings.ToLower(strings.TrimSpace(defaultHost))
	origin := host
	basePath := strings.TrimRight(strings.TrimSpace(doc.BasePath), "/")
	// TR-23: a host taken from the untrusted spec body may only override the
	// fetched origin when it IS the origin or a subdomain of it. A foreign
	// host (evil.example.net for an app.example.com bundle) is ignored whole,
	// including its base path.
	if doc.Host != "" {
		docHost := doc.Host
		if h, _, ok := strings.Cut(docHost, ":"); ok {
			docHost = h
		}
		docHost = strings.ToLower(strings.TrimSpace(docHost))
		if origin == "" || openAPIHostAllowed(docHost, origin) {
			host = docHost
		}
	}
	for _, srv := range doc.Servers {
		if u, err := url.Parse(strings.TrimSpace(srv.URL)); err == nil {
			srvHost := strings.ToLower(u.Hostname())
			if srvHost != "" && origin != "" && !openAPIHostAllowed(srvHost, origin) {
				continue // foreign server entry: not this origin's surface
			}
			if srvHost != "" {
				host = srvHost
			}
			if p := strings.TrimRight(u.Path, "/"); p != "" {
				basePath = p
			}
			break
		}
	}
	if host == "" {
		return nil
	}

	httpVerbs := map[string]bool{
		"get": true, "post": true, "put": true, "patch": true,
		"delete": true, "head": true, "options": true,
	}

	var out []RouteSpec
	for rawPath, methods := range doc.Paths {
		if !strings.HasPrefix(rawPath, "/") {
			continue
		}
		fullPath := basePath + rawPath
		for m, opRaw := range methods {
			ml := strings.ToLower(strings.TrimSpace(m))
			if !httpVerbs[ml] {
				continue
			}
			var op struct {
				Parameters  []json.RawMessage `json:"parameters"`
				RequestBody struct {
					Ref     string `json:"$ref"`
					Content map[string]struct {
						Schema struct {
							Ref        string         `json:"$ref"`
							Properties map[string]any `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			}
			_ = json.Unmarshal(opRaw, &op)
			// TR-23: resolve local $refs with a bounded walk (visited set
			// breaks cycles; unresolved/remote refs simply yield nothing).
			type param struct {
				Name string `json:"name"`
				In   string `json:"in"`
				Ref  string `json:"$ref"`
			}
			var resolveParam func(raw json.RawMessage, depth int) (param, bool)
			resolveParam = func(raw json.RawMessage, depth int) (param, bool) {
				var p param
				if json.Unmarshal(raw, &p) != nil {
					return p, false
				}
				if p.Ref == "" {
					return p, p.Name != ""
				}
				if depth <= 0 {
					return p, false
				}
				name, ok := strings.CutPrefix(p.Ref, "#/components/parameters/")
				if !ok {
					return p, false
				}
				target, ok := doc.Components.Parameters[name]
				if !ok {
					return p, false
				}
				return resolveParam(target, depth-1)
			}
			var schemaProps func(ref string, props map[string]any, depth int) map[string]any
			schemaProps = func(ref string, props map[string]any, depth int) map[string]any {
				if ref == "" || depth <= 0 {
					return props
				}
				name, ok := strings.CutPrefix(ref, "#/components/schemas/")
				if !ok {
					return props
				}
				raw, ok := doc.Components.Schemas[name]
				if !ok {
					return props
				}
				var sch struct {
					Ref        string         `json:"$ref"`
					Properties map[string]any `json:"properties"`
				}
				if json.Unmarshal(raw, &sch) != nil {
					return props
				}
				return schemaProps(sch.Ref, sch.Properties, depth-1)
			}
			spec := RouteSpec{
				Host:   host,
				Path:   fullPath,
				Method: strings.ToUpper(ml),
			}
			seenP := map[string]bool{}
			addP := func(name, loc string) {
				name = strings.TrimSpace(name)
				if name == "" || seenP[loc+"|"+name] {
					return
				}
				seenP[loc+"|"+name] = true
				spec.Params = append(spec.Params, map[string]any{"name": name, "location": loc})
			}
			for _, rawParam := range op.Parameters {
				pr, ok := resolveParam(rawParam, 3)
				if !ok {
					continue
				}
				loc := strings.ToLower(strings.TrimSpace(pr.In))
				if loc == "body" {
					loc = "json_path"
				}
				if loc == "" {
					loc = "query"
				}
				addP(pr.Name, loc)
			}
			for ct, media := range op.RequestBody.Content {
				loc := "json_path"
				if strings.Contains(strings.ToLower(ct), "multipart") {
					loc = "multipart"
				} else if strings.Contains(strings.ToLower(ct), "form") {
					loc = "form"
				}
				for prop := range schemaProps(media.Schema.Ref, media.Schema.Properties, 3) {
					addP(prop, loc)
				}
			}
			out = append(out, spec)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Host != out[j].Host {
			return out[i].Host < out[j].Host
		}
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

// openAPIHostAllowed reports whether a spec-declared host may stand in for
// the fetched origin (TR-23): exact match, a subdomain of the origin, or a
// sibling under the same registrable domain (the usual app.example.com →
// api.example.com shape). The registrable domain is resolved with the public
// suffix list, so a multi-label suffix such as co.uk is not mistaken for a
// parent: evil.co.uk is not a sibling of app.example.co.uk. A host from an
// unrelated domain named only by the untrusted body is never allowed.
func openAPIHostAllowed(docHost, origin string) bool {
	if docHost == "" || origin == "" {
		return false
	}
	docHost = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(docHost)), ".")
	origin = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(origin)), ".")
	if docHost == origin || strings.HasSuffix(docHost, "."+origin) {
		return true
	}
	docRegistrable, err := publicsuffix.EffectiveTLDPlusOne(docHost)
	if err != nil {
		return false
	}
	originRegistrable, err := publicsuffix.EffectiveTLDPlusOne(origin)
	if err != nil {
		return false
	}
	return docRegistrable == originRegistrable
}

// ExtractGraphQLIntrospectionRoutes turns a GraphQL __schema introspection JSON
// response into a typed POST RouteSpec carrying every query/mutation operation
// argument as a graphql input.
func ExtractGraphQLIntrospectionRoutes(body []byte, graphqlURL string) []RouteSpec {
	u, err := url.Parse(strings.TrimSpace(graphqlURL))
	if err != nil || u.Hostname() == "" {
		return nil
	}
	var doc struct {
		Data struct {
			Schema struct {
				QueryType    *struct{ Name string } `json:"queryType"`
				MutationType *struct{ Name string } `json:"mutationType"`
				Types        []struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &doc) != nil || len(doc.Data.Schema.Types) == 0 {
		return nil
	}
	rootTypes := map[string]bool{}
	if doc.Data.Schema.QueryType != nil && doc.Data.Schema.QueryType.Name != "" {
		rootTypes[doc.Data.Schema.QueryType.Name] = true
	}
	if doc.Data.Schema.MutationType != nil && doc.Data.Schema.MutationType.Name != "" {
		rootTypes[doc.Data.Schema.MutationType.Name] = true
	}
	if len(rootTypes) == 0 {
		return nil
	}

	var params []map[string]any
	seen := map[string]bool{}
	for _, t := range doc.Data.Schema.Types {
		if !rootTypes[t.Name] {
			continue
		}
		for _, f := range t.Fields {
			if strings.HasPrefix(f.Name, "__") {
				continue
			}
			if len(f.Args) == 0 {
				if !seen[f.Name] {
					seen[f.Name] = true
					params = append(params, map[string]any{"name": f.Name, "location": "graphql"})
				}
				continue
			}
			for _, a := range f.Args {
				key := f.Name + "." + a.Name
				if !seen[key] {
					seen[key] = true
					params = append(params, map[string]any{"name": key, "location": "graphql"})
				}
			}
		}
	}
	if len(params) == 0 {
		return nil
	}
	p := u.Path
	if p == "" {
		p = "/graphql"
	}
	return []RouteSpec{{
		Host:   strings.ToLower(u.Hostname()),
		Path:   p,
		Method: "POST",
		Params: params,
	}}
}
