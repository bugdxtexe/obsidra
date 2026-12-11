package db

import (
	"fmt"
	"strings"
)

// escapeLikePattern backslash-escapes LIKE/ILIKE metacharacters (DB-14) so a
// user-supplied search value can never act as a wildcard: \ -> \\, % -> \%,
// _ -> \_. Pair with ESCAPE '\' (PostgreSQL's default) in the query.
func escapeLikePattern(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// likeContains builds the "%value%" pattern argument for a substring ILIKE
// on an already-escaped-as-literal value.
func likeContains(s string) string {
	return "%" + escapeLikePattern(s) + "%"
}

// stringArray scans a Postgres text[] value delivered by pgx stdlib through
// database/sql, where arrays arrive in their text form ("{idor,ssrf}") instead
// of decoding into a slice. canonical_surface_matrix returned the raw scan error
// on 55/144 live calls before this type existed.
//
// The columns scanned with it are written by this package from plain class and
// sample strings, so elements never contain NULL markers; quoted elements with
// escapes are handled because Postgres quotes any element containing { } " , or
// whitespace.
type stringArray []string

// Scan implements sql.Scanner.
func (a *stringArray) Scan(src any) error {
	switch v := src.(type) {
	case nil:
		*a = nil
		return nil
	case string:
		return a.parse(v)
	case []byte:
		return a.parse(string(v))
	case []string:
		*a = v
		return nil
	default:
		return fmt.Errorf("stringArray: unsupported source type %T", src)
	}
}

func (a *stringArray) parse(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || s == "{}" {
		*a = []string{}
		return nil
	}
	if len(s) < 2 || s[0] != '{' || s[len(s)-1] != '}' {
		return fmt.Errorf("stringArray: malformed array literal %q", s)
	}
	body := s[1 : len(s)-1]
	out := []string{}
	var cur strings.Builder
	quoted := false
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case c == '\\' && i+1 < len(body):
			i++
			cur.WriteByte(body[i])
		case c == '"':
			quoted = !quoted
		case c == ',' && !quoted:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	out = append(out, cur.String())
	*a = out
	return nil
}
