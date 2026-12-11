package scannerparse

import "testing"

// TR-11: a requirements line whose operator has no version after it
// ("foo==", "bar>=") made FieldsFunc return an empty slice and the
// unchecked [0] panicked, killing the whole lockfile import on one
// malformed untrusted line.
func TestParseRequirementsEmptyVersionDoesNotPanic(t *testing.T) {
	deps := ParseLockfiles(map[string]string{
		"requirements.txt": "foo==\nbar>=\nbaz@\ngoodpkg==1.2.3\n",
	})
	byName := map[string]string{}
	for _, d := range deps {
		byName[d.Name] = d.Version
	}
	for _, name := range []string{"foo", "bar", "baz@"} {
		v, ok := byName[name]
		if !ok {
			t.Errorf("dep %q missing from %v", name, deps)
			continue
		}
		if v != "" {
			t.Errorf("dep %q version = %q, want empty", name, v)
		}
	}
	if v := byName["goodpkg"]; v != "1.2.3" {
		t.Errorf("goodpkg version = %q, want 1.2.3 (deps=%v)", v, deps)
	}
}
