package sourceintel

import (
	"strings"
	"testing"
)

func TestSchemaVersionUsesObsidraIdentity(t *testing.T) {
	if strings.Contains(strings.ToLower(SchemaVersion), "artex") {
		t.Fatalf("SchemaVersion = %q still carries the ARTEX wire-schema marker", SchemaVersion)
	}
	if SchemaVersion != "obsidra.source_surface.v1" {
		t.Fatalf("SchemaVersion = %q, want obsidra.source_surface.v1", SchemaVersion)
	}
}
