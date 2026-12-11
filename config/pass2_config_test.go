package config

import (
	"strings"
	"testing"
)

// DB-8: Redact must never return the raw DSN (with password) on parse error.
func TestRedactUnparseableReturnsMask(t *testing.T) {
	raw := "postgres://user:s3cr3tpass@host:5432/db\x00\xff\u0001bad"
	got := Redact(raw)
	if got != "***" {
		t.Fatalf("Redact(unparseable) = %q, want %q (raw DSN leaks password)", got, "***")
	}
	if strings.Contains(got, "s3cr3tpass") {
		t.Fatalf("Redact leaked password: %q", got)
	}
}

func TestRedactMasksPassword(t *testing.T) {
	got := Redact("postgres://user:pw123@db.example.com:5432/app?sslmode=require")
	if strings.Contains(got, "pw123") {
		t.Fatalf("Redact leaked password: %q", got)
	}
}

// DB-8: sslmode=require default for non-loopback hosts; loopback keeps disable.
func TestBuildDSNSSLModeDefaults(t *testing.T) {
	cases := []struct {
		name string
		db   Database
		want string
	}{
		{"remote default require", Database{Host: "db.internal.example.com", User: "u", Password: "p", DBName: "app"}, "sslmode=require"},
		{"remote ip default require", Database{Host: "10.4.5.6", User: "u", DBName: "app"}, "sslmode=require"},
		{"loopback ip default disable", Database{Host: "127.0.0.1", User: "u", DBName: "app"}, "sslmode=disable"},
		{"localhost default disable", Database{Host: "localhost", User: "u", DBName: "app"}, "sslmode=disable"},
		{"explicit sslmode honoured", Database{Host: "db.example.com", User: "u", DBName: "app", SSLMode: "disable"}, "sslmode=disable"},
		{"explicit require on loopback honoured", Database{Host: "127.0.0.1", User: "u", DBName: "app", SSLMode: "require"}, "sslmode=require"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.db.buildDSN()
			if !strings.Contains(got, tc.want) {
				t.Fatalf("buildDSN = %q, want containing %q", got, tc.want)
			}
		})
	}
}
