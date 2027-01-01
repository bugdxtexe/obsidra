package server

import "testing"

func TestSameProxyEndpoint(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:8788", "127.0.0.1:8788", true},
		{"http://127.0.0.1:8788/", "http://127.0.0.1:8788", true},
		{"https://proxy.example", "proxy.example:443", true},
		{"http://proxy.example", "proxy.example:80", true},
		{"http://127.0.0.1:8788", "http://127.0.0.1:8789", false},
		{"", "127.0.0.1:8788", false},
	}
	for _, tc := range cases {
		if got := sameProxyEndpoint(tc.a, tc.b); got != tc.want {
			t.Errorf("sameProxyEndpoint(%q,%q)=%v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
