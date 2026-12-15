package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHostMatches(t *testing.T) {
	cases := []struct {
		pattern string
		host    string
		want    bool
	}{
		{"*.shintiger.io", "comfyui.shintiger.io", true},
		{"*.shintiger.io", "comfyui.shintiger.io:443", true},
		{"*.shintiger.io", "shintiger.io", false},
		{"shintiger.io", "shintiger.io", true},
		{"*.numerican.tech", "app.numerican.tech", true},
		{"*.numerican.tech", "evil-numerican.tech", false},
	}
	for _, tc := range cases {
		if got := hostMatches(tc.pattern, tc.host); got != tc.want {
			t.Errorf("hostMatches(%q, %q) = %v, want %v", tc.pattern, tc.host, got, tc.want)
		}
	}
}

func TestSignAndVerifySessionID(t *testing.T) {
	secret := []byte("super-secret-32-byte-cookie-key!")
	signed := signSessionID("abc123", secret)
	got, ok := verifySessionID(signed, secret)
	if !ok || got != "abc123" {
		t.Fatalf("verifySessionID(%q) = (%q, %v), want (abc123, true)", signed, got, ok)
	}
	if _, ok := verifySessionID(signed+"tamper", secret); ok {
		t.Fatal("expected tampered cookie to fail verification")
	}
	if _, ok := verifySessionID("abc123", secret); ok {
		t.Fatal("expected unsigned cookie to fail verification when secret is set")
	}
}

func TestIsAPIRequest(t *testing.T) {
	r1 := httptest.NewRequest(http.MethodGet, "/verify", nil)
	r1.Header.Set("Authorization", "Bearer eyJhbGciOi...")
	if !isAPIRequest(r1) {
		t.Fatal("expected Bearer header to be treated as API request")
	}

	r2 := httptest.NewRequest(http.MethodGet, "/verify", nil)
	r2.Header.Set("X-Forwarded-Uri", "/api/v1/users")
	if !isAPIRequest(r2) {
		t.Fatal("expected /api/* to be treated as API request")
	}

	r3 := httptest.NewRequest(http.MethodGet, "/verify", nil)
	r3.Header.Set("Accept", "text/html,application/xhtml+xml")
	if isAPIRequest(r3) {
		t.Fatal("expected browser HTML request not to be treated as API request")
	}
}
