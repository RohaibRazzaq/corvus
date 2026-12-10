package main

import (
	"bytes"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"corvus/control/internal/certs"
)

func TestAdminHosts(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		want     []string
		wantWarn []string
	}{
		{
			name: "empty",
			raw:  "",
			want: []string{"localhost", "127.0.0.1"},
		},
		{
			name: "empty and whitespace entries",
			raw:  " , ,  ",
			want: []string{"localhost", "127.0.0.1"},
		},
		{
			name: "valid names wildcards IPv4 IPv6 and uppercase",
			raw:  " Corvus.Example.COM , *.Example.org, 203.0.113.10, 2001:DB8::1, [2001:DB8::2], localhost, 127.0.0.1, corvus.example.com ",
			want: []string{"localhost", "127.0.0.1", "corvus.example.com", "*.example.org", "203.0.113.10", "2001:db8::1", "2001:db8::2"},
		},
		{
			name:     "scheme rejected",
			raw:      "https://corvus.example.com",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"https://corvus.example.com", "without http:// or https://"},
		},
		{
			name:     "domain with port rejected",
			raw:      "corvus.example.com:9443",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"corvus.example.com:9443", "without a port"},
		},
		{
			name:     "IPv4 with port rejected",
			raw:      "203.0.113.10:9443",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"203.0.113.10:9443", "without a port"},
		},
		{
			name:     "bracketed IPv6 with port rejected",
			raw:      "[2001:db8::1]:9443",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"[2001:db8::1]:9443", "without a port"},
		},
		{
			name:     "path rejected",
			raw:      "corvus.example.com/",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"corvus.example.com/", "without a path"},
		},
		{
			name:     "non-ASCII domain rejected with punycode hint",
			raw:      "bücher.example.com",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"bücher.example.com", "xn--"},
		},
		{
			name:     "invalid bracketed host rejected",
			raw:      "[not-an-ip]",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"[not-an-ip]", "not a valid host name or IP address"},
		},
		{
			name:     "space inside host rejected",
			raw:      "exa mple.com",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"exa mple.com", "not a valid host name or IP address"},
		},
		{
			name:     "malformed IPv6 rejected",
			raw:      "2001:db8::zzz",
			want:     []string{"localhost", "127.0.0.1"},
			wantWarn: []string{"2001:db8::zzz", "not a valid host name or IP address"},
		},
		{
			name:     "mixed valid and invalid keeps only valid entries",
			raw:      "https://bad.example.com,good.example.com,bad.example.com:9443,[2001:db8::10]",
			want:     []string{"localhost", "127.0.0.1", "good.example.com", "2001:db8::10"},
			wantWarn: []string{"https://bad.example.com", "bad.example.com:9443"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
			t.Cleanup(func() { slog.SetDefault(previous) })

			got := adminHosts(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("adminHosts(%q) = %q, want %q", tc.raw, got, tc.want)
			}

			logText := out.String()
			if len(tc.wantWarn) == 0 {
				if strings.Contains(logText, "level=WARN") {
					t.Fatalf("unexpected warning for %q: %s", tc.raw, logText)
				}
				return
			}
			if !strings.Contains(logText, "level=WARN") {
				t.Fatalf("expected warning for %q, got: %q", tc.raw, logText)
			}
			for _, sub := range tc.wantWarn {
				if !strings.Contains(logText, sub) {
					t.Errorf("warning %q missing %q", logText, sub)
				}
			}
		})
	}
}

func TestAdminHostsProtectsSelfSignedCertCreation(t *testing.T) {
	// Raw non-ASCII DNS names cause x509.CreateCertificate to fail.
	err := certs.EnsureSelfSigned(t.TempDir(), "corvus-default", []string{"localhost", "bücher.example.com"})
	if err == nil || !strings.Contains(err.Error(), "x509:") {
		t.Fatalf("expected x509 error for raw non-ASCII host, got %v", err)
	}

	var out bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	filtered := adminHosts("bücher.example.com,corvus.example.com")
	if err := certs.EnsureSelfSigned(t.TempDir(), "corvus-default", filtered); err != nil {
		t.Fatalf("EnsureSelfSigned failed after adminHosts filtering: %v", err)
	}
}
