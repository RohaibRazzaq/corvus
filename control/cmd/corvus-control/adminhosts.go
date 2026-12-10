package main

import (
	"log/slog"
	"net"
	"strings"

	"corvus/control/internal/validate"
)

// adminHosts parses CORVUS_ADMIN_HOSTS into the host names and IP addresses the
// default console certificate must cover, always starting with localhost and
// 127.0.0.1. Entries that are neither a valid DNS name (ASCII, optional leading
// wildcard) nor an IP address are omitted with a startup warning.
func adminHosts(raw string) []string {
	hosts := []string{"localhost", "127.0.0.1"}
	seen := map[string]bool{
		"localhost": true,
		"127.0.0.1": true,
	}

	for _, entry := range strings.Split(raw, ",") {
		orig := strings.TrimSpace(entry)
		if orig == "" {
			continue
		}

		h := strings.ToLower(orig)
		if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
			inner := h[1 : len(h)-1]
			if ip := net.ParseIP(inner); ip != nil && ip.To4() == nil {
				h = inner
			}
		}

		if net.ParseIP(h) == nil && !validate.Domain(h) {
			slog.Warn("ignoring invalid CORVUS_ADMIN_HOSTS entry", "entry", orig, "reason", adminHostReason(h))
			continue
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}

	return hosts
}

func adminHostReason(h string) string {
	// Multiple colons without a scheme, path or brackets look like a malformed
	// IPv6 address rather than a host:port mistake.
	bareIPv6Attempt := strings.Count(h, ":") > 1 &&
		!strings.Contains(h, "://") &&
		!strings.Contains(h, "/") &&
		!strings.HasPrefix(h, "[")
	if !bareIPv6Attempt {
		if hint := validate.SchemePortPathHint(h, "host name or IP address", false, false); hint != "" {
			return hint
		}
	}
	for _, r := range h {
		if r > 127 {
			return "use ASCII punycode (xn--) for internationalised domain names"
		}
	}
	return "not a valid host name or IP address"
}
