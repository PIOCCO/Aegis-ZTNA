package main

import "testing"

func TestResolveTunnelEndpoint(t *testing.T) {
	const sess = "https://68.221.178.95:8443/v1/session"
	tests := []struct {
		name, endpoint, url, want string
		wantErr                   bool
	}{
		{"port only uses session host", ":8444", sess, "68.221.178.95:8444", false},
		{"unspecified v4 uses session host", "0.0.0.0:8444", sess, "68.221.178.95:8444", false},
		{"unspecified v6 uses session host", "[::]:8444", sess, "68.221.178.95:8444", false},
		{"explicit IP kept", "198.51.100.10:8444", sess, "198.51.100.10:8444", false},
		{"explicit name kept", "gw.example.com:8444", sess, "gw.example.com:8444", false},
		{"dns session host", ":8444", "https://gw.example.com:8443/v1/session", "gw.example.com:8444", false},
		{"ipv6 session host", ":8444", "https://[2001:db8::1]:8443/v1/session", "[2001:db8::1]:8444", false},
		{"missing port", "68.221.178.95", sess, "", true},
		{"empty endpoint", "", sess, "", true},
		{"unusable session url", ":8444", "not a url", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveTunnelEndpoint(tc.endpoint, tc.url)
			if (err != nil) != tc.wantErr || got != tc.want {
				t.Fatalf("resolveTunnelEndpoint(%q, %q) = (%q, %v), want (%q, err=%v)",
					tc.endpoint, tc.url, got, err, tc.want, tc.wantErr)
			}
		})
	}
}
