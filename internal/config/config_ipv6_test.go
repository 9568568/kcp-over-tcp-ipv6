package config

import (
	"net/netip"
	"testing"
)

func TestParseHostPortIPv6(t *testing.T) {
	cases := []struct {
		addr string
		ip   string
		port uint16
	}{
		{"[::1]:443", "::1", 443},
		{"[2a02:180:6:1::348c]:40443", "2a02:180:6:1::348c", 40443},
		{"[::]:443", "::", 443},
		{"203.0.113.10:443", "203.0.113.10", 443},
		{"0.0.0.0:443", "0.0.0.0", 443},
		// IPv4-in-IPv6 is unmapped to plain IPv4.
		{"[::ffff:203.0.113.10]:443", "203.0.113.10", 443},
	}
	for _, tc := range cases {
		ip, port, err := ParseHostPort(tc.addr)
		if err != nil {
			t.Errorf("ParseHostPort(%q): %v", tc.addr, err)
			continue
		}
		if ip != netip.MustParseAddr(tc.ip) || port != tc.port {
			t.Errorf("ParseHostPort(%q) = %s:%d, want %s:%d", tc.addr, ip, port, tc.ip, tc.port)
		}
	}
}

func TestParseHostPortRejectsInvalid(t *testing.T) {
	for _, addr := range []string{
		"::1:443",            // IPv6 without brackets
		"[::1]443",           // missing colon
		"[::1]:0",            // port 0
		"[::1]:65536",        // port too large
		"[gggg::1]:443",      // invalid IPv6
		"example.com:443",    // hostname
		"203.0.113.10",       // missing port
		"",                   // empty
		"[fe80::1%eth0]:443", // zone not supported for raw frames
	} {
		if _, _, err := ParseHostPort(addr); err == nil {
			t.Errorf("ParseHostPort(%q) succeeded, want error", addr)
		}
	}
}

func TestValidateIPv6ClientAndServer(t *testing.T) {
	client := "psk: s\nserver_addr: \"[2a02:180:6:1::348c]:40443\"\ninterface: eth0\nlocal_ip: \"2001:db8::10\"\ngateway_mac: \"fe:00:ba:75:46:d8\"\n"
	cfg, err := Parse([]byte(client))
	if err != nil {
		t.Fatalf("Parse client: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate IPv6 client: %v", err)
	}

	server := "psk: s\nlisten_addr: \"[2a02:180:6:1::348c]:40443\"\ninterface: eth0\nlocal_ip: \"2a02:180:6:1::348c\"\ngateway_mac: \"fe:00:ba:75:46:d8\"\n"
	cfg, err = Parse([]byte(server))
	if err != nil {
		t.Fatalf("Parse server: %v", err)
	}
	if err := cfg.Validate("server"); err != nil {
		t.Fatalf("Validate IPv6 server: %v", err)
	}

	// [::1] loopback-style client addr (previously rejected as "must be IPv4").
	cfg, err = Parse([]byte("psk: s\nserver_addr: \"[::1]:443\"\n"))
	if err != nil {
		t.Fatalf("Parse [::1]: %v", err)
	}
	if err := cfg.Validate("client"); err != nil {
		t.Fatalf("Validate [::1] client: %v", err)
	}
}

func TestValidateIPv6MTUCap(t *testing.T) {
	// 1415 is the IPv6 plaintext cap; 1416..1435 fit IPv4 but not IPv6.
	for _, tc := range []struct {
		yaml    string
		mode    string
		wantErr bool
	}{
		{"psk: s\nserver_addr: \"[::1]:443\"\nkcp:\n  mtu: 1415\n", "client", false},
		{"psk: s\nserver_addr: \"[::1]:443\"\nkcp:\n  mtu: 1416\n", "client", true},
		{"psk: s\nserver_addr: \"[::1]:443\"\nkcp:\n  mtu: 1435\n", "client", true},
		{"psk: s\nserver_addr: 203.0.113.10:443\nkcp:\n  mtu: 1435\n", "client", false},
		{"psk: s\nlisten_addr: \"[::]:443\"\nlocal_ip: \"2001:db8::1\"\nkcp:\n  mtu: 1416\n", "server", true},
		{"psk: s\nlisten_addr: \"[::]:443\"\nlocal_ip: \"2001:db8::1\"\nkcp:\n  mtu: 1415\n", "server", false},
		// TLS + FEC overheads stack on the IPv6 cap: 1415-4-8=1403.
		{"psk: s\nserver_addr: \"[::1]:443\"\ntls:\n  enabled: true\nkcp:\n  mtu: 1404\n  data_shards: 4\n  parity_shards: 2\n", "client", true},
		{"psk: s\nserver_addr: \"[::1]:443\"\ntls:\n  enabled: true\nkcp:\n  mtu: 1403\n  data_shards: 4\n  parity_shards: 2\n", "client", false},
	} {
		cfg, err := Parse([]byte(tc.yaml))
		if err != nil {
			t.Fatalf("Parse %q: %v", tc.yaml, err)
		}
		err = cfg.Validate(tc.mode)
		if tc.wantErr && err == nil {
			t.Errorf("Validate(%q) succeeded, want MTU error", tc.yaml)
		}
		if !tc.wantErr && err != nil {
			t.Errorf("Validate(%q): %v", tc.yaml, err)
		}
	}
}

func TestValidateLocalIPFamilyMismatch(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		mode string
	}{
		{"psk: s\nserver_addr: \"[::1]:443\"\nlocal_ip: 192.0.2.10\n", "client"},
		{"psk: s\nserver_addr: 203.0.113.10:443\nlocal_ip: \"2001:db8::10\"\n", "client"},
		{"psk: s\nlisten_addr: \"[2001:db8::1]:443\"\nlocal_ip: 192.0.2.10\n", "server"},
		{"psk: s\nserver_addr: \"[::1]:443\"\nlocal_ip: not-an-ip\n", "client"},
	} {
		cfg, err := Parse([]byte(tc.yaml))
		if err != nil {
			t.Fatalf("Parse %q: %v", tc.yaml, err)
		}
		if err := cfg.Validate(tc.mode); err == nil {
			t.Errorf("Validate(%q) succeeded, want family/local_ip error", tc.yaml)
		}
	}
}
