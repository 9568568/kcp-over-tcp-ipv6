//go:build linux

package rawlink

import (
	"net/netip"
	"testing"
)

func TestParseIPRouteGet(t *testing.T) {
	cases := []struct {
		name, out, dev, src, via string
	}{
		{"wlan0 android", "141.11.140.94 via 192.168.1.1 dev wlan0 table wlan0 proto static src 192.168.1.23 uid 0\n    cache\n", "wlan0", "192.168.1.23", "192.168.1.1"},
		{"rmnet android", "141.11.140.94 dev rmnet_data0 table rmnet_data0 proto static src 10.123.45.67 uid 0\n    cache\n", "rmnet_data0", "10.123.45.67", ""},
		{"linux", "141.11.140.94 via 10.0.0.1 dev eth0 src 10.0.0.104 uid 0\n    cache\n", "eth0", "10.0.0.104", "10.0.0.1"},
		{"ipv6", "2a02:180:6:1::348c from :: via fe80::1 dev wlan0 proto ra src 2409:8a00::1234 metric 1024 pref medium\n", "wlan0", "2409:8a00::1234", "fe80::1"},
		{"ipv6 direct", "fe80::1 dev wlan0 proto kernel src fe80::abcd metric 256 pref medium\n", "wlan0", "fe80::abcd", ""},
	}
	for _, c := range cases {
		r, err := parseIPRouteGet(c.out)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.dev != c.dev || r.src.String() != c.src {
			t.Errorf("%s: got dev=%s src=%s want %s/%s", c.name, r.dev, r.src, c.dev, c.src)
		}
		via := ""
		if r.via.IsValid() {
			via = r.via.String()
		}
		if via != c.via {
			t.Errorf("%s: via=%s want %s", c.name, via, c.via)
		}
	}
	if _, err := parseIPRouteGet("RTNETLINK answers: Network is unreachable\n"); err == nil {
		t.Error("unreachable output should error")
	}
}

func TestParseIPNeigh(t *testing.T) {
	out := "192.168.1.1 dev wlan0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n" +
		"192.168.1.5 dev wlan0 FAILED\n" +
		"fe80::1 dev wlan0 lladdr 11:22:33:44:55:66 router REACHABLE\n"
	mac, ok := parseIPNeigh(out, netip.MustParseAddr("192.168.1.1"))
	if !ok || mac != [6]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff} {
		t.Errorf("v4 neigh: %v %v", mac, ok)
	}
	mac, ok = parseIPNeigh(out, netip.MustParseAddr("fe80::1"))
	if !ok || mac != [6]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66} {
		t.Errorf("v6 neigh: %v %v", mac, ok)
	}
	if _, ok := parseIPNeigh(out, netip.MustParseAddr("192.168.1.5")); ok {
		t.Error("FAILED entry must not match")
	}
}

func TestIPFamilyFlagAndCheckRouteFamily(t *testing.T) {
	if ipFamilyFlag(netip.MustParseAddr("141.11.140.94")) != "-4" {
		t.Error("IPv4 target must use ip -4")
	}
	if ipFamilyFlag(netip.MustParseAddr("2a02:180:6:1::348c")) != "-6" {
		t.Error("IPv6 target must use ip -6")
	}
	v4 := netip.MustParseAddr("141.11.140.94")
	// NAT64/CLAT-style answer: IPv6 src/via for an IPv4 target must be rejected.
	bad := ipRouteResult{dev: "wlan0", src: netip.MustParseAddr("2409:8a34::1"), via: netip.MustParseAddr("fe80::1")}
	if checkRouteFamily(v4, bad) == nil {
		t.Error("IPv6 src/via for IPv4 target must be rejected")
	}
	good := ipRouteResult{dev: "wlan0", src: netip.MustParseAddr("192.168.1.23"), via: netip.MustParseAddr("192.168.1.1")}
	if err := checkRouteFamily(v4, good); err != nil {
		t.Errorf("matching IPv4 route rejected: %v", err)
	}
	v6 := netip.MustParseAddr("2a02:180:6:1::348c")
	bad6 := ipRouteResult{dev: "wlan0", src: netip.MustParseAddr("192.168.1.23")}
	if checkRouteFamily(v6, bad6) == nil {
		t.Error("IPv4 src for IPv6 target must be rejected")
	}
}
