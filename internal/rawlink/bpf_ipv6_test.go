//go:build linux

package rawlink

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
)

// makeFakeEthTCP6 builds a minimal Ethernet+IPv6+TCP frame (74-byte header).
func makeFakeEthTCP6(srcIP, dstIP netip.Addr, srcPort, dstPort uint16) []byte {
	pkt := make([]byte, 74)
	pkt[12], pkt[13] = 0x86, 0xdd // IPv6
	pkt[14] = 0x60
	binary.BigEndian.PutUint16(pkt[18:20], 20) // payload length = TCP header
	pkt[20] = 6                                // next header TCP
	pkt[21] = 64
	src := srcIP.As16()
	dst := dstIP.As16()
	copy(pkt[22:38], src[:])
	copy(pkt[38:54], dst[:])
	binary.BigEndian.PutUint16(pkt[54:56], srcPort)
	binary.BigEndian.PutUint16(pkt[56:58], dstPort)
	return pkt
}

func TestBuildFlowBPF6ClientMultiPeer(t *testing.T) {
	localIP := netip.MustParseAddr("2001:db8::10")
	peers := []RemotePeer{
		{RemoteIP: netip.MustParseAddr("2a02:180:6:1::348c"), Port: 40443},
		{RemoteIP: netip.MustParseAddr("2001:db8:1::1"), Port: 443},
		{RemoteIP: netip.MustParseAddr("2001:db8:2::2"), Port: 40443},
	}
	prog := buildFlowBPF(FilterSpec{IsServer: false, LocalIP: localIP, Peers: peers})

	for _, p := range peers {
		if !evalBPF(prog, makeFakeEthTCP6(p.RemoteIP, localIP, p.Port, 51234)) {
			t.Errorf("expected match for peer %s:%d", p.RemoteIP, p.Port)
		}
	}
	rejects := []struct {
		name string
		pkt  []byte
	}{
		{"unknown src", makeFakeEthTCP6(netip.MustParseAddr("2001:db8:9::9"), localIP, 40443, 51234)},
		{"src differs in last word", makeFakeEthTCP6(netip.MustParseAddr("2a02:180:6:1::348d"), localIP, 40443, 51234)},
		{"src differs in first word", makeFakeEthTCP6(netip.MustParseAddr("2a03:180:6:1::348c"), localIP, 40443, 51234)},
		{"wrong src port", makeFakeEthTCP6(peers[0].RemoteIP, localIP, 443, 51234)},
		{"wrong dst", makeFakeEthTCP6(peers[0].RemoteIP, netip.MustParseAddr("2001:db8::99"), 40443, 51234)},
	}
	for _, r := range rejects {
		if evalBPF(prog, r.pkt) {
			t.Errorf("unexpected match: %s", r.name)
		}
	}
	// IPv4 frame must not match the IPv6 program.
	if evalBPF(prog, makeFakeEthTCP([4]byte{203, 0, 113, 10}, [4]byte{192, 168, 1, 4}, 40443, 51234)) {
		t.Error("IPv6 BPF matched an IPv4 frame")
	}
	// Extension header (next header != TCP) must not match.
	ext := makeFakeEthTCP6(peers[0].RemoteIP, localIP, 40443, 51234)
	ext[20] = 0 // hop-by-hop
	if evalBPF(prog, ext) {
		t.Error("IPv6 BPF matched extension-header frame")
	}
}

func TestBuildFlowBPF6Server(t *testing.T) {
	listen := netip.MustParseAddr("2a02:180:6:1::348c")
	client := netip.MustParseAddr("2001:db8::10")
	prog := buildFlowBPF(FilterSpec{IsServer: true, LocalIP: listen, Port: 40443})
	if !evalBPF(prog, makeFakeEthTCP6(client, listen, 51234, 40443)) {
		t.Error("server BPF rejected matching frame")
	}
	if evalBPF(prog, makeFakeEthTCP6(client, listen, 51234, 22)) {
		t.Error("server BPF accepted wrong dst port")
	}
	if evalBPF(prog, makeFakeEthTCP6(client, netip.MustParseAddr("2a02:180:6:1::9999"), 51234, 40443)) {
		t.Error("server BPF accepted wrong dst IP")
	}
	// Unspecified listen matches any dst on the port.
	progAny := buildFlowBPF(FilterSpec{IsServer: true, LocalIP: netip.IPv6Unspecified(), Port: 40443})
	if !evalBPF(progAny, makeFakeEthTCP6(client, listen, 51234, 40443)) {
		t.Error("unspecified-listen BPF rejected matching frame")
	}
}

func TestBuildBPFStringsIPv6(t *testing.T) {
	srv := BuildServerBPF(netip.MustParseAddr("2a02:180:6:1::348c"), 40443)
	if want := "ip6 and tcp and dst host 2a02:180:6:1::348c and dst port 40443"; srv != want {
		t.Errorf("BuildServerBPF v6 = %q, want %q", srv, want)
	}
	cli := BuildClientBPF(netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2a02:180:6:1::348c"), 40443)
	if want := "ip6 and tcp and src host 2a02:180:6:1::348c and src port 40443 and dst host 2001:db8::10"; cli != want {
		t.Errorf("BuildClientBPF v6 = %q, want %q", cli, want)
	}
	multi := FilterSpec{
		LocalIP: netip.MustParseAddr("2001:db8::10"),
		Peers: []RemotePeer{
			{RemoteIP: netip.MustParseAddr("2a02:180:6:1::348c"), Port: 40443},
			{RemoteIP: netip.MustParseAddr("2001:db8:1::1"), Port: 443},
		},
	}
	want := "ip6 and tcp and dst host 2001:db8::10 and ((src host 2a02:180:6:1::348c and src port 40443) or (src host 2001:db8:1::1 and src port 443))"
	if got := multi.BPFString(); got != want {
		t.Errorf("multi v6 BPFString = %q, want %q", got, want)
	}
}

func pickUpInterface(t *testing.T) string {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) == 0 {
		t.Skip("no network interfaces found")
	}
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) != 0 {
			return iface.Name
		}
	}
	t.Skip("no active network interface")
	return ""
}

func TestDiscoverNetEnvIPv6ManualOverride(t *testing.T) {
	iface := pickUpInterface(t)
	target := netip.MustParseAddr("2a02:180:6:1::348c")
	env, err := DiscoverNetEnv(target, iface, "2001:db8::10", "fe:00:ba:75:46:d8")
	if err != nil {
		t.Fatalf("DiscoverNetEnv IPv6 overrides: %v", err)
	}
	if env.InterfaceName != iface {
		t.Errorf("InterfaceName = %q, want %q", env.InterfaceName, iface)
	}
	if env.LocalIP != netip.MustParseAddr("2001:db8::10") {
		t.Errorf("LocalIP = %s", env.LocalIP)
	}
	if env.GatewayMAC != ([6]byte{0xfe, 0x00, 0xba, 0x75, 0x46, 0xd8}) {
		t.Errorf("GatewayMAC = %x", env.GatewayMAC)
	}
	if env.GatewayIP.IsValid() {
		t.Errorf("GatewayIP = %s, want invalid on manual IPv6 path", env.GatewayIP)
	}
}

func TestDiscoverNetEnvIPv6MissingOverrides(t *testing.T) {
	// Auto-discovery must not fill the gaps in this test.
	oldRoute, oldNeigh := ipRouteGetFn, ipNeighMACFn
	ipRouteGetFn = func(netip.Addr) (ipRouteResult, error) { return ipRouteResult{}, errors.New("stubbed") }
	ipNeighMACFn = func(netip.Addr, string) ([6]byte, bool) { return [6]byte{}, false }
	defer func() { ipRouteGetFn, ipNeighMACFn = oldRoute, oldNeigh }()
	iface := pickUpInterface(t)
	target := netip.MustParseAddr("2a02:180:6:1::348c")
	for _, tc := range []struct {
		name                       string
		iface, localIP, gatewayMAC string
		wantErrContains            string
	}{
		{"no local_ip", iface, "", "fe:00:ba:75:46:d8", "local_ip"},
		{"no interface", "", "2001:db8::10", "fe:00:ba:75:46:d8", "interface"},
		{"no gateway_mac", iface, "2001:db8::10", "", "gateway_mac"},
		{"v4 local_ip", iface, "192.0.2.10", "fe:00:ba:75:46:d8", "IPv6"},
	} {
		_, err := DiscoverNetEnv(target, tc.iface, tc.localIP, tc.gatewayMAC)
		if err == nil {
			t.Errorf("%s: expected error, got nil", tc.name)
		} else if !strings.Contains(err.Error(), tc.wantErrContains) {
			t.Errorf("%s: error %q does not mention %q", tc.name, err, tc.wantErrContains)
		}
	}
}

func TestDiscoverNetEnvIPv6ServerOverride(t *testing.T) {
	iface := pickUpInterface(t)
	// Server mode: invalid target, IPv6 local_ip override.
	env, err := DiscoverNetEnv(netip.Addr{}, iface, "2a02:180:6:1::348c", "fe:00:ba:75:46:d8")
	if err != nil {
		t.Fatalf("DiscoverNetEnv IPv6 server: %v", err)
	}
	if env.LocalIP != netip.MustParseAddr("2a02:180:6:1::348c") {
		t.Errorf("LocalIP = %s", env.LocalIP)
	}
	if env.GatewayMAC != ([6]byte{0xfe, 0x00, 0xba, 0x75, 0x46, 0xd8}) {
		t.Errorf("GatewayMAC = %x", env.GatewayMAC)
	}
}
