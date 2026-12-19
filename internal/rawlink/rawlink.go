package rawlink

import (
	"fmt"
	"net"
	"net/netip"
)

// RawLink abstracts L2 Ethernet frame capture and injection (libpcap/Npcap or MockLink).
type RawLink interface {
	ZeroCopyReadPacketData() ([]byte, error)
	WritePacketData(data []byte) error
	Close() error
}

// BatchWriter is optionally implemented by RawLink backends that can transmit
// multiple L2 Ethernet frames in a single kernel syscall (e.g. Linux sendmmsg).
type BatchWriter interface {
	WritePacketBatch(frames [][]byte) (int, error)
}

// NetEnv holds resolved local interface, IP, MAC, and next-hop gateway
// addresses. LocalIP/GatewayIP are IPv4 or IPv6 (netip.Addr); GatewayIP may be
// invalid on the IPv6 manual-override path, where only GatewayMAC is known.
type NetEnv struct {
	InterfaceName string
	LocalIP       netip.Addr
	LocalMAC      [6]byte
	GatewayIP     netip.Addr
	GatewayMAC    [6]byte
}

// RemotePeer identifies a remote Fake-TCP server endpoint (IP + port).
type RemotePeer struct {
	RemoteIP netip.Addr
	Port     uint16
}

// FilterSpec describes the Fake-TCP flow(s) to capture in the kernel BPF filter.
// When Peers is non-empty on a client FilterSpec, the filter matches all listed
// RemotePeer endpoints sharing LocalIP on the same interface.
type FilterSpec struct {
	IsServer bool
	LocalIP  netip.Addr
	RemoteIP netip.Addr
	Port     uint16
	Peers    []RemotePeer
}

// IsIPv6 reports whether this filter describes an IPv6 flow. All peers in one
// spec must share the local address family.
func (s FilterSpec) IsIPv6() bool {
	if s.LocalIP.IsValid() {
		return s.LocalIP.Is6()
	}
	if s.RemoteIP.IsValid() {
		return s.RemoteIP.Is6()
	}
	for _, p := range s.Peers {
		if p.RemoteIP.IsValid() {
			return p.RemoteIP.Is6()
		}
	}
	return false
}

func (s FilterSpec) clientPeers() []RemotePeer {
	if len(s.Peers) > 0 {
		out := make([]RemotePeer, 0, len(s.Peers))
		seen := make(map[RemotePeer]struct{}, len(s.Peers))
		for _, p := range s.Peers {
			if p.Port == 0 {
				continue
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	if s.RemoteIP.IsValid() || s.Port != 0 {
		return []RemotePeer{{RemoteIP: s.RemoteIP, Port: s.Port}}
	}
	return nil
}

func (s FilterSpec) BPFString() string {
	if s.IsServer {
		return BuildServerBPF(s.LocalIP, s.Port)
	}
	peers := s.clientPeers()
	if len(peers) <= 1 {
		if len(peers) == 1 {
			return BuildClientBPF(s.LocalIP, peers[0].RemoteIP, peers[0].Port)
		}
		return BuildClientBPF(s.LocalIP, s.RemoteIP, s.Port)
	}
	return BuildClientMultiBPF(s.LocalIP, peers)
}

func formatIPv4(ip [4]byte) string {
	return net.IP(ip[:]).String()
}

// BuildServerBPF constructs a pcap filter expression capturing only Fake-TCP
// packets destined to the server's listen IP and port. An invalid or
// unspecified listenIP matches the port on either family.
func BuildServerBPF(listenIP netip.Addr, listenPort uint16) string {
	if !listenIP.IsValid() || listenIP.IsUnspecified() {
		return fmt.Sprintf("tcp and dst port %d", listenPort)
	}
	if listenIP.Is6() {
		return fmt.Sprintf("ip6 and tcp and dst host %s and dst port %d", listenIP, listenPort)
	}
	return fmt.Sprintf("tcp and dst host %s and dst port %d", listenIP, listenPort)
}

// BuildClientBPF constructs a pcap filter expression capturing only Fake-TCP
// packets coming from the server IP:port to this host's local IP.
func BuildClientBPF(localIP, serverIP netip.Addr, serverPort uint16) string {
	if localIP.Is6() || serverIP.Is6() {
		return fmt.Sprintf("ip6 and tcp and src host %s and src port %d and dst host %s",
			serverIP, serverPort, localIP)
	}
	return fmt.Sprintf("tcp and src host %s and src port %d and dst host %s",
		serverIP, serverPort, localIP)
}

// BuildClientMultiBPF constructs a pcap filter expression capturing Fake-TCP
// packets from any of the listed remote servers to this host's local IP.
func BuildClientMultiBPF(localIP netip.Addr, peers []RemotePeer) string {
	if len(peers) == 1 {
		return BuildClientBPF(localIP, peers[0].RemoteIP, peers[0].Port)
	}
	proto := "tcp"
	if localIP.Is6() {
		proto = "ip6 and tcp"
	}
	out := fmt.Sprintf("%s and dst host %s and (", proto, localIP)
	for i, p := range peers {
		if i > 0 {
			out += " or "
		}
		out += fmt.Sprintf("(src host %s and src port %d)", p.RemoteIP, p.Port)
	}
	out += ")"
	return out
}

func parseOverrideMAC(s string) ([6]byte, error) {
	var out [6]byte
	mac, err := net.ParseMAC(s)
	if err != nil || len(mac) != 6 {
		return out, fmt.Errorf("invalid MAC %q", s)
	}
	copy(out[:], mac)
	return out, nil
}

func parseOverrideIPv4(s string) ([4]byte, error) {
	var out [4]byte
	ip := net.ParseIP(s)
	if ip == nil || ip.To4() == nil {
		return out, fmt.Errorf("invalid IPv4 %q", s)
	}
	copy(out[:], ip.To4())
	return out, nil
}

// parseOverrideIP parses a manual local_ip override of either family.
func parseOverrideIP(s string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP %q", s)
	}
	return ip.Unmap(), nil
}

// interfaceIP returns the first address of the requested family on iface.
// For IPv6, link-local addresses are skipped in favor of a global one when
// available, since Fake-TCP peers are reached over routed paths.
func interfaceIP(iface *net.Interface, want6 bool) (netip.Addr, error) {
	addrs, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, err
	}
	var linkLocal netip.Addr
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.Is6() != want6 {
			continue
		}
		if want6 && addr.IsLinkLocalUnicast() {
			if !linkLocal.IsValid() {
				linkLocal = addr
			}
			continue
		}
		return addr, nil
	}
	if linkLocal.IsValid() {
		return linkLocal, nil
	}
	fam := "IPv4"
	if want6 {
		fam = "IPv6"
	}
	return netip.Addr{}, fmt.Errorf("no %s address on interface %s", fam, iface.Name)
}

func interfaceIPv4(iface *net.Interface) ([4]byte, error) {
	var out [4]byte
	addrs, err := iface.Addrs()
	if err != nil {
		return out, err
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			copy(out[:], ip4)
			return out, nil
		}
	}
	return out, fmt.Errorf("no IPv4 address on interface %s", iface.Name)
}
