//go:build linux

package rawlink

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func parseProcHexIPv4(hexStr string) ([4]byte, error) {
	var out [4]byte
	v, err := strconv.ParseUint(hexStr, 16, 32)
	if err != nil {
		return out, err
	}
	binary.NativeEndian.PutUint32(out[:], uint32(v))
	return out, nil
}

type routeEntry struct {
	iface   string
	dest    uint32
	gateway [4]byte
	mask    uint32
	metric  int
}

func readLinuxRoutes() ([]routeEntry, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var routes []routeEntry
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || (flags&0x1) == 0 {
			continue
		}
		destIP, err := parseProcHexIPv4(fields[1])
		if err != nil {
			continue
		}
		gwIP, err := parseProcHexIPv4(fields[2])
		if err != nil {
			continue
		}
		maskIP, err := parseProcHexIPv4(fields[7])
		if err != nil {
			continue
		}
		metric, _ := strconv.Atoi(fields[6])
		routes = append(routes, routeEntry{
			iface:   fields[0],
			dest:    binary.BigEndian.Uint32(destIP[:]),
			gateway: gwIP,
			mask:    binary.BigEndian.Uint32(maskIP[:]),
			metric:  metric,
		})
	}
	return routes, sc.Err()
}

func lookupRouteLinux(targetIP [4]byte) (ifaceName string, nextHop [4]byte, err error) {
	routes, err := readLinuxRoutes()
	if err != nil {
		return "", nextHop, err
	}
	target := binary.BigEndian.Uint32(targetIP[:])
	bestIdx := -1
	bestPrefix := -1
	for i, r := range routes {
		if (target & r.mask) != (r.dest & r.mask) {
			continue
		}
		prefix := bits.OnesCount32(r.mask)
		if bestIdx == -1 || prefix > bestPrefix || (prefix == bestPrefix && r.metric < routes[bestIdx].metric) {
			bestIdx = i
			bestPrefix = prefix
		}
	}
	if bestIdx == -1 {
		return "", nextHop, fmt.Errorf("no route to %s in /proc/net/route", formatIPv4(targetIP))
	}
	best := routes[bestIdx]
	if best.gateway == ([4]byte{}) {
		nextHop = targetIP
	} else {
		nextHop = best.gateway
	}
	return best.iface, nextHop, nil
}

func lookupARPLinux(ip [4]byte, ifaceName string) ([6]byte, bool, error) {
	var mac [6]byte
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return mac, false, err
	}
	defer f.Close()

	wantIP := formatIPv4(ip)
	sc := bufio.NewScanner(f)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 6 {
			continue
		}
		if fields[0] != wantIP {
			continue
		}
		if ifaceName != "" && fields[5] != ifaceName {
			continue
		}
		if fields[3] == "00:00:00:00:00:00" {
			continue
		}
		parsed, err := net.ParseMAC(fields[3])
		if err != nil || len(parsed) != 6 {
			continue
		}
		copy(mac[:], parsed)
		return mac, true, nil
	}
	return mac, false, sc.Err()
}

func warmARP(ip [4]byte) {
	conn, err := net.DialTimeout("udp4", fmt.Sprintf("%s:9", formatIPv4(ip)), 200*time.Millisecond)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
}

func findInterfaceByIPv4(want [4]byte) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		ip, err := interfaceIPv4(&ifaces[i])
		if err == nil && ip == want {
			return &ifaces[i], nil
		}
	}
	return nil, fmt.Errorf("no interface has IPv4 %s", formatIPv4(want))
}

// findInterfaceByIP locates the interface owning want (either family) by
// scanning interface address lists. Used on the IPv6 path, where there is no
// /proc/net/route equivalent we parse.
func findInterfaceByIP(want netip.Addr) (*net.Interface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if addr, ok := netip.AddrFromSlice(ip); ok && addr.Unmap() == want {
				return &ifaces[i], nil
			}
		}
	}
	return nil, fmt.Errorf("no interface has IP %s; specify interface in config", want)
}

// --- ip(8) based discovery (Android policy routing fallback) ---
// Android keeps per-network routing tables, so /proc/net/route often has no
// default route. `ip route get` (toybox /system/bin/ip on Android, iproute2
// on Linux) asks the kernel directly and works on both.

type ipRouteResult struct {
	dev string
	src netip.Addr
	via netip.Addr // invalid when directly connected
}

func parseIPRouteGet(out string) (ipRouteResult, error) {
	var r ipRouteResult
	fields := strings.Fields(out)
	for i := 0; i < len(fields); i++ {
		switch fields[i] {
		case "dev":
			if i+1 < len(fields) {
				r.dev = fields[i+1]
				i++
			}
		case "src":
			if i+1 < len(fields) {
				if a, err := netip.ParseAddr(fields[i+1]); err == nil {
					r.src = a.Unmap()
				}
				i++
			}
		case "via":
			if i+1 < len(fields) {
				if a, err := netip.ParseAddr(fields[i+1]); err == nil {
					r.via = a.Unmap()
				}
				i++
			}
		}
	}
	if r.dev == "" {
		return r, fmt.Errorf("no dev in ip route get output %q", strings.TrimSpace(out))
	}
	return r, nil
}

func parseIPNeigh(out string, want netip.Addr) ([6]byte, bool) {
	var mac [6]byte
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if a, err := netip.ParseAddr(fields[0]); err != nil || a.Unmap() != want {
			continue
		}
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] == "lladdr" {
				if parsed, err := net.ParseMAC(fields[i+1]); err == nil && len(parsed) == 6 {
					copy(mac[:], parsed)
					return mac, true
				}
			}
		}
	}
	return mac, false
}

func runIP(args ...string) (string, error) {
	for _, bin := range []string{"/system/bin/ip", "ip"} {
		out, err := exec.Command(bin, args...).CombinedOutput()
		if err == nil {
			return string(out), nil
		}
		if bin == "ip" {
			return "", fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
	}
	return "", errors.New("ip command not found")
}

// Indirected for tests.
var ipRouteGetFn = ipRouteGet
var ipNeighMACFn = ipNeighMAC

// ipFamilyFlag returns the explicit address-family flag for ip(8). The family
// must strictly follow the server literal: without -4, Android toybox ip on a
// NAT64/CLAT network can answer an IPv4 query with an IPv6 src/via, which
// would silently move the raw-frame endpoint to the wrong family.
func ipFamilyFlag(target netip.Addr) string {
	if target.Is6() {
		return "-6"
	}
	return "-4"
}

func ipRouteGet(target netip.Addr) (ipRouteResult, error) {
	args := []string{ipFamilyFlag(target), "route", "get", target.String()}
	out, err := runIP(args...)
	if err != nil {
		return ipRouteResult{}, err
	}
	return parseIPRouteGet(out)
}

func ipNeighMAC(nextHop netip.Addr, ifaceName string) ([6]byte, bool) {
	args := []string{ipFamilyFlag(nextHop), "neigh", "show"}
	if ifaceName != "" {
		args = append(args, "dev", ifaceName)
	}
	out, err := runIP(args...)
	if err != nil {
		return [6]byte{}, false
	}
	return parseIPNeigh(out, nextHop)
}

// checkRouteFamily rejects route results whose src/via family differs from the
// target family (NAT64/CLAT synthesized answers). The raw-frame endpoint must
// stay in the server literal's family.
func checkRouteFamily(target netip.Addr, rr ipRouteResult) error {
	if rr.src.IsValid() && rr.src.Is6() != target.Is6() {
		return fmt.Errorf("ip route get %s returned src %s of the wrong address family (NAT64/CLAT?); %s", target, rr.src, manualHint)
	}
	if rr.via.IsValid() && rr.via.Is6() != target.Is6() {
		return fmt.Errorf("ip route get %s returned via %s of the wrong address family (NAT64/CLAT?); %s", target, rr.via, manualHint)
	}
	return nil
}

const manualHint = "manual fill: interface/local_ip from `ip route get <server>` (dev/src), gateway_mac from `ip neigh` (lladdr of the via/next-hop)"

// discoverNetEnvIPv6 builds NetEnv from manual overrides only. IPv6 route and
// neighbor (ND) auto-discovery is intentionally not implemented: the client
// path requires interface + local_ip + gateway_mac, the server path
// (targetIP invalid) requires local_ip and optionally interface/gateway_mac.
func discoverNetEnvIPv6(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	// Fill missing pieces via `ip -6 route get` + `ip -6 neigh` (Android/Linux).
	if targetIP.IsValid() && (ifaceOverride == "" || localIPOverride == "" || gatewayMACOverride == "") {
		if rr, err := ipRouteGetFn(targetIP); err == nil && checkRouteFamily(targetIP, rr) == nil {
			if ifaceOverride == "" {
				ifaceOverride = rr.dev
			}
			if localIPOverride == "" && rr.src.IsValid() {
				localIPOverride = rr.src.String()
			}
			if gatewayMACOverride == "" {
				nextHop := rr.via
				if !nextHop.IsValid() {
					nextHop = targetIP
				}
				if mac, ok := ipNeighMACFn(nextHop, rr.dev); ok {
					gatewayMACOverride = net.HardwareAddr(mac[:]).String()
				}
			}
		}
	}
	if localIPOverride == "" {
		return nil, fmt.Errorf("IPv6 requires local_ip in config (auto-discovery failed); %s", manualHint)
	}
	localIP, err := parseOverrideIP(localIPOverride)
	if err != nil {
		return nil, err
	}
	if !localIP.Is6() {
		return nil, fmt.Errorf("local_ip %q must be an IPv6 address for an IPv6 peer", localIPOverride)
	}
	if targetIP.IsValid() {
		var missing []string
		if ifaceOverride == "" {
			missing = append(missing, "interface")
		}
		if gatewayMACOverride == "" {
			missing = append(missing, "gateway_mac")
		}
		if len(missing) > 0 {
			return nil, fmt.Errorf("IPv6 client requires manual %s in config (auto-discovery failed); %s", strings.Join(missing, " and "), manualHint)
		}
	}
	var iface *net.Interface
	if ifaceOverride != "" {
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	} else {
		iface, err = findInterfaceByIP(localIP)
		if err != nil {
			return nil, err
		}
	}
	env := &NetEnv{InterfaceName: iface.Name, LocalIP: localIP}
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
	}
	// GatewayIP stays invalid: only its MAC is needed to address frames.
	return env, nil
}

// DiscoverNetEnv resolves local interface, local IP/MAC, and (when targetIP
// is valid, i.e. client mode) next-hop gateway IP and MAC on Linux, honoring
// manual overrides. IPv6 targets (and IPv6 local_ip overrides in server mode)
// take the manual-override path in discoverNetEnvIPv6.
func DiscoverNetEnv(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	if targetIP.Is6() {
		return discoverNetEnvIPv6(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
	}
	if !targetIP.IsValid() && localIPOverride != "" {
		if ip, err := parseOverrideIP(localIPOverride); err == nil && ip.Is6() {
			return discoverNetEnvIPv6(targetIP, ifaceOverride, localIPOverride, gatewayMACOverride)
		}
	}
	env := &NetEnv{}

	var routeIface string
	var nextHop [4]byte
	var routeSrc netip.Addr
	needGateway := targetIP.IsValid()
	target4 := targetIP.As4()
	if needGateway {
		var err error
		routeIface, nextHop, err = lookupRouteLinux(target4)
		if err != nil {
			// Android policy routing: /proc/net/route may lack a default
			// route; ask the kernel via `ip route get`.
			rr, rerr := ipRouteGetFn(targetIP)
			if rerr == nil {
				rerr = checkRouteFamily(targetIP, rr)
			}
			if rerr == nil {
				routeIface = rr.dev
				routeSrc = rr.src
				nh := rr.via
				if !nh.IsValid() {
					nh = targetIP
				}
				nextHop = nh.As4()
				err = nil
			} else if ifaceOverride == "" || gatewayMACOverride == "" {
				return nil, fmt.Errorf("route discovery failed: %w (ip route get: %v); %s", err, rerr, manualHint)
			}
		}
		env.GatewayIP = netip.AddrFrom4(nextHop)
	} else if ifaceOverride == "" && localIPOverride == "" {
		// Server mode: pick default route interface.
		if rIface, _, err := lookupRouteLinux([4]byte{8, 8, 8, 8}); err == nil {
			routeIface = rIface
		}
	}

	var localIPOverrideVal [4]byte
	hasLocalIPOverride := false
	if localIPOverride != "" {
		ip, err := parseOverrideIPv4(localIPOverride)
		if err != nil {
			return nil, err
		}
		localIPOverrideVal = ip
		hasLocalIPOverride = true
	}

	var iface *net.Interface
	var err error
	switch {
	case ifaceOverride != "":
		iface, err = net.InterfaceByName(ifaceOverride)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", ifaceOverride, err)
		}
	case hasLocalIPOverride && localIPOverrideVal != ([4]byte{}):
		iface, err = findInterfaceByIPv4(localIPOverrideVal)
		if err != nil && routeIface != "" {
			iface, err = net.InterfaceByName(routeIface)
		}
		if err != nil {
			return nil, err
		}
	case routeIface != "":
		iface, err = net.InterfaceByName(routeIface)
		if err != nil {
			return nil, fmt.Errorf("interface %q: %w", routeIface, err)
		}
	default:
		return nil, errors.New("could not determine network interface; specify interface in config")
	}

	env.InterfaceName = iface.Name
	if len(iface.HardwareAddr) == 6 {
		copy(env.LocalMAC[:], iface.HardwareAddr)
	}
	if hasLocalIPOverride && localIPOverrideVal != ([4]byte{}) {
		env.LocalIP = netip.AddrFrom4(localIPOverrideVal)
	} else if routeSrc.IsValid() && routeSrc.Is4() {
		env.LocalIP = routeSrc
	} else {
		ip, err := interfaceIPv4(iface)
		if err != nil {
			return nil, err
		}
		env.LocalIP = netip.AddrFrom4(ip)
	}

	if gatewayMACOverride != "" {
		mac, err := parseOverrideMAC(gatewayMACOverride)
		if err != nil {
			return nil, err
		}
		env.GatewayMAC = mac
		return env, nil
	}

	if needGateway {
		if !env.GatewayIP.IsValid() || env.GatewayIP.IsUnspecified() {
			env.GatewayIP = targetIP
		}
		gw4 := env.GatewayIP.As4()
		mac, ok, err := lookupARPLinux(gw4, env.InterfaceName)
		if err != nil {
			return nil, fmt.Errorf("read /proc/net/arp: %w", err)
		}
		if !ok {
			warmARP(gw4)
			for i := 0; i < 5; i++ {
				time.Sleep(50 * time.Millisecond)
				mac, ok, err = lookupARPLinux(gw4, env.InterfaceName)
				if err == nil && ok {
					break
				}
			}
		}
		if !ok {
			mac, ok = ipNeighMACFn(env.GatewayIP, env.InterfaceName)
		}
		if !ok {
			return nil, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually (%s)", env.GatewayIP, env.InterfaceName, manualHint)
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
