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

// discoverNetEnvIPv6 builds NetEnv from manual overrides only. IPv6 route and
// neighbor (ND) auto-discovery is intentionally not implemented: the client
// path requires interface + local_ip + gateway_mac, the server path
// (targetIP invalid) requires local_ip and optionally interface/gateway_mac.
func discoverNetEnvIPv6(targetIP netip.Addr, ifaceOverride, localIPOverride, gatewayMACOverride string) (*NetEnv, error) {
	if localIPOverride == "" {
		return nil, errors.New("IPv6 requires local_ip in config (no IPv6 auto-discovery)")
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
			return nil, fmt.Errorf("IPv6 client requires manual %s in config (no IPv6 route/ND auto-discovery)", strings.Join(missing, " and "))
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
	needGateway := targetIP.IsValid()
	target4 := targetIP.As4()
	if needGateway {
		var err error
		routeIface, nextHop, err = lookupRouteLinux(target4)
		if err != nil && (ifaceOverride == "" || gatewayMACOverride == "") {
			return nil, fmt.Errorf("route discovery failed: %w", err)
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
			return nil, fmt.Errorf("could not resolve MAC for next-hop %s on %s; set gateway_mac manually", env.GatewayIP, env.InterfaceName)
		}
		env.GatewayMAC = mac
	}
	return env, nil
}
