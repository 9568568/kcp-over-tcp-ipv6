package faketcp

import (
	"bytes"
	"context"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"

	"kcp-over-tcp/internal/rawlink"
)

func testEnvs6() (cliEnv, srvEnv rawlink.NetEnv) {
	cliEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2001:db8::10"),
		LocalMAC:      [6]byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
		GatewayMAC:    [6]byte{0xfe, 0x00, 0xba, 0x75, 0x46, 0xd8},
	}
	srvEnv = rawlink.NetEnv{
		InterfaceName: "eth0",
		LocalIP:       netip.MustParseAddr("2a02:180:6:1::348c"),
		LocalMAC:      [6]byte{0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
	}
	return cliEnv, srvEnv
}

func TestPeerKeyIPv6(t *testing.T) {
	a := NewPeerAddr(netip.MustParseAddr("2a02:180:6:1::348c"), 40443)
	if got, want := a.String(), "[2a02:180:6:1::348c]:40443"; got != want {
		t.Fatalf("PeerAddr.String() = %q, want %q", got, want)
	}
	key := a.Key()
	same := PeerKey{IP: netip.MustParseAddr("2a02:180:6:1::348c"), Port: 40443}
	if key != same {
		t.Fatalf("PeerKey = %+v, want %+v", key, same)
	}
	// Usable as a map key, distinct from the IPv4 form and other ports.
	m := map[PeerKey]int{key: 1}
	if m[same] != 1 {
		t.Fatal("PeerKey map lookup failed")
	}
	if _, ok := m[PeerKey{IP: netip.MustParseAddr("2a02:180:6:1::348c"), Port: 443}]; ok {
		t.Fatal("PeerKey matched a different port")
	}
	v4 := NewPeerAddr(netip.MustParseAddr("203.0.113.10"), 443)
	if got, want := v4.String(), "203.0.113.10:443"; got != want {
		t.Fatalf("IPv4 PeerAddr.String() = %q, want %q", got, want)
	}
}

// Full IPv6 client<->server handshake and bidirectional data over the mock
// link, including a max-size (1415-byte plaintext) frame and the batch path.
func TestClientServerIPv6HandshakeAndData(t *testing.T) {
	cliLink, srvLink := rawlink.NewMockPair()
	defer cliLink.Close()
	defer srvLink.Close()
	cliEnv, srvEnv := testEnvs6()

	srv, err := ListenServer(srvLink, ServerConfig{
		Env:            srvEnv,
		ListenPort:     40443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("ListenServer: %v", err)
	}
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cli, err := DialClient(ctx, cliLink, ClientConfig{
		Env:            cliEnv,
		ServerIP:       srvEnv.LocalIP,
		ServerPort:     40443,
		PSK:            []byte("test-psk"),
		Cipher:         "aes-256-gcm",
		VerifyChecksum: true,
	})
	if err != nil {
		t.Fatalf("DialClient IPv6: %v", err)
	}
	defer cli.Close()

	if got, want := cli.RemoteAddr().String(), "[2a02:180:6:1::348c]:40443"; got != want {
		t.Fatalf("RemoteAddr = %q, want %q", got, want)
	}

	// Max IPv6 plaintext (1415) must fit; 1416 must be rejected client-side.
	payload := bytes.Repeat([]byte{0x5A}, 1415)
	if _, err := cli.WriteTo(payload, cli.RemoteAddr()); err != nil {
		t.Fatalf("cli.WriteTo 1415B: %v", err)
	}
	if _, err := cli.WriteTo(make([]byte, 1416), cli.RemoteAddr()); err == nil {
		t.Fatal("cli.WriteTo 1416B succeeded, want payload-too-large")
	}

	buf := make([]byte, 1600)
	n, from, err := srv.ReadFrom(buf)
	if err != nil {
		t.Fatalf("srv.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], payload) {
		t.Fatalf("server got mismatched payload len=%d", n)
	}
	if pa, ok := from.(*PeerAddr); !ok || pa.IP != cliEnv.LocalIP {
		t.Fatalf("from = %v, want client IPv6 %s", from, cliEnv.LocalIP)
	}

	reply := bytes.Repeat([]byte{0xA5}, 1415)
	if _, err := srv.WriteTo(reply, from); err != nil {
		t.Fatalf("srv.WriteTo 1415B: %v", err)
	}
	n, _, err = cli.ReadFrom(buf)
	if err != nil {
		t.Fatalf("cli.ReadFrom: %v", err)
	}
	if !bytes.Equal(buf[:n], reply) {
		t.Fatalf("client got mismatched reply len=%d", n)
	}

	// Batch write path (WriteBatch) with IPv6 header offset.
	msgs := make([]ipv4.Message, 4)
	for i := range msgs {
		msgs[i].Buffers = [][]byte{bytes.Repeat([]byte{byte(i + 1)}, 1000)}
	}
	if _, err := cli.WriteBatch(msgs, 0); err != nil {
		t.Fatalf("cli.WriteBatch: %v", err)
	}
	for i := 0; i < 4; i++ {
		n, _, err := srv.ReadFrom(buf)
		if err != nil {
			t.Fatalf("srv.ReadFrom batch %d: %v", i, err)
		}
		if n != 1000 {
			t.Fatalf("batch msg %d len = %d, want 1000", i, n)
		}
	}
}
