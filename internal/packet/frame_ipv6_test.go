package packet

import (
	"bytes"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
)

func testTemplate6() HeaderTemplate {
	srcMAC := net.HardwareAddr{0x02, 0x11, 0x22, 0x33, 0x44, 0x55}
	dstMAC := net.HardwareAddr{0xfe, 0x00, 0xba, 0x75, 0x46, 0xd8}
	return NewHeaderTemplate(srcMAC, dstMAC,
		netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("2a02:180:6:1::348c"),
		45000, 443)
}

func TestIPv6TemplateShape(t *testing.T) {
	tpl := testTemplate6()
	if !tpl.IsIPv6() {
		t.Fatal("IsIPv6 = false")
	}
	if tpl.HeaderLen() != FixedHeaderLen6 || tpl.HeaderLen() != 74 {
		t.Fatalf("HeaderLen = %d, want 74", tpl.HeaderLen())
	}
	if tpl.MaxPayload() != 1440 {
		t.Fatalf("MaxPayload = %d, want 1440", tpl.MaxPayload())
	}
	if tpl.MaxPlaintext(false) != 1415 || tpl.MaxPlaintext(true) != 1411 {
		t.Fatalf("MaxPlaintext = %d/%d, want 1415/1411", tpl.MaxPlaintext(false), tpl.MaxPlaintext(true))
	}
}

func TestIPv6SYNBuildParseRoundTrip(t *testing.T) {
	tpl := testTemplate6()
	buf := make([]byte, MaxFrameSize)
	n := tpl.BuildSYN(buf, 0x11223344, 7)
	if n != SYNFrameLen6 {
		t.Fatalf("BuildSYN len = %d, want %d", n, SYNFrameLen6)
	}
	if et := binary.BigEndian.Uint16(buf[12:14]); et != EtherTypeIPv6 {
		t.Fatalf("EtherType = %#04x, want 0x86dd", et)
	}
	if buf[14]>>4 != 6 {
		t.Fatalf("IP version = %d, want 6", buf[14]>>4)
	}
	if pl := binary.BigEndian.Uint16(buf[18:20]); pl != TCPHeaderLen+SYNOptionsLen {
		t.Fatalf("IPv6 payload length = %d, want %d", pl, TCPHeaderLen+SYNOptionsLen)
	}
	if buf[20] != ProtoTCP {
		t.Fatalf("next header = %d, want 6", buf[20])
	}
	// MSS option must advertise the IPv6 payload cap.
	if mss := binary.BigEndian.Uint16(buf[FixedHeaderLen6+2 : FixedHeaderLen6+4]); mss != MaxTCPPayload6 {
		t.Fatalf("SYN MSS = %d, want %d", mss, MaxTCPPayload6)
	}

	var pf ParsedFrame
	if err := ParseFrame(buf[:n], true, &pf); err != nil {
		t.Fatalf("ParseFrame(SYN): %v", err)
	}
	if pf.SrcIP != netip.MustParseAddr("2001:db8::10") || pf.DstIP != netip.MustParseAddr("2a02:180:6:1::348c") {
		t.Fatalf("parsed IPs = %s -> %s", pf.SrcIP, pf.DstIP)
	}
	if pf.SrcPort != 45000 || pf.DstPort != 443 || pf.Seq != 0x11223344 || pf.Flags != FlagSYN {
		t.Fatalf("parsed TCP = %d->%d seq=%#x flags=%#x", pf.SrcPort, pf.DstPort, pf.Seq, pf.Flags)
	}
	if len(pf.Payload) != 0 {
		t.Fatalf("SYN payload len = %d, want 0 (options are header)", len(pf.Payload))
	}
}

func TestIPv6DataFrameRoundTrip(t *testing.T) {
	tpl := testTemplate6()
	payload := bytes.Repeat([]byte{0xAB}, MaxTCPPayload6)
	buf := make([]byte, MaxFrameSize)
	copy(buf[tpl.HeaderLen():], payload)
	n, err := tpl.BuildDataFrame(buf, len(payload), 1000, 2000, 9)
	if err != nil {
		t.Fatalf("BuildDataFrame: %v", err)
	}
	if n != FixedHeaderLen6+MaxTCPPayload6 {
		t.Fatalf("frame len = %d, want %d", n, FixedHeaderLen6+MaxTCPPayload6)
	}
	// Ethernet frame must stay within the 1514-byte standard MTU frame.
	if n > MaxEthernetFrame {
		t.Fatalf("frame len %d exceeds MaxEthernetFrame %d", n, MaxEthernetFrame)
	}
	var pf ParsedFrame
	if err := ParseFrame(buf[:n], true, &pf); err != nil {
		t.Fatalf("ParseFrame(data): %v", err)
	}
	if !bytes.Equal(pf.Payload, payload) {
		t.Fatal("payload mismatch after round trip")
	}
	if &pf.Payload[0] != &buf[FixedHeaderLen6] {
		t.Fatal("payload is not a zero-copy subslice at offset 74")
	}

	// One byte over the IPv6 cap must be rejected even though it fits IPv4.
	if _, err := tpl.BuildDataFrame(buf, MaxTCPPayload6+1, 1, 1, 1); err == nil {
		t.Fatalf("expected error for %d-byte payload on IPv6 template", MaxTCPPayload6+1)
	}
}

func TestIPv6ACKAndChecksumVerification(t *testing.T) {
	tpl := testTemplate6()
	buf := make([]byte, MaxFrameSize)
	n := tpl.BuildACK(buf, 500, 600, 3)
	if n != FixedHeaderLen6 {
		t.Fatalf("BuildACK len = %d, want %d", n, FixedHeaderLen6)
	}
	var pf ParsedFrame
	if err := ParseFrame(buf[:n], true, &pf); err != nil {
		t.Fatalf("ParseFrame(ACK): %v", err)
	}
	if pf.Flags != FlagACK || pf.Seq != 500 || pf.Ack != 600 {
		t.Fatalf("parsed ACK flags=%#x seq=%d ack=%d", pf.Flags, pf.Seq, pf.Ack)
	}
	// Corrupt the TCP checksum: verification must fail.
	buf[70] ^= 0xFF
	if err := ParseFrame(buf[:n], true, &pf); err != ErrBadTCPChecksum {
		t.Fatalf("corrupt checksum err = %v, want ErrBadTCPChecksum", err)
	}
}

func TestIPv6ParseRejectsExtensionHeadersAndTruncation(t *testing.T) {
	tpl := testTemplate6()
	buf := make([]byte, MaxFrameSize)
	n := tpl.BuildACK(buf, 1, 1, 1)

	// Hop-by-hop options next-header (0) is not supported.
	ext := append([]byte(nil), buf[:n]...)
	ext[20] = 0
	var pf ParsedFrame
	if err := ParseFrame(ext, true, &pf); err != ErrNotTCP {
		t.Fatalf("extension header err = %v, want ErrNotTCP", err)
	}
	// Fragment header (44) likewise.
	ext[20] = 44
	if err := ParseFrame(ext, true, &pf); err != ErrNotTCP {
		t.Fatalf("fragment header err = %v, want ErrNotTCP", err)
	}
	// Truncated inside the IPv6 header.
	if err := ParseFrame(buf[:40], true, &pf); err != ErrFrameTruncated {
		t.Fatalf("truncated err = %v, want ErrFrameTruncated", err)
	}
	// Payload length claiming more than the frame holds.
	bad := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(bad[18:20], 500)
	if err := ParseFrame(bad, true, &pf); err != ErrBadIPv6Header {
		t.Fatalf("oversized payload length err = %v, want ErrBadIPv6Header", err)
	}
	// Non-IP ethertype.
	bad2 := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(bad2[12:14], 0x0806) // ARP
	if err := ParseFrame(bad2, true, &pf); err != ErrNotIP {
		t.Fatalf("ARP ethertype err = %v, want ErrNotIP", err)
	}
}

func TestPseudoHeaderSumIPv6(t *testing.T) {
	src := netip.MustParseAddr("2001:db8::1")
	dst := netip.MustParseAddr("2a02:180:6:1::348c")
	got := PseudoHeaderSum(src, dst, ProtoTCP)

	// Independent RFC 8200 pseudo-header sum: src + dst + length(0 here) +
	// 3 zero bytes + next header, as 16-bit words.
	var want uint32
	for _, a := range []netip.Addr{src, dst} {
		b := a.As16()
		for i := 0; i < 16; i += 2 {
			want += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
	}
	want += uint32(ProtoTCP)
	if got != want {
		t.Fatalf("PseudoHeaderSum v6 = %#x, want %#x", got, want)
	}

	// A TCP segment checksummed with this pseudo sum must verify to zero,
	// and must not verify for a different destination.
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:2], 45000)
	binary.BigEndian.PutUint16(seg[2:4], 443)
	seg[12] = 0x50
	seg[13] = FlagSYN
	binary.BigEndian.PutUint16(seg[16:18], TCPChecksum(got, seg))
	if TCPChecksum(got, seg) != 0 {
		t.Fatal("TCP checksum does not verify under IPv6 pseudo-header")
	}
	other := netip.MustParseAddr("2a02:180:6:1::9999")
	if TCPChecksum(PseudoHeaderSum(src, other, ProtoTCP), seg) == 0 {
		t.Fatal("TCP checksum unexpectedly verifies for a different destination")
	}
}
