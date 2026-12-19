package packet

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
)

const (
	EthHeaderLen  = 14
	VLANHeaderLen = 4
	IPv4HeaderLen = 20
	IPv6HeaderLen = 40
	TCPHeaderLen  = 20
	// FixedHeaderLen is the Ethernet+IPv4+TCP header length.
	FixedHeaderLen = EthHeaderLen + IPv4HeaderLen + TCPHeaderLen // 54
	// FixedHeaderLen6 is the Ethernet+IPv6+TCP header length (no extension headers).
	FixedHeaderLen6  = EthHeaderLen + IPv6HeaderLen + TCPHeaderLen // 74
	SYNOptionsLen    = 12
	SYNFrameLen      = FixedHeaderLen + SYNOptionsLen // 66
	SYNFrameLen6     = FixedHeaderLen6 + SYNOptionsLen
	MaxFrameSize     = 1600
	MaxEthernetFrame = 1514
	MaxTCPPayload    = 1460
	// MaxTCPPayload6 is the TCP payload cap on a 1500-byte MTU IPv6 path
	// (1500 - 40 IPv6 - 20 TCP).
	MaxTCPPayload6      = 1440
	AEADHeaderLen       = 9
	AEADTagLen          = 16
	MaxPlaintextLen     = MaxTCPPayload - AEADHeaderLen - AEADTagLen  // 1435
	MaxPlaintextLen6    = MaxTCPPayload6 - AEADHeaderLen - AEADTagLen // 1415
	TLSRecordHeaderLen  = 5
	TLSDataHeaderLen    = TLSRecordHeaderLen + 8                         // 13 (5B TLS hdr + 8B masked counter)
	MaxTLSPlaintextLen  = MaxTCPPayload - TLSDataHeaderLen - AEADTagLen  // 1431
	MaxTLSPlaintextLen6 = MaxTCPPayload6 - TLSDataHeaderLen - AEADTagLen // 1411

	EtherTypeIPv4 uint16 = 0x0800
	EtherTypeIPv6 uint16 = 0x86DD
	EtherTypeVLAN uint16 = 0x8100
	ProtoTCP      uint8  = 6

	FlagFIN uint8 = 0x01
	FlagSYN uint8 = 0x02
	FlagRST uint8 = 0x04
	FlagPSH uint8 = 0x08
	FlagACK uint8 = 0x10

	DefaultWindow      uint16 = 65535
	DefaultWindowScale uint8  = 7
	DefaultWindowSize  uint32 = uint32(DefaultWindow) << DefaultWindowScale
)

// Standard 12-byte 4-byte-aligned TCP SYN options:
// MSS (4B) + NOP (1B) + WScale=7 (3B) + NOP (1B) + NOP (1B) + SACKPerm (2B) = 12B.
// The MSS value is patched per address family (1460 IPv4 / 1440 IPv6) when a
// SYN or SYN-ACK is built; the template below carries the IPv4 value.
var synTCPOptions = [SYNOptionsLen]byte{
	0x02, 0x04, 0x05, 0xB4, // MSS = 1460
	0x01,             // NOP
	0x03, 0x03, 0x07, // Window Scale = 7
	0x01, 0x01, // NOP, NOP
	0x04, 0x02, // SACK Permitted
}

var (
	ErrPayloadTooLarge = errors.New("payload exceeds max TCP payload for address family")
	ErrBufferTooSmall  = errors.New("frame buffer too small")
	ErrFrameTruncated  = errors.New("frame truncated")
	ErrNotIPv4         = errors.New("non-IPv4 ethertype")
	ErrNotIP           = errors.New("non-IP ethertype")
	ErrNotTCP          = errors.New("non-TCP IP protocol")
	ErrBadIPv4Header   = errors.New("invalid IPv4 header")
	ErrBadIPv6Header   = errors.New("invalid IPv6 header")
	ErrBadTCPHeader    = errors.New("invalid TCP header")
	ErrBadIPv4Checksum = errors.New("invalid IPv4 header checksum")
	ErrBadTCPChecksum  = errors.New("invalid TCP checksum")
)

type FramePool struct {
	pool sync.Pool
}

func NewFramePool() *FramePool {
	return &FramePool{
		pool: sync.Pool{
			New: func() any {
				return new([MaxFrameSize]byte)
			},
		},
	}
}

func (p *FramePool) Get() *[MaxFrameSize]byte {
	return p.pool.Get().(*[MaxFrameSize]byte)
}

func (p *FramePool) Put(b *[MaxFrameSize]byte) {
	if b != nil {
		p.pool.Put(b)
	}
}

// HeaderTemplate is a prebuilt Ethernet+IP+TCP header for one flow. The
// address family is fixed by the src/dst addresses given to NewHeaderTemplate:
// both IPv4 (54-byte header) or both IPv6 (74-byte header, no extension
// headers). Callers writing payload into a frame buffer must place it at
// buf[t.HeaderLen():] and respect t.MaxPayload().
type HeaderTemplate struct {
	hdr       [FixedHeaderLen6]byte
	headerLen int
	is6       bool
	pseudoSum uint32
}

func NewHeaderTemplate(srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP netip.Addr, srcPort, dstPort uint16) HeaderTemplate {
	var t HeaderTemplate
	t.is6 = srcIP.Is6()

	// Ethernet header [0:14]
	copy(t.hdr[0:6], dstMAC)
	copy(t.hdr[6:12], srcMAC)

	if t.is6 {
		t.headerLen = FixedHeaderLen6
		binary.BigEndian.PutUint16(t.hdr[12:14], EtherTypeIPv6)

		// IPv6 header [14:54]: version/traffic-class/flow-label, payload
		// length (patched per packet), next header=TCP, hop limit. No header
		// checksum and no identification field in IPv6.
		t.hdr[14] = 0x60 // Version=6, traffic class / flow label = 0
		binary.BigEndian.PutUint16(t.hdr[18:20], TCPHeaderLen)
		t.hdr[20] = ProtoTCP // Next Header
		t.hdr[21] = 64       // Hop Limit
		src := srcIP.As16()
		dst := dstIP.As16()
		copy(t.hdr[22:38], src[:])
		copy(t.hdr[38:54], dst[:])
	} else {
		t.headerLen = FixedHeaderLen
		binary.BigEndian.PutUint16(t.hdr[12:14], EtherTypeIPv4)

		// IPv4 header [14:34]
		t.hdr[14] = 0x45                                 // Version=4, IHL=5 (20B)
		t.hdr[15] = 0x00                                 // DSCP/ECN
		binary.BigEndian.PutUint16(t.hdr[16:18], 40)     // TotalLength (patched per packet)
		binary.BigEndian.PutUint16(t.hdr[18:20], 0)      // ID (patched per packet)
		binary.BigEndian.PutUint16(t.hdr[20:22], 0x4000) // Don't Fragment
		t.hdr[22] = 64                                   // TTL
		t.hdr[23] = ProtoTCP                             // Protocol=TCP
		binary.BigEndian.PutUint16(t.hdr[24:26], 0)      // Header Checksum
		src := srcIP.As4()
		dst := dstIP.As4()
		copy(t.hdr[26:30], src[:])
		copy(t.hdr[30:34], dst[:])
	}

	// TCP header [headerLen-20 : headerLen]
	tcpOff := t.headerLen - TCPHeaderLen
	binary.BigEndian.PutUint16(t.hdr[tcpOff:tcpOff+2], srcPort)
	binary.BigEndian.PutUint16(t.hdr[tcpOff+2:tcpOff+4], dstPort)
	t.hdr[tcpOff+12] = 0x50 // DataOffset=5 (20B)
	t.hdr[tcpOff+13] = 0    // Flags (patched per packet)
	binary.BigEndian.PutUint16(t.hdr[tcpOff+14:tcpOff+16], DefaultWindow)
	binary.BigEndian.PutUint16(t.hdr[tcpOff+16:tcpOff+18], 0) // Checksum
	binary.BigEndian.PutUint16(t.hdr[tcpOff+18:tcpOff+20], 0) // Urgent

	t.pseudoSum = PseudoHeaderSum(srcIP, dstIP, ProtoTCP)
	return t
}

// HeaderLen returns the Ethernet+IP+TCP header length (54 IPv4, 74 IPv6).
// Payload must be written at buf[HeaderLen():] before BuildDataFrame.
func (t *HeaderTemplate) HeaderLen() int { return t.headerLen }

// IsIPv6 reports whether this template builds IPv6 frames.
func (t *HeaderTemplate) IsIPv6() bool { return t.is6 }

// MaxPayload returns the maximum TCP payload for this template's family
// (1460 IPv4, 1440 IPv6 on a 1500-byte MTU).
func (t *HeaderTemplate) MaxPayload() int {
	if t.is6 {
		return MaxTCPPayload6
	}
	return MaxTCPPayload
}

// MaxPlaintext returns the maximum AEAD plaintext that fits one frame of this
// template's family, for native (tls=false) or TLS-camouflage framing.
func (t *HeaderTemplate) MaxPlaintext(tls bool) int {
	if t.is6 {
		if tls {
			return MaxTLSPlaintextLen6
		}
		return MaxPlaintextLen6
	}
	if tls {
		return MaxTLSPlaintextLen
	}
	return MaxPlaintextLen
}

func (t *HeaderTemplate) finishHeader(buf []byte, ipTotalLen int, dataOffsetWords uint8, seq, ack uint32, flags uint8, window uint16, ipID uint16) int {
	frameLen := EthHeaderLen + ipTotalLen
	if t.is6 {
		// IPv6 payload length excludes the 40-byte fixed header.
		binary.BigEndian.PutUint16(buf[18:20], uint16(ipTotalLen-IPv6HeaderLen))
	} else {
		// IPv4 dynamic fields
		binary.BigEndian.PutUint16(buf[16:18], uint16(ipTotalLen))
		binary.BigEndian.PutUint16(buf[18:20], ipID)
		buf[24] = 0
		buf[25] = 0
		binary.BigEndian.PutUint16(buf[24:26], IPv4Checksum(buf[14:34]))
	}

	// TCP dynamic fields
	tcpOff := t.headerLen - TCPHeaderLen
	binary.BigEndian.PutUint32(buf[tcpOff+4:tcpOff+8], seq)
	binary.BigEndian.PutUint32(buf[tcpOff+8:tcpOff+12], ack)
	buf[tcpOff+12] = dataOffsetWords << 4
	buf[tcpOff+13] = flags
	binary.BigEndian.PutUint16(buf[tcpOff+14:tcpOff+16], window)
	buf[tcpOff+16] = 0
	buf[tcpOff+17] = 0
	binary.BigEndian.PutUint16(buf[tcpOff+16:tcpOff+18], TCPChecksum(t.pseudoSum, buf[tcpOff:frameLen]))
	return frameLen
}

func (t *HeaderTemplate) ipHeaderLen() int {
	if t.is6 {
		return IPv6HeaderLen
	}
	return IPv4HeaderLen
}

func (t *HeaderTemplate) buildSYNLike(buf []byte, seq, ack uint32, flags uint8, ipID uint16) int {
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	copy(buf[t.headerLen:t.headerLen+SYNOptionsLen], synTCPOptions[:])
	// Patch advertised MSS for the address family.
	binary.BigEndian.PutUint16(buf[t.headerLen+2:t.headerLen+4], uint16(t.MaxPayload()))
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen+SYNOptionsLen, 8, seq, ack, flags, DefaultWindow, ipID)
}

// BuildSYN writes an Ethernet+IP+TCP SYN frame with 12B options into buf
// (66 bytes IPv4, 86 bytes IPv6).
func (t *HeaderTemplate) BuildSYN(buf []byte, seq uint32, ipID uint16) int {
	return t.buildSYNLike(buf, seq, 0, FlagSYN, ipID)
}

// BuildSYNACK writes an Ethernet+IP+TCP SYN-ACK frame with 12B options into buf.
func (t *HeaderTemplate) BuildSYNACK(buf []byte, seq, ack uint32, ipID uint16) int {
	return t.buildSYNLike(buf, seq, ack, FlagSYN|FlagACK, ipID)
}

// BuildACK writes a pure ACK frame into buf.
func (t *HeaderTemplate) BuildACK(buf []byte, seq, ack uint32, ipID uint16) int {
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen, 5, seq, ack, FlagACK, DefaultWindow, ipID)
}

// BuildACKWithWindow writes a pure ACK frame with a custom TCP window into buf.
func (t *HeaderTemplate) BuildACKWithWindow(buf []byte, seq, ack uint32, window uint16, ipID uint16) int {
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen, 5, seq, ack, FlagACK, window, ipID)
}

// BuildFINACK writes a FIN|ACK frame for graceful TCP connection teardown.
func (t *HeaderTemplate) BuildFINACK(buf []byte, seq, ack uint32, ipID uint16) int {
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen, 5, seq, ack, FlagFIN|FlagACK, DefaultWindow, ipID)
}

// BuildRST writes a RST|ACK frame into buf.
func (t *HeaderTemplate) BuildRST(buf []byte, seq, ack uint32, ipID uint16) int {
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen, 5, seq, ack, FlagRST|FlagACK, DefaultWindow, ipID)
}

// BuildDataFrame patches the L2/L3/L4 header in-place assuming TCP payload
// of length payloadLen has already been written at buf[t.HeaderLen():].
func (t *HeaderTemplate) BuildDataFrame(buf []byte, payloadLen int, seq, ack uint32, ipID uint16) (int, error) {
	return t.BuildDataFrameWithOpts(buf, payloadLen, seq, ack, FlagPSH|FlagACK, DefaultWindow, ipID)
}

// BuildDataFrameWithOpts patches the L2/L3/L4 header with explicit TCP flags and window.
func (t *HeaderTemplate) BuildDataFrameWithOpts(buf []byte, payloadLen int, seq, ack uint32, flags uint8, window uint16, ipID uint16) (int, error) {
	if payloadLen < 0 || payloadLen > t.MaxPayload() {
		return 0, fmt.Errorf("%w: got %d, max %d", ErrPayloadTooLarge, payloadLen, t.MaxPayload())
	}
	if len(buf) < t.headerLen+payloadLen {
		return 0, ErrBufferTooSmall
	}
	copy(buf[:t.headerLen], t.hdr[:t.headerLen])
	return t.finishHeader(buf, t.ipHeaderLen()+TCPHeaderLen+payloadLen, 5, seq, ack, flags, window, ipID), nil
}

type ParsedFrame struct {
	SrcMAC  [6]byte
	DstMAC  [6]byte
	SrcIP   netip.Addr
	DstIP   netip.Addr
	SrcPort uint16
	DstPort uint16
	Seq     uint32
	Ack     uint32
	Flags   uint8
	Window  uint16
	Payload []byte // zero-copy subslice of raw input
}

// ParseFrame parses an Ethernet (with optional 802.1Q VLAN tag) + IPv4/IPv6 + TCP frame in-place.
func ParseFrame(raw []byte, verifyChecksum bool, out *ParsedFrame) error {
	return parseFrameInternal(raw, verifyChecksum, verifyChecksum, out)
}

// ParseFrameDataFast parses an Ethernet + IPv4/IPv6 + TCP frame in-place like ParseFrame,
// verifying the IPv4 header checksum on every packet (IPv6 has none) and the TCP checksum on
// control frames (SYN, RST, empty ACKs), while skipping the redundant software TCP
// payload checksum on data-carrying packets immediately verified by 128-bit AEAD.
func ParseFrameDataFast(raw []byte, verifyChecksum bool, out *ParsedFrame) error {
	return parseFrameInternal(raw, verifyChecksum, false, out)
}

func parseFrameInternal(raw []byte, verifyIPChecksum bool, forceTCPChecksum bool, out *ParsedFrame) error {
	if len(raw) < EthHeaderLen {
		return ErrFrameTruncated
	}
	copy(out.DstMAC[:], raw[0:6])
	copy(out.SrcMAC[:], raw[6:12])
	etherType := binary.BigEndian.Uint16(raw[12:14])
	l3Off := EthHeaderLen
	if etherType == EtherTypeVLAN {
		if len(raw) < EthHeaderLen+VLANHeaderLen {
			return ErrFrameTruncated
		}
		etherType = binary.BigEndian.Uint16(raw[16:18])
		l3Off += VLANHeaderLen
	}

	var tcpSeg []byte
	var totalLen int // IP total length, for the GRO checksum guard below
	switch etherType {
	case EtherTypeIPv4:
		if len(raw) < l3Off+IPv4HeaderLen {
			return ErrFrameTruncated
		}
		ipHdr := raw[l3Off:]
		version := ipHdr[0] >> 4
		ihl := int(ipHdr[0]&0x0F) * 4
		if version != 4 || ihl < IPv4HeaderLen {
			return ErrBadIPv4Header
		}
		totalLen = int(binary.BigEndian.Uint16(ipHdr[2:4]))
		if totalLen < ihl+TCPHeaderLen || l3Off+totalLen > len(raw) {
			return ErrBadIPv4Header
		}
		if ipHdr[9] != ProtoTCP {
			return ErrNotTCP
		}
		if verifyIPChecksum && IPv4Checksum(ipHdr[:ihl]) != 0 {
			return ErrBadIPv4Checksum
		}
		out.SrcIP = netip.AddrFrom4([4]byte(ipHdr[12:16]))
		out.DstIP = netip.AddrFrom4([4]byte(ipHdr[16:20]))
		tcpSeg = ipHdr[ihl:totalLen]
	case EtherTypeIPv6:
		if len(raw) < l3Off+IPv6HeaderLen {
			return ErrFrameTruncated
		}
		ipHdr := raw[l3Off:]
		if ipHdr[0]>>4 != 6 {
			return ErrBadIPv6Header
		}
		// No extension-header support: Next Header must be TCP directly.
		// Extension headers (hop-by-hop, routing, fragment, ...) are rejected
		// as non-TCP; our own sender never emits them.
		if ipHdr[6] != ProtoTCP {
			return ErrNotTCP
		}
		payloadLen := int(binary.BigEndian.Uint16(ipHdr[4:6]))
		totalLen = IPv6HeaderLen + payloadLen
		if payloadLen < TCPHeaderLen || l3Off+totalLen > len(raw) {
			return ErrBadIPv6Header
		}
		out.SrcIP = netip.AddrFrom16([16]byte(ipHdr[8:24]))
		out.DstIP = netip.AddrFrom16([16]byte(ipHdr[24:40]))
		tcpSeg = ipHdr[IPv6HeaderLen:totalLen]
	default:
		return ErrNotIP
	}

	if len(tcpSeg) < TCPHeaderLen {
		return ErrBadTCPHeader
	}
	dataOffset := int(tcpSeg[12]>>4) * 4
	if dataOffset < TCPHeaderLen || dataOffset > len(tcpSeg) {
		return ErrBadTCPHeader
	}
	out.SrcPort = binary.BigEndian.Uint16(tcpSeg[0:2])
	out.DstPort = binary.BigEndian.Uint16(tcpSeg[2:4])
	out.Seq = binary.BigEndian.Uint32(tcpSeg[4:8])
	out.Ack = binary.BigEndian.Uint32(tcpSeg[8:12])
	out.Flags = tcpSeg[13]
	out.Window = binary.BigEndian.Uint16(tcpSeg[14:16])
	out.Payload = tcpSeg[dataOffset:]

	// On Linux NICs with GRO enabled, multi-segment TCP frames (>1500B IP total length,
	// e.g. post-quantum TLS ClientHello) are coalesced by the kernel after validating
	// per-segment checksums and carry a partial pseudo-header checksum (CHECKSUM_PARTIAL).
	needTCPChecksum := forceTCPChecksum || (verifyIPChecksum && (len(out.Payload) == 0 || (out.Flags&(FlagSYN|FlagRST)) != 0))
	if needTCPChecksum && totalLen <= 1500 {
		pseudoSum := PseudoHeaderSum(out.SrcIP, out.DstIP, ProtoTCP)
		if TCPChecksum(pseudoSum, tcpSeg) != 0 {
			return ErrBadTCPChecksum
		}
	}
	return nil
}
