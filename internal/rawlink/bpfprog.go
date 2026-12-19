package rawlink

import "encoding/binary"

// bpfInsn is a classic BPF instruction with the canonical in-kernel layout
// (struct sock_filter on Linux, struct bpf_insn on BSD/macOS).
type bpfInsn struct {
	Code uint16
	Jt   uint8
	Jf   uint8
	K    uint32
}

// Classic BPF opcodes (identical numeric values on Linux and BSD/macOS).
const (
	bpfLD   = 0x00
	bpfLDX  = 0x01
	bpfJMP  = 0x05
	bpfRET  = 0x06
	bpfW    = 0x00
	bpfH    = 0x08
	bpfB    = 0x10
	bpfABS  = 0x20
	bpfIND  = 0x40
	bpfMSH  = 0xa0
	bpfJEQ  = 0x10
	bpfJSET = 0x40
	bpfK    = 0x00

	bpfSnapLen = 8192
)

// buildFlowBPF compiles a minimal cBPF program (operating on full Ethernet
// frames, DLT_EN10MB) that accepts only the Fake-TCP flow described by spec:
// IP + TCP, non-fragmented, matching IPs and the server port. The address
// family comes from the spec; all peers must share it.
func buildFlowBPF(spec FilterSpec) []bpfInsn {
	if spec.IsIPv6() {
		return buildFlowBPF6(spec)
	}
	return buildFlowBPF4(spec)
}

const (
	bpfJmpDrop   = 0xFE
	bpfJmpAccept = 0xFF
)

// resolveBPFJumps appends accept/drop RET instructions and rewrites the
// placeholder jump offsets in f to reach them.
func resolveBPFJumps(f []bpfInsn) []bpfInsn {
	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen},
		bpfInsn{Code: bpfRET | bpfK, K: 0},
	)
	for i := 0; i < acceptIdx; i++ {
		switch f[i].Jt {
		case bpfJmpAccept:
			f[i].Jt = uint8(acceptIdx - (i + 1))
		case bpfJmpDrop:
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		switch f[i].Jf {
		case bpfJmpAccept:
			f[i].Jf = uint8(acceptIdx - (i + 1))
		case bpfJmpDrop:
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

// buildFlowBPF6 is the IPv6 variant: EtherType 0x86DD, Next Header (offset
// 14+6=20) must be TCP directly (no extension headers, which also excludes
// fragments), fixed 40-byte header so TCP ports sit at fixed offsets
// (src 54, dst 56), addresses compared as four 32-bit words
// (src at 14+8=22, dst at 14+24=38).
func buildFlowBPF6(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	// EtherType == 0x86DD (IPv6)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: bpfJmpDrop, K: 0x86DD},
	)
	// Next Header == 6 (TCP) at offset 20; extension headers fail this check.
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 20},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: bpfJmpDrop, K: 6},
	)
	matchAddr := func(off uint32, ip [16]byte) {
		for w := 0; w < 4; w++ {
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: off + uint32(4*w)},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: bpfJmpDrop, K: binary.BigEndian.Uint32(ip[4*w:])},
			)
		}
	}

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			matchAddr(38, spec.LocalIP.As16())
		}
		// TCP dst port at fixed offset 56.
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 56},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: bpfJmpAccept, Jf: bpfJmpDrop, K: uint32(spec.Port)},
		)
		return resolveBPFJumps(f)
	}

	// Client: dst must be our local IPv6 address.
	if spec.LocalIP.IsValid() {
		matchAddr(38, spec.LocalIP.As16())
	}
	peers := spec.clientPeers()
	// Each peer costs 10 instructions (4 addr words + port); keep jump
	// offsets within uint8. Beyond 20 peers (or on family mismatch) fall
	// back to localIP+TCP match, mirroring the IPv4 builder.
	usable := len(peers) > 0 && len(peers) <= 20
	for _, p := range peers {
		if !p.RemoteIP.Is6() {
			usable = false
		}
	}
	if !usable {
		// Accept anything IPv6/TCP to our local address; placeholder drop
		// jumps are resolved past this RET by resolveBPFJumps.
		f = append(f, bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen})
		return resolveBPFJumps(f)
	}
	for idx, p := range peers {
		isLast := idx == len(peers)-1
		src := p.RemoteIP.As16()
		for w := 0; w < 4; w++ {
			jf := uint8(0)
			if w == 0 && !isLast {
				// Skip remaining words + port check of this peer:
				// 3 word pairs (6) + port pair (2) = 8, plus this pair's
				// own second half already counted via +1 base below.
				jf = 8
			} else if isLast {
				jf = bpfJmpDrop
			}
			// For non-last peers, a mismatch in words 1..3 must also skip
			// to the next peer; the offset depends on the word index.
			if !isLast && w > 0 {
				jf = uint8(8 - 2*w)
			}
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 22 + uint32(4*w)},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jf, K: binary.BigEndian.Uint32(src[4*w:])},
			)
		}
		jfPort := uint8(0)
		if isLast {
			jfPort = bpfJmpDrop
		}
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 54},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: bpfJmpAccept, Jf: jfPort, K: uint32(p.Port)},
		)
	}
	return resolveBPFJumps(f)
}

func buildFlowBPF4(spec FilterSpec) []bpfInsn {
	var f []bpfInsn
	const (
		jmpDrop   = 0xFE
		jmpAccept = 0xFF
	)

	// EtherType == 0x0800 (IPv4)
	f = append(f,
		bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 12},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 0x0800},
	)
	// IPv4 Protocol == 6 (TCP) at offset 14+9=23
	f = append(f,
		bpfInsn{Code: bpfLD | bpfB | bpfABS, K: 23},
		bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: 6},
	)

	if spec.IsServer {
		if spec.LocalIP.IsValid() && !spec.LocalIP.IsUnspecified() {
			local4 := spec.LocalIP.As4()
			dstIP := binary.BigEndian.Uint32(local4[:])
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			)
		}
		// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
		)
		// X = 4 * (byte[14] & 0x0f) = IPv4 header length
		f = append(f, bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14})
		// TCP dst port [X+16]
		f = append(f,
			bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 16},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jmpDrop, K: uint32(spec.Port)},
		)
	} else {
		local4 := spec.LocalIP.As4()
		dstIP := binary.BigEndian.Uint32(local4[:])
		f = append(f,
			bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 30},
			bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jmpDrop, K: dstIP},
			// Non-fragmented IPv4 check (Flags/FragOffset at 14+6=20, mask 0x1fff == 0)
			bpfInsn{Code: bpfLD | bpfH | bpfABS, K: 20},
			bpfInsn{Code: bpfJMP | bpfJSET | bpfK, Jt: jmpDrop, Jf: 0, K: 0x1fff},
			// X = 4 * (byte[14] & 0x0f) = IPv4 header length
			bpfInsn{Code: bpfLDX | bpfB | bpfMSH, K: 14},
		)

		peers := spec.clientPeers()
		// Keep cBPF jump offsets strictly within uint8 bounds (<254 insns); >50 peers fall back to localIP+TCP match.
		if len(peers) == 0 || len(peers) > 50 {
			f[len(f)-1] = bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen}
			_ = jmpAccept
			// Rewrite prior jmpDrop placeholders directly to dropIdx.
			dropIdx := len(f)
			f = append(f, bpfInsn{Code: bpfRET | bpfK, K: 0})
			for i := 0; i < dropIdx-1; i++ {
				if f[i].Jt == jmpDrop {
					f[i].Jt = uint8(dropIdx - (i + 1))
				}
				if f[i].Jf == jmpDrop {
					f[i].Jf = uint8(dropIdx - (i + 1))
				}
			}
			return f
		}

		for idx, p := range peers {
			remote4 := p.RemoteIP.As4()
			srcIP := binary.BigEndian.Uint32(remote4[:])
			isLast := idx == len(peers)-1
			jfSrc := uint8(2)
			jfPort := uint8(0)
			if isLast {
				jfSrc = jmpDrop
				jfPort = jmpDrop
			}
			f = append(f,
				bpfInsn{Code: bpfLD | bpfW | bpfABS, K: 26},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: 0, Jf: jfSrc, K: srcIP},
				bpfInsn{Code: bpfLD | bpfH | bpfIND, K: 14},
				bpfInsn{Code: bpfJMP | bpfJEQ | bpfK, Jt: jmpAccept, Jf: jfPort, K: uint32(p.Port)},
			)
		}
	}

	acceptIdx := len(f)
	dropIdx := acceptIdx + 1
	f = append(f,
		bpfInsn{Code: bpfRET | bpfK, K: bpfSnapLen},
		bpfInsn{Code: bpfRET | bpfK, K: 0},
	)

	// Resolve placeholder jump offsets relative to next instruction (i+1).
	for i := 0; i < acceptIdx; i++ {
		switch f[i].Jt {
		case jmpAccept:
			f[i].Jt = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jt = uint8(dropIdx - (i + 1))
		}
		switch f[i].Jf {
		case jmpAccept:
			f[i].Jf = uint8(acceptIdx - (i + 1))
		case jmpDrop:
			f[i].Jf = uint8(dropIdx - (i + 1))
		}
	}
	return f
}

// BSD/macOS bpf(4) read buffer layout. On macOS userland, struct bpf_hdr is
// { struct timeval32 bh_tstamp (8B); u32 bh_caplen; u32 bh_datalen; u16 bh_hdrlen; }
// and records are padded to BPF_WORDALIGN (sizeof(int32) = 4).
const (
	darwinBPFCaplenOff = 8
	darwinBPFHdrlenOff = 16
	darwinBPFHdrMin    = 18
	darwinBPFAlign     = 4
)

func bpfWordAlign(x, align int) int {
	return (x + align - 1) &^ (align - 1)
}

// nextDarwinBPFRecord extracts the next captured frame from a bpf(4) read buffer
// buf[off:end]. It returns the frame payload slice (aliasing buf), the offset of
// the following record, and ok=false when no further valid record exists.
func nextDarwinBPFRecord(buf []byte, off, end int) (frame []byte, next int, ok bool) {
	if end > len(buf) {
		end = len(buf)
	}
	if off < 0 || end-off < darwinBPFHdrMin {
		return nil, end, false
	}
	hdr := buf[off:end]
	caplen := int(binary.NativeEndian.Uint32(hdr[darwinBPFCaplenOff : darwinBPFCaplenOff+4]))
	hdrlen := int(binary.NativeEndian.Uint16(hdr[darwinBPFHdrlenOff : darwinBPFHdrlenOff+2]))
	if hdrlen < darwinBPFHdrMin || caplen < 0 {
		return nil, end, false
	}
	start := off + hdrlen
	stop := start + caplen
	if stop > end || start > stop {
		return nil, end, false
	}
	next = off + bpfWordAlign(hdrlen+caplen, darwinBPFAlign)
	if next > end {
		next = end
	}
	return buf[start:stop], next, true
}
