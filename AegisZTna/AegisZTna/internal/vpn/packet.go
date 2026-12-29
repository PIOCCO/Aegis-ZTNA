package vpn

import (
	"encoding/binary"
	"fmt"
	"net"
)

// IPv4Header represents parsed fields from an IPv4 packet header.
type IPv4Header struct {
	Version        uint8
	IHL            uint8
	TOS            uint8
	TotalLength    uint16
	Identification uint16
	Flags          uint8
	FragmentOffset uint16
	TTL            uint8
	Protocol       uint8
	Checksum       uint16
	SourceIP       net.IP
	DestinationIP  net.IP
}

// ParseIPv4Header extracts routing and validation fields from a raw IPv4 packet.
func ParseIPv4Header(packet []byte) (*IPv4Header, error) {
	if len(packet) < IPv4HeaderMinLen {
		return nil, fmt.Errorf("%w: packet size %d < min header %d", ErrPacketTooShort, len(packet), IPv4HeaderMinLen)
	}

	versionAndIHL := packet[0]
	version := versionAndIHL >> 4
	ihl := versionAndIHL & 0x0F

	if version != 4 {
		return nil, fmt.Errorf("%w: non-IPv4 packet (version %d)", ErrInvalidIPPacket, version)
	}
	if ihl < 5 {
		return nil, fmt.Errorf("%w: invalid header length %d", ErrInvalidIPPacket, ihl)
	}

	headerLen := int(ihl) * 4
	if len(packet) < headerLen {
		return nil, fmt.Errorf("%w: packet truncated (%d bytes, header claims %d)", ErrInvalidIPPacket, len(packet), headerLen)
	}

	totalLen := binary.BigEndian.Uint16(packet[2:4])
	if int(totalLen) > len(packet) {
		return nil, fmt.Errorf("%w: packet truncated (total length %d > buffer %d)", ErrInvalidIPPacket, totalLen, len(packet))
	}

	srcIP := make(net.IP, 4)
	copy(srcIP, packet[12:16])

	dstIP := make(net.IP, 4)
	copy(dstIP, packet[16:20])

	return &IPv4Header{
		Version:       version,
		IHL:           ihl,
		TOS:           packet[1],
		TotalLength:   totalLen,
		TTL:           packet[8],
		Protocol:      packet[9],
		SourceIP:      srcIP,
		DestinationIP: dstIP,
	}, nil
}

// ValidatePacket inspects an IPv4 packet and enforces anti-spoofing boundaries.
// If expectedSourceIP is non-nil, the packet's source IP MUST match it exactly.
func ValidatePacket(packet []byte, expectedSourceIP net.IP) (*IPv4Header, error) {
	hdr, err := ParseIPv4Header(packet)
	if err != nil {
		return nil, err
	}

	if expectedSourceIP != nil {
		expected4 := expectedSourceIP.To4()
		if expected4 == nil || !hdr.SourceIP.Equal(expected4) {
			return nil, fmt.Errorf("%w: packet claims source %s, session requires %s",
				ErrSpoofedSourceIP, hdr.SourceIP.String(), expectedSourceIP.String())
		}
	}

	return hdr, nil
}

// BuildTestIPv4Packet constructs a valid IPv4 packet with a UDP dummy payload for testing.
func BuildTestIPv4Packet(srcIP, dstIP net.IP, payload []byte) []byte {
	src4 := srcIP.To4()
	dst4 := dstIP.To4()
	if src4 == nil || dst4 == nil {
		return nil
	}

	headerLen := 20
	totalLen := headerLen + len(payload)

	packet := make([]byte, totalLen)
	packet[0] = (4 << 4) | 5 // IPv4, IHL = 5 (20 bytes)
	packet[1] = 0            // TOS
	binary.BigEndian.PutUint16(packet[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(packet[4:6], 1001) // Identification
	packet[6] = 0x40                              // Flags: Don't Fragment
	packet[7] = 0                                 // Fragment Offset
	packet[8] = 64                                // TTL
	packet[9] = 17                                // Protocol: UDP (or custom test)
	packet[10] = 0                                // Checksum (optional for raw tests)
	packet[11] = 0

	copy(packet[12:16], src4)
	copy(packet[16:20], dst4)
	copy(packet[20:], payload)

	return packet
}
