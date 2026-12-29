package vpn

import (
	"errors"
	"net"
	"time"
)

const (
	// DefaultMTU is the standard MTU for AegisZTNA VPN interfaces.
	// 1420 bytes allows encapsulation overhead inside standard 1500 byte Ethernet frames.
	DefaultMTU = 1420

	// IPv4HeaderMinLen is the minimum length in bytes of an IPv4 header.
	IPv4HeaderMinLen = 20
)

var (
	ErrDeviceClosed    = errors.New("tun device is closed")
	ErrBufferTooSmall  = errors.New("buffer smaller than MTU")
	ErrInvalidIPPacket = errors.New("invalid or malformed IP packet")
	ErrSpoofedSourceIP = errors.New("source IP does not match session virtual IP")
	ErrPacketTooShort  = errors.New("packet length shorter than IPv4 header minimum")

	// Sentinels returned by in-memory devices (see MemoryDevice).
	ErrEmptyPacket = errors.New("empty packet")
	ErrQueueFull   = errors.New("device packet queue is full")
	ErrReadTimeout = errors.New("timed out waiting for packet")
)

// Device represents a virtual Layer-3 network TUN interface.
type Device interface {
	// Name returns the OS interface name (e.g. "aegis0").
	Name() string
	// Read reads an outgoing IP packet from the TUN interface (OS stack -> VPN tunnel).
	Read(buf []byte) (int, error)
	// Write injects an incoming IP packet into the TUN interface (VPN tunnel -> OS stack).
	Write(buf []byte) (int, error)
	// MTU returns the Maximum Transmission Unit configured for this interface.
	MTU() int
	// LocalIP returns the assigned virtual IP for this device.
	LocalIP() net.IP
	// Close tears down the device and releases kernel resources.
	Close() error
}

// InboundInspector lets a test play the role of the host OS network stack on the
// far side of a Device. It is implemented only by in-memory devices (MemoryDevice);
// it is deliberately NOT implemented by the Linux kernel TUN device.
//
// Packet directions, from the Device's point of view:
//
//	OS stack --InjectOutbound--> [Device] --Read--> tunnel   (outbound: OS -> VPN)
//	OS stack <--ReadInbound----- [Device] <--Write-- tunnel  (inbound:  VPN -> OS)
//
// InjectOutbound emulates the OS emitting an IP packet: the next Device.Read
// returns it. ReadInbound observes what the tunnel delivered with Device.Write,
// waiting up to timeout and returning ErrReadTimeout if nothing arrives.
//
// A kernel TUN fd is not a loopback: bytes written to it enter the kernel's
// receive path and cannot be read back from the same fd, and the kernel (not the
// caller) decides what appears on Read. Kernel TUN behaviour is therefore verified
// by the privileged tests, which use real sockets as the "OS stack".
type InboundInspector interface {
	ReadInbound(timeout time.Duration) ([]byte, error)
	InjectOutbound(pkt []byte) error
}

// Config specifies initialization settings for a TUN device.
type Config struct {
	Name    string
	IP      net.IP
	Netmask net.IPMask
	MTU     int
}

// DefaultConfig provides recommended settings for an AegisZTNA TUN interface.
func DefaultConfig(name string, ip net.IP) Config {
	return Config{
		Name:    name,
		IP:      ip,
		Netmask: net.CIDRMask(24, 32),
		MTU:     DefaultMTU,
	}
}
