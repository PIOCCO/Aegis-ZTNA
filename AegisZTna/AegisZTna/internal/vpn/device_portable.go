//go:build !linux

package vpn

// NewDevice returns an in-memory device on non-Linux hosts, which have no
// /dev/net/tun. It lets the full VPN data plane, packet encapsulation, and routing
// run on Windows, macOS, and CI hosts. See MemoryDevice.
func NewDevice(cfg Config) (Device, error) {
	return NewMemoryDevice(cfg), nil
}
