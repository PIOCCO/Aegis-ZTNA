//go:build linux

package vpn

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"unsafe"
)

const (
	cIFF_TUN   = 0x0001
	cIFF_NO_PI = 0x1000
	cTUNSETIFF = 0x400454ca
)

type ifReq struct {
	Name  [16]byte
	Flags uint16
	_pad  [22]byte
}

// linuxTUN is a kernel TUN interface (IFF_TUN | IFF_NO_PI).
//
// Read returns IP packets the kernel routed into the interface (OS stack -> VPN);
// Write injects IP packets into the kernel's receive path (VPN -> OS stack).
//
// linuxTUN intentionally does not implement InboundInspector: a TUN fd is not a
// loopback, so packets passed to Write cannot be read back from it, and Read only
// yields what the kernel emits. Tests that need an inspectable device use
// MemoryDevice; kernel behaviour is covered by the privileged tests
// (go test -tags privileged), which use real sockets as the OS stack.
type linuxTUN struct {
	file *os.File
	cfg  Config
}

var _ Device = (*linuxTUN)(nil)

// NewDevice opens /dev/net/tun on Linux, configures IFF_TUN | IFF_NO_PI,
// and initializes the virtual network device.
func NewDevice(cfg Config) (Device, error) {
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.Name == "" {
		cfg.Name = "aegis0"
	}

	fd, err := syscall.Open("/dev/net/tun", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	var req ifReq
	req.Flags = cIFF_TUN | cIFF_NO_PI
	copy(req.Name[:], []byte(cfg.Name))

	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		uintptr(fd),
		uintptr(cTUNSETIFF),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		_ = syscall.Close(fd)
		if errors.Is(errno, syscall.EPERM) || errors.Is(errno, syscall.EACCES) {
			// Opening /dev/net/tun succeeded, so this is not a device-node permission
			// problem: creating an interface needs CAP_NET_ADMIN, while attaching to a
			// persistent interface only needs to be its owner.
			return nil, fmt.Errorf("ioctl TUNSETIFF on %s: %w "+
				"(creating a TUN interface requires CAP_NET_ADMIN; alternatively pre-create it with "+
				"'ip tuntap add dev %s mode tun user <uid>', see scripts/setup_linux_tun.sh)",
				cfg.Name, errno, cfg.Name)
		}
		return nil, fmt.Errorf("ioctl TUNSETIFF on %s: %w", cfg.Name, errno)
	}

	file := os.NewFile(uintptr(fd), cfg.Name)

	return &linuxTUN{
		file: file,
		cfg:  cfg,
	}, nil
}

func (l *linuxTUN) Name() string {
	return l.cfg.Name
}

func (l *linuxTUN) MTU() int {
	return l.cfg.MTU
}

func (l *linuxTUN) LocalIP() net.IP {
	return l.cfg.IP
}

func (l *linuxTUN) Read(buf []byte) (int, error) {
	return l.file.Read(buf)
}

func (l *linuxTUN) Write(buf []byte) (int, error) {
	return l.file.Write(buf)
}

func (l *linuxTUN) Close() error {
	return l.file.Close()
}
