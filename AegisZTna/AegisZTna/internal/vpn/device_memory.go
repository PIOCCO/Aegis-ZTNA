package vpn

import (
	"net"
	"sync"
	"time"
)

// memoryQueueDepth is the per-direction packet queue capacity of a MemoryDevice.
const memoryQueueDepth = 256

// MemoryDevice is an in-memory Layer-3 Device. It exercises the complete VPN data
// plane (UDP transport, AEAD, anti-replay, session lookup, anti-spoofing) with no
// kernel interface and therefore without any OS privileges, on every platform.
//
// It is the only Device that implements InboundInspector. It is used as the TUN
// implementation on non-Linux hosts (see NewDevice) and as the test double on
// Linux for assertions that a kernel TUN cannot support (reading back what the
// tunnel delivered). It is never selected by NewDevice on Linux.
//
// All methods are safe for concurrent use.
type MemoryDevice struct {
	cfg Config

	toTunnel chan []byte // OS stack -> tunnel: filled by InjectOutbound, drained by Read
	toStack  chan []byte // tunnel -> OS stack: filled by Write, drained by ReadInbound

	closeOnce sync.Once
	closeCh   chan struct{}
}

var (
	_ Device           = (*MemoryDevice)(nil)
	_ InboundInspector = (*MemoryDevice)(nil)
)

// NewMemoryDevice creates an in-memory device, applying the same defaults as the
// kernel-backed implementation (MTU DefaultMTU, name "aegis0").
func NewMemoryDevice(cfg Config) *MemoryDevice {
	if cfg.MTU <= 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.Name == "" {
		cfg.Name = "aegis0"
	}
	return &MemoryDevice{
		cfg:      cfg,
		toTunnel: make(chan []byte, memoryQueueDepth),
		toStack:  make(chan []byte, memoryQueueDepth),
		closeCh:  make(chan struct{}),
	}
}

func (d *MemoryDevice) Name() string { return d.cfg.Name }

func (d *MemoryDevice) MTU() int { return d.cfg.MTU }

func (d *MemoryDevice) LocalIP() net.IP { return d.cfg.IP }

func (d *MemoryDevice) closed() bool {
	select {
	case <-d.closeCh:
		return true
	default:
		return false
	}
}

// Read blocks until the OS stack emits a packet (InjectOutbound) or the device is
// closed. If buf is smaller than the packet, the packet is consumed and
// ErrBufferTooSmall is returned; it is never silently truncated.
func (d *MemoryDevice) Read(buf []byte) (int, error) {
	if d.closed() {
		return 0, ErrDeviceClosed
	}
	select {
	case <-d.closeCh:
		return 0, ErrDeviceClosed
	case pkt := <-d.toTunnel:
		if len(buf) < len(pkt) {
			return 0, ErrBufferTooSmall
		}
		return copy(buf, pkt), nil
	}
}

// Write delivers a packet from the tunnel to the OS stack, where ReadInbound
// observes it. The packet is copied. It never reports success for a packet that
// was not queued: an empty packet yields ErrEmptyPacket and a full queue yields
// ErrQueueFull. On success the whole packet was accepted (n == len(buf)).
func (d *MemoryDevice) Write(buf []byte) (int, error) {
	return d.enqueue(d.toStack, buf)
}

// InjectOutbound emulates the host OS emitting an IP packet toward the tunnel;
// the next Read returns it. Error semantics match Write.
func (d *MemoryDevice) InjectOutbound(pkt []byte) error {
	_, err := d.enqueue(d.toTunnel, pkt)
	return err
}

// ReadInbound returns the next packet the tunnel delivered via Write, waiting at
// most timeout. A timeout <= 0 polls without blocking. It returns ErrReadTimeout
// if no packet arrives in time and ErrDeviceClosed if the device is closed.
func (d *MemoryDevice) ReadInbound(timeout time.Duration) ([]byte, error) {
	if d.closed() {
		return nil, ErrDeviceClosed
	}

	// Prefer an already-queued packet over a simultaneously expired timer.
	select {
	case pkt := <-d.toStack:
		return pkt, nil
	default:
	}
	if timeout <= 0 {
		return nil, ErrReadTimeout
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-d.closeCh:
		return nil, ErrDeviceClosed
	case pkt := <-d.toStack:
		return pkt, nil
	case <-timer.C:
		return nil, ErrReadTimeout
	}
}

// Close releases the device and unblocks pending Read and ReadInbound calls.
// It is idempotent and safe to call concurrently with any other method.
// Packets still queued are discarded, as when a kernel interface is destroyed.
func (d *MemoryDevice) Close() error {
	d.closeOnce.Do(func() { close(d.closeCh) })
	return nil
}

func (d *MemoryDevice) enqueue(q chan<- []byte, buf []byte) (int, error) {
	if len(buf) == 0 {
		return 0, ErrEmptyPacket
	}
	if d.closed() {
		return 0, ErrDeviceClosed
	}
	pkt := make([]byte, len(buf))
	copy(pkt, buf)
	select {
	case q <- pkt:
		return len(pkt), nil
	default:
		return 0, ErrQueueFull
	}
}
