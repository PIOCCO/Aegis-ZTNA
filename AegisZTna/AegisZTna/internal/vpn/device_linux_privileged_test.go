//go:build linux && privileged

// Privileged integration tests: they create real kernel TUN interfaces, so they
// need CAP_NET_ADMIN (root). They are excluded from `go test ./...` and run with
//
//	go test -tags privileged -exec sudo ./internal/vpn -run TestLinuxTUN_
//
// (or scripts/test_privileged.sh). Without sufficient privileges they FAIL with
// remediation instructions; they never skip silently.
package vpn_test

import (
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"aegisztna/internal/identity"
	"aegisztna/internal/session"
	"aegisztna/internal/vpn"
)

const (
	siocgifflags = 0x8913
	siocsifflags = 0x8914
	siocsifaddr  = 0x8916
	siocsifmask  = 0x891c
	siocsifmtu   = 0x8922
	iffUp        = 0x1
	iffRunning   = 0x40
)

// ifreq is struct ifreq: a 16-byte name followed by a 24-byte union.
type ifreq [40]byte

func newIfreq(name string) *ifreq {
	var r ifreq
	copy(r[:16], name)
	return &r
}

func (r *ifreq) setAddr(ip net.IP) {
	binary.NativeEndian.PutUint16(r[16:], syscall.AF_INET)
	copy(r[20:24], ip.To4())
}

func ifIoctl(t *testing.T, fd int, req uintptr, r *ifreq) {
	t.Helper()
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&r[0]))); e != 0 {
		t.Fatalf("ioctl 0x%x on %q: %v", req, string(r[:16]), e)
	}
}

// configureInterface assigns ip/prefix and MTU and brings the interface up,
// the in-process equivalent of `ip addr add`, `ip link set mtu .. up`.
func configureInterface(t *testing.T, name string, ip net.IP, prefix, mtu int) {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatalf("socket: %v", err)
	}
	defer syscall.Close(fd)

	r := newIfreq(name)
	r.setAddr(ip)
	ifIoctl(t, fd, siocsifaddr, r)

	r = newIfreq(name)
	r.setAddr(net.IP(net.CIDRMask(prefix, 32)))
	ifIoctl(t, fd, siocsifmask, r)

	r = newIfreq(name)
	binary.NativeEndian.PutUint32(r[16:], uint32(mtu))
	ifIoctl(t, fd, siocsifmtu, r)

	r = newIfreq(name)
	ifIoctl(t, fd, siocgifflags, r)
	flags := binary.NativeEndian.Uint16(r[16:]) | iffUp | iffRunning
	binary.NativeEndian.PutUint16(r[16:], flags)
	ifIoctl(t, fd, siocsifflags, r)
}

// newKernelTUN creates a real TUN interface through the production NewDevice and
// configures it. The interface is destroyed by the kernel when the device closes.
func newKernelTUN(t *testing.T, name string, ip net.IP) vpn.Device {
	t.Helper()
	dev, err := vpn.NewDevice(vpn.DefaultConfig(name, ip))
	if err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
			t.Fatalf("privileged test cannot create TUN %q: %v\n"+
				"run via: go test -tags privileged -exec sudo ... (or scripts/test_privileged.sh)", name, err)
		}
		t.Fatalf("create TUN %q: %v", name, err)
	}
	t.Cleanup(func() { _ = dev.Close() })
	configureInterface(t, name, ip, 24, vpn.DefaultMTU)
	return dev
}

func ipChecksum(h []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(h); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(h[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// buildUDPPacket builds a kernel-valid IPv4/UDP packet (valid IP header checksum;
// UDP checksum 0 is permitted for IPv4).
func buildUDPPacket(src net.IP, sport int, dst net.IP, dport int, payload []byte) []byte {
	total := 20 + 8 + len(payload)
	p := make([]byte, total)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(total))
	binary.BigEndian.PutUint16(p[4:], 0x1234)
	p[6] = 0x40
	p[8] = 64
	p[9] = syscall.IPPROTO_UDP
	copy(p[12:16], src.To4())
	copy(p[16:20], dst.To4())
	binary.BigEndian.PutUint16(p[10:], ipChecksum(p[:20]))
	binary.BigEndian.PutUint16(p[20:], uint16(sport))
	binary.BigEndian.PutUint16(p[22:], uint16(dport))
	binary.BigEndian.PutUint16(p[24:], uint16(8+len(payload)))
	copy(p[28:], payload)
	return p
}

// readUDPFor reads from dev until it sees an IPv4/UDP packet to dst. The kernel
// also emits unrelated traffic on an up interface (e.g. IPv6 router solicitations),
// which is skipped. It fails the test on timeout.
func readUDPFor(t *testing.T, dev vpn.Device, dst net.IP, timeout time.Duration) []byte {
	t.Helper()
	res := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				return // device closed by cleanup
			}
			h, err := vpn.ParseIPv4Header(buf[:n])
			if err == nil && h.Protocol == syscall.IPPROTO_UDP && h.DestinationIP.Equal(dst.To4()) {
				res <- append([]byte(nil), buf[:n]...)
				return
			}
		}
	}()
	select {
	case p := <-res:
		return p
	case <-time.After(timeout):
		t.Fatalf("no UDP packet for %s read from %s within %v", dst, dev.Name(), timeout)
		return nil
	}
}

// Kernel -> Device.Read: a socket sending into the TUN's subnet makes the kernel
// emit the IP packet on the TUN fd.
func TestLinuxTUN_KernelToTunnel_Read(t *testing.T) {
	gw := net.ParseIP("10.77.1.1")
	dev := newKernelTUN(t, "aegis-t-rd", gw)

	peer := &net.UDPAddr{IP: net.ParseIP("10.77.1.50"), Port: 9}
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: gw}, peer)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	payload := []byte("kernel-originated-datagram")
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("send: %v", err)
	}

	pkt := readUDPFor(t, dev, peer.IP, 3*time.Second)
	h, _ := vpn.ParseIPv4Header(pkt)
	if !h.SourceIP.Equal(gw.To4()) {
		t.Fatalf("source %s, want %s", h.SourceIP, gw)
	}
	if got := pkt[int(h.IHL)*4+8:]; string(got) != string(payload) {
		t.Fatalf("payload %q, want %q", got, payload)
	}
}

// Device.Write -> kernel: a packet written to the TUN is delivered by the kernel
// to a local UDP socket, proving Write injects into the real receive path.
func TestLinuxTUN_TunnelToKernel_Write(t *testing.T) {
	gw := net.ParseIP("10.77.2.1")
	dev := newKernelTUN(t, "aegis-t-wr", gw)

	sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: gw})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer sock.Close()

	remote := net.ParseIP("10.77.2.9")
	payload := []byte("tunnel-delivered-datagram")
	pkt := buildUDPPacket(remote, 5555, gw, sock.LocalAddr().(*net.UDPAddr).Port, payload)
	if n, err := dev.Write(pkt); err != nil || n != len(pkt) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(pkt))
	}

	_ = sock.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, from, err := sock.ReadFromUDP(buf)
	if err != nil {
		t.Fatalf("kernel did not deliver the written packet: %v", err)
	}
	if string(buf[:n]) != string(payload) || !from.IP.Equal(remote) || from.Port != 5555 {
		t.Fatalf("got %q from %v", buf[:n], from)
	}
}

// Close must release a goroutine blocked in Read on the real TUN fd.
func TestLinuxTUN_Close_UnblocksRead(t *testing.T) {
	dev := newKernelTUN(t, "aegis-t-cl", net.ParseIP("10.77.3.1"))

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 2048)
		for { // ignore stray kernel-originated packets; wait for Close
			if _, err := dev.Read(buf); err != nil {
				done <- err
				return
			}
		}
	}()
	time.Sleep(50 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Read returned nil error after Close")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Read did not unblock after Close")
	}
}

// Full tunnel with a REAL kernel TUN at the gateway and the actual kernel network
// stack as the application: a client packet traverses encrypt -> UDP -> decrypt ->
// anti-spoof -> TUN.Write -> kernel -> UDP echo socket, and the echo reply returns
// kernel -> TUN.Read -> session lookup -> encrypt -> UDP -> client. The client side
// is a MemoryDevice because client and gateway would otherwise share one network
// namespace and overlapping subnets.
func TestLinuxTUN_Tunnel_KernelRoundTrip(t *testing.T) {
	ipam, err := session.NewIPAllocator("10.77.4.0/24")
	if err != nil {
		t.Fatal(err)
	}
	sm := session.NewSessionManager(ipam, time.Hour)
	gwIP := ipam.GatewayIP()

	gwDev := newKernelTUN(t, "aegis-t-gw", gwIP)
	srv, err := vpn.NewTunnelServer(gwDev, sm, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	srv.Start()

	sess, err := sm.CreateSession(&identity.ClientIdentity{TenantID: "t", UserID: "u"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cliDev := vpn.NewMemoryDevice(vpn.DefaultConfig("aegis-t-cli", sess.VirtualIP))
	cli, err := vpn.NewTunnelClient(cliDev, sess.ID, sess.TunnelKey, sess.VirtualIP, srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	cli.Start()

	// Application on the gateway: a UDP echo service on the gateway virtual IP.
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: gwIP})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	received := make(chan string, 16) // what the kernel-side application actually saw
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			received <- string(buf[:n])
			_, _ = echo.WriteToUDP(append([]byte("ECHO:"), buf[:n]...), from)
		}
	}()
	echoPort := echo.LocalAddr().(*net.UDPAddr).Port

	// Spoofed source first: the gateway must drop it before it reaches the kernel, so
	// the application must never see it. (Observed at the application, because a reply
	// to the unallocated spoofed address would be unroutable and prove nothing.)
	spoof := buildUDPPacket(net.ParseIP("10.77.4.222"), 40001, gwIP, echoPort, []byte("spoof"))
	if err := cliDev.InjectOutbound(spoof); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		t.Fatalf("SECURITY VIOLATION: spoofed packet reached the gateway's kernel network stack: %q", got)
	case <-time.After(300 * time.Millisecond):
	}

	// Legitimate request.
	req := buildUDPPacket(sess.VirtualIP, 40000, gwIP, echoPort, []byte("hello-through-kernel"))
	if err := cliDev.InjectOutbound(req); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		left := time.Until(deadline)
		if left <= 0 {
			t.Fatal("no echo reply reached the client through the tunnel")
		}
		pkt, err := cliDev.ReadInbound(left)
		if err != nil {
			t.Fatalf("waiting for reply: %v", err)
		}
		h, err := vpn.ParseIPv4Header(pkt)
		if err != nil || h.Protocol != syscall.IPPROTO_UDP {
			continue
		}
		if !h.SourceIP.Equal(gwIP.To4()) || !h.DestinationIP.Equal(sess.VirtualIP.To4()) {
			t.Fatalf("unexpected addresses %s -> %s", h.SourceIP, h.DestinationIP)
		}
		if got := string(pkt[int(h.IHL)*4+8:]); got != "ECHO:hello-through-kernel" {
			t.Fatalf("reply payload %q", got)
		}
		if got := <-received; got != "hello-through-kernel" {
			t.Fatalf("application received %q", got)
		}
		return
	}
}
