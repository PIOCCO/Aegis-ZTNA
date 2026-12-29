package vpn_test

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"aegisztna/internal/vpn"
)

func newMemDev() *vpn.MemoryDevice {
	return vpn.NewMemoryDevice(vpn.DefaultConfig("aegis-mem", net.ParseIP("10.8.0.1")))
}

func TestMemoryDevice_Defaults(t *testing.T) {
	d := vpn.NewMemoryDevice(vpn.Config{})
	defer d.Close()
	if d.Name() != "aegis0" || d.MTU() != vpn.DefaultMTU {
		t.Fatalf("unexpected defaults: name=%q mtu=%d", d.Name(), d.MTU())
	}
}

// Packet directions: InjectOutbound -> Read (OS -> tunnel); Write -> ReadInbound
// (tunnel -> OS). The two directions must not leak into each other.
func TestMemoryDevice_PacketDirections(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	up := []byte("os-to-tunnel")
	down := []byte("tunnel-to-os")

	if err := d.InjectOutbound(up); err != nil {
		t.Fatalf("InjectOutbound: %v", err)
	}
	if n, err := d.Write(down); err != nil || n != len(down) {
		t.Fatalf("Write = (%d, %v), want (%d, nil)", n, err, len(down))
	}

	buf := make([]byte, 2048)
	n, err := d.Read(buf)
	if err != nil || !bytes.Equal(buf[:n], up) {
		t.Fatalf("Read = %q, %v; want %q", buf[:n], err, up)
	}
	got, err := d.ReadInbound(time.Second)
	if err != nil || !bytes.Equal(got, down) {
		t.Fatalf("ReadInbound = %q, %v; want %q", got, err, down)
	}

	// Nothing else is pending in either direction.
	if _, err := d.ReadInbound(0); !errors.Is(err, vpn.ErrReadTimeout) {
		t.Fatalf("expected empty inbound queue, got %v", err)
	}
}

func TestMemoryDevice_CopiesBuffers(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	pkt := []byte("original")
	if _, err := d.Write(pkt); err != nil {
		t.Fatal(err)
	}
	copy(pkt, "MUTATED!") // caller reuses its buffer, as the tunnel workers do

	got, err := d.ReadInbound(time.Second)
	if err != nil || string(got) != "original" {
		t.Fatalf("got %q, %v; want original packet unaffected by caller mutation", got, err)
	}
}

func TestMemoryDevice_RejectsEmptyPackets(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	if n, err := d.Write(nil); n != 0 || !errors.Is(err, vpn.ErrEmptyPacket) {
		t.Fatalf("Write(nil) = (%d, %v), want (0, ErrEmptyPacket)", n, err)
	}
	if err := d.InjectOutbound([]byte{}); !errors.Is(err, vpn.ErrEmptyPacket) {
		t.Fatalf("InjectOutbound(empty) = %v, want ErrEmptyPacket", err)
	}
	if _, err := d.ReadInbound(0); !errors.Is(err, vpn.ErrReadTimeout) {
		t.Fatalf("empty packet must not be queued, got %v", err)
	}
}

func TestMemoryDevice_ReadInboundTimeouts(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	start := time.Now()
	if _, err := d.ReadInbound(40 * time.Millisecond); !errors.Is(err, vpn.ErrReadTimeout) {
		t.Fatalf("want ErrReadTimeout, got %v", err)
	}
	if elapsed := time.Since(start); elapsed < 35*time.Millisecond {
		t.Fatalf("returned after %v, before the timeout elapsed", elapsed)
	}

	// Non-positive timeouts poll and never block.
	for _, to := range []time.Duration{0, -time.Second} {
		if _, err := d.ReadInbound(to); !errors.Is(err, vpn.ErrReadTimeout) {
			t.Fatalf("timeout %v: want ErrReadTimeout, got %v", to, err)
		}
	}

	// A queued packet wins over a zero timeout (no spurious timeouts).
	if _, err := d.Write([]byte("queued")); err != nil {
		t.Fatal(err)
	}
	if got, err := d.ReadInbound(0); err != nil || string(got) != "queued" {
		t.Fatalf("ReadInbound(0) = %q, %v; want queued packet", got, err)
	}
}

// A full queue must surface an error, never report success for a dropped packet,
// and must keep every previously accepted packet in order.
func TestMemoryDevice_QueueFullIsReportedNotSilentlyDropped(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	accepted := 0
	for ; ; accepted++ {
		_, err := d.Write([]byte{byte(accepted)})
		if err == nil {
			if accepted > 100000 {
				t.Fatal("queue never filled")
			}
			continue
		}
		if !errors.Is(err, vpn.ErrQueueFull) {
			t.Fatalf("want ErrQueueFull, got %v", err)
		}
		break
	}
	if accepted == 0 {
		t.Fatal("no packets accepted")
	}
	for i := 0; i < accepted; i++ {
		got, err := d.ReadInbound(time.Second)
		if err != nil || len(got) != 1 || got[0] != byte(i) {
			t.Fatalf("packet %d: got %v, %v", i, got, err)
		}
	}
}

func TestMemoryDevice_ReadBufferTooSmall(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	if err := d.InjectOutbound(bytes.Repeat([]byte{1}, 64)); err != nil {
		t.Fatal(err)
	}
	if n, err := d.Read(make([]byte, 8)); n != 0 || !errors.Is(err, vpn.ErrBufferTooSmall) {
		t.Fatalf("Read(small) = (%d, %v), want (0, ErrBufferTooSmall)", n, err)
	}
}

func TestMemoryDevice_CloseUnblocksAndIsIdempotent(t *testing.T) {
	d := newMemDev()

	readErr := make(chan error, 1)
	inboundErr := make(chan error, 1)
	go func() { _, err := d.Read(make([]byte, 2048)); readErr <- err }()
	go func() { _, err := d.ReadInbound(time.Minute); inboundErr <- err }()
	time.Sleep(20 * time.Millisecond) // let both block

	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}

	for name, ch := range map[string]chan error{"Read": readErr, "ReadInbound": inboundErr} {
		select {
		case err := <-ch:
			if !errors.Is(err, vpn.ErrDeviceClosed) {
				t.Fatalf("%s after Close: want ErrDeviceClosed, got %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("%s did not unblock after Close", name)
		}
	}

	if _, err := d.Write([]byte("x")); !errors.Is(err, vpn.ErrDeviceClosed) {
		t.Fatalf("Write after Close: want ErrDeviceClosed, got %v", err)
	}
	if err := d.InjectOutbound([]byte("x")); !errors.Is(err, vpn.ErrDeviceClosed) {
		t.Fatalf("InjectOutbound after Close: want ErrDeviceClosed, got %v", err)
	}
}

// Run with -race: concurrent producers, a consumer, and Close must be data-race free,
// and every accepted packet must be delivered exactly once.
func TestMemoryDevice_ConcurrentUse(t *testing.T) {
	d := newMemDev()
	defer d.Close()

	const writers, perWriter = 8, 25 // 200 packets < queue depth
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				if _, err := d.Write([]byte{byte(w), byte(i)}); err != nil {
					t.Errorf("writer %d: %v", w, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()

	seen := make(map[[2]byte]int)
	for i := 0; i < writers*perWriter; i++ {
		pkt, err := d.ReadInbound(time.Second)
		if err != nil {
			t.Fatalf("after %d packets: %v", i, err)
		}
		seen[[2]byte{pkt[0], pkt[1]}]++
	}
	if len(seen) != writers*perWriter {
		t.Fatalf("got %d distinct packets, want %d", len(seen), writers*perWriter)
	}
	for k, c := range seen {
		if c != 1 {
			t.Fatalf("packet %v delivered %d times", k, c)
		}
	}
}

func TestMemoryDevice_CloseRacesWithTraffic(t *testing.T) {
	d := newMemDev()
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(3)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = d.Write([]byte("w"))
				}
			}
		}()
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					_ = d.InjectOutbound([]byte("i"))
				}
			}
		}()
		go func() {
			defer wg.Done()
			buf := make([]byte, 16)
			for {
				select {
				case <-stop:
					return
				default:
					_, _ = d.ReadInbound(time.Millisecond)
					_, _ = d.Read(buf)
				}
			}
		}()
	}
	time.Sleep(30 * time.Millisecond)
	_ = d.Close()
	close(stop)
	wg.Wait()
}
