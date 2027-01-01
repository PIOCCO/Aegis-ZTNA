package vpn

import (
	"errors"
	"fmt"
	"net"
	"sync"

	"aegisztna/internal/session"
)

// SecurityEventHook is an optional callback invoked when the VPN data plane drops a packet
// due to anti-replay or source-IP anti-spoofing enforcement.
type SecurityEventHook func(tenantID, eventType string, details map[string]interface{})

// TunnelServer coordinates data-plane packet tunneling across the TUN interface and UDP socket.
type TunnelServer struct {
	mu              sync.RWMutex
	tunDev          Device
	sessions        *session.SessionManager
	udpConn         *net.UDPConn
	clientEndpoints map[string]*net.UDPAddr  // key: sessionID -> remote UDP address
	replayWindows   map[string]*ReplayWindow // key: sessionID -> Anti-Replay Sliding Window
	sendSeqs        map[string]uint64        // key: sessionID -> monotonic send counter
	securityHook    SecurityEventHook
	closed          bool
	closeCh         chan struct{}
	wg              sync.WaitGroup
}

// SetSecurityEventHook registers an optional callback for anti-replay and anti-spoofing drops.
func (s *TunnelServer) SetSecurityEventHook(hook SecurityEventHook) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.securityHook = hook
}

func (s *TunnelServer) emitSecurityEvent(sess *session.Session, eventType string, details map[string]interface{}) {
	s.mu.RLock()
	hook := s.securityHook
	s.mu.RUnlock()
	if hook == nil {
		return
	}
	tenantID := "unknown"
	if sess != nil && sess.Identity != nil {
		if sess.Identity.TenantID != "" {
			tenantID = sess.Identity.TenantID
		}
		if sess.Identity.UserID != "" {
			details["user_id"] = sess.Identity.UserID
		}
	}
	hook(tenantID, eventType, details)
}

// NewTunnelServer initializes a TunnelServer with anti-replay protection.
func NewTunnelServer(tunDev Device, sm *session.SessionManager, listenAddr string) (*TunnelServer, error) {
	if tunDev == nil {
		return nil, errors.New("tun device required")
	}
	if sm == nil {
		return nil, errors.New("session manager required")
	}

	udpAddr, err := net.ResolveUDPAddr("udp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp addr: %w", err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp: %w", err)
	}

	return &TunnelServer{
		tunDev:          tunDev,
		sessions:        sm,
		udpConn:         conn,
		clientEndpoints: make(map[string]*net.UDPAddr),
		replayWindows:   make(map[string]*ReplayWindow),
		sendSeqs:        make(map[string]uint64),
		closeCh:         make(chan struct{}),
	}, nil
}

// LocalAddr returns the actual listening UDP address.
func (s *TunnelServer) LocalAddr() net.Addr {
	return s.udpConn.LocalAddr()
}

// Start launches the bidirectional packet routing workers.
func (s *TunnelServer) Start() {
	s.wg.Add(2)
	go s.workerUDPToTUN()
	go s.workerTUNToUDP()
}

func (s *TunnelServer) getOrCreateReplayWindow(sessID string) *ReplayWindow {
	s.mu.Lock()
	defer s.mu.Unlock()
	rw, exists := s.replayWindows[sessID]
	if !exists {
		rw = NewReplayWindow()
		s.replayWindows[sessID] = rw
	}
	return rw
}

func (s *TunnelServer) nextSendSeq(sessID string) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sendSeqs[sessID]++
	return s.sendSeqs[sessID]
}

// workerUDPToTUN handles incoming encapsulated datagrams from clients.
func (s *TunnelServer) workerUDPToTUN() {
	defer s.wg.Done()
	buf := make([]byte, 2048)

	for {
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-s.closeCh:
				return
			default:
				continue
			}
		}

		sessID, seq, isSeq, payload, err := UnpackDatagram(buf[:n])
		if err != nil {
			continue // Drop malformed or unrecognized datagram
		}

		sess, err := s.sessions.GetSession(sessID)
		if err != nil || !sess.IsActive() {
			continue // Drop packets for non-existent or inactive sessions
		}

		// Enforce anti-replay sliding window if sequenced datagram
		if isSeq {
			rw := s.getOrCreateReplayWindow(sessID)
			if !rw.CheckAndUpdate(seq) {
				s.emitSecurityEvent(sess, "tunnel.replay_dropped", map[string]interface{}{
					"session_id":  sessID,
					"seq":         seq,
					"remote_addr": remoteAddr.String(),
				})
				continue // Drop duplicate or replayed datagram
			}
		}

		var plaintext []byte
		if isSeq {
			plaintext, err = DecryptPayloadSeq(sess.TunnelKey, sessID, seq, payload)
		} else {
			plaintext, err = DecryptPayload(sess.TunnelKey, sessID, payload)
		}
		if err != nil {
			continue // Drop packets that fail cryptographic authentication
		}

		// Zero Trust Anti-Spoofing: verify that the IPv4 Source IP matches the session's Virtual IP
		_, err = ValidatePacket(plaintext, sess.VirtualIP)
		if err != nil {
			s.emitSecurityEvent(sess, "tunnel.spoof_dropped", map[string]interface{}{
				"session_id":   sessID,
				"expected_vip": sess.VirtualIP.String(),
				"remote_addr":  remoteAddr.String(),
				"reason":       err.Error(),
			})
			continue // Drop spoofing attempt
		}

		// Update remote endpoint mapping and session heartbeat
		s.mu.Lock()
		s.clientEndpoints[sessID] = remoteAddr
		s.mu.Unlock()
		sess.Touch()

		// Inject verified packet into the gateway's TUN interface
		_, _ = s.tunDev.Write(plaintext)
	}
}

// workerTUNToUDP handles outgoing IP packets from the gateway to client tunnels.
func (s *TunnelServer) workerTUNToUDP() {
	defer s.wg.Done()
	buf := make([]byte, 2048)

	for {
		n, err := s.tunDev.Read(buf)
		if err != nil {
			select {
			case <-s.closeCh:
				return
			default:
				continue
			}
		}

		packet := buf[:n]
		hdr, err := ParseIPv4Header(packet)
		if err != nil {
			continue // Drop non-IPv4 or truncated packet
		}

		// Lookup target session by destination virtual IP
		sess, err := s.sessions.GetSessionByIP(hdr.DestinationIP)
		if err != nil || !sess.IsActive() {
			continue // Destination unroutable or session expired
		}

		s.mu.RLock()
		endpoint, exists := s.clientEndpoints[sess.ID]
		s.mu.RUnlock()

		if !exists || endpoint == nil {
			continue // Client endpoint not yet learned
		}

		seq := s.nextSendSeq(sess.ID)
		datagram, err := PackDatagramSeq(sess.TunnelKey, sess.ID, seq, packet)
		if err != nil {
			continue
		}

		_, _ = s.udpConn.WriteToUDP(datagram, endpoint)
	}
}

// Close gracefully terminates the tunnel server and releases interface resources.
func (s *TunnelServer) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.closeCh)
	s.mu.Unlock()

	_ = s.tunDev.Close()
	_ = s.udpConn.Close()
	s.wg.Wait()
	return nil
}

// TunnelClient manages client-side packet tunneling over UDP.
type TunnelClient struct {
	mu           sync.Mutex
	tunDev       Device
	sessionID    string
	tunnelKey    []byte
	virtualIP    net.IP
	gatewayUDP   *net.UDPAddr
	udpConn      *net.UDPConn
	sendSeq      uint64
	replayWindow *ReplayWindow
	closed       bool
	closeCh      chan struct{}
	wg           sync.WaitGroup
}

// NewTunnelClient creates a client-side data-plane tunnel endpoint.
func NewTunnelClient(
	tunDev Device,
	sessionID string,
	tunnelKey []byte,
	virtualIP net.IP,
	gatewayEndpoint string,
) (*TunnelClient, error) {
	if tunDev == nil {
		return nil, errors.New("client tun device required")
	}
	if len(tunnelKey) != 32 {
		return nil, ErrInvalidKeySize
	}

	gwAddr, err := net.ResolveUDPAddr("udp", gatewayEndpoint)
	if err != nil {
		return nil, fmt.Errorf("resolve gateway udp addr: %w", err)
	}

	conn, err := net.ListenUDP("udp", nil) // Ephemeral local UDP port
	if err != nil {
		return nil, fmt.Errorf("bind local udp: %w", err)
	}

	return &TunnelClient{
		tunDev:       tunDev,
		sessionID:    sessionID,
		tunnelKey:    tunnelKey,
		virtualIP:    virtualIP,
		gatewayUDP:   gwAddr,
		udpConn:      conn,
		replayWindow: NewReplayWindow(),
		closeCh:      make(chan struct{}),
	}, nil
}

// Start runs client tunneling workers.
func (c *TunnelClient) Start() {
	c.wg.Add(2)
	go c.workerTUNToUDP()
	go c.workerUDPToTUN()
}

// workerTUNToUDP encrypts outgoing packets from client TUN and sends to gateway UDP with sequence numbers.
func (c *TunnelClient) workerTUNToUDP() {
	defer c.wg.Done()
	buf := make([]byte, 2048)

	for {
		n, err := c.tunDev.Read(buf)
		if err != nil {
			select {
			case <-c.closeCh:
				return
			default:
				continue
			}
		}

		c.mu.Lock()
		c.sendSeq++
		seq := c.sendSeq
		c.mu.Unlock()

		datagram, err := PackDatagramSeq(c.tunnelKey, c.sessionID, seq, buf[:n])
		if err != nil {
			continue
		}

		_, _ = c.udpConn.WriteToUDP(datagram, c.gatewayUDP)
	}
}

// workerUDPToTUN receives datagrams from gateway UDP, decrypts them, and writes to client TUN.
func (c *TunnelClient) workerUDPToTUN() {
	defer c.wg.Done()
	buf := make([]byte, 2048)

	for {
		n, _, err := c.udpConn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-c.closeCh:
				return
			default:
				continue
			}
		}

		sessID, seq, isSeq, payload, err := UnpackDatagram(buf[:n])
		if err != nil || sessID != c.sessionID {
			continue // Drop corrupted or mismatched datagram
		}

		// Enforce anti-replay sliding window if sequenced
		if isSeq && !c.replayWindow.CheckAndUpdate(seq) {
			continue // Drop duplicate or replayed datagram
		}

		var plaintext []byte
		if isSeq {
			plaintext, err = DecryptPayloadSeq(c.tunnelKey, c.sessionID, seq, payload)
		} else {
			plaintext, err = DecryptPayload(c.tunnelKey, c.sessionID, payload)
		}
		if err != nil {
			continue // Authentication tag failed
		}

		_, _ = c.tunDev.Write(plaintext)
	}
}

// SendPacket transmits an IP packet directly through the client tunnel (utility for testing/CLI).
func (c *TunnelClient) SendPacket(packet []byte) error {
	c.mu.Lock()
	c.sendSeq++
	seq := c.sendSeq
	c.mu.Unlock()

	datagram, err := PackDatagramSeq(c.tunnelKey, c.sessionID, seq, packet)
	if err != nil {
		return err
	}
	_, err = c.udpConn.WriteToUDP(datagram, c.gatewayUDP)
	return err
}

// Close terminates the client tunnel and releases device resources.
func (c *TunnelClient) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	close(c.closeCh)
	c.mu.Unlock()

	_ = c.tunDev.Close()
	_ = c.udpConn.Close()
	c.wg.Wait()
	return nil
}
