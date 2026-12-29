package p4

import (
	"context"
	"log"
	"time"

	"aegisztna/internal/session"
)

// PEPSync bridges AegisZTNA's SessionManager lifecycle events into P4
// data-plane table updates (programming session_anti_spoof on creation and
// executing an instant kill-switch on termination, revocation, or expiration).
type PEPSync struct {
	ctrl               Controller
	gatewayIngressPort uint16
	timeout            time.Duration
}

// NewPEPSync creates a session lifecycle hook backed by a P4 Controller.
func NewPEPSync(ctrl Controller, gatewayIngressPort uint16) *PEPSync {
	if gatewayIngressPort == 0 {
		gatewayIngressPort = 1
	}
	return &PEPSync{
		ctrl:               ctrl,
		gatewayIngressPort: gatewayIngressPort,
		timeout:            2 * time.Second,
	}
}

// OnSessionCreated programs the session's VirtualIP into session_anti_spoof.
func (p *PEPSync) OnSessionCreated(sess *session.Session) {
	if p == nil || p.ctrl == nil || sess == nil || sess.VirtualIP == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()

	rule := SessionRule{
		SessionID:   sess.ID,
		VirtualIP:   sess.VirtualIP,
		IngressPort: p.gatewayIngressPort,
		MeterIndex:  MeterIndexForSession(sess.ID),
		CreatedAt:   sess.CreatedAt,
	}
	if err := p.ctrl.ProgramSession(ctx, rule); err != nil {
		log.Printf("[WARN] p4: failed to program session %s (%s): %v", sess.ID, sess.VirtualIP, err)
	}
}

// OnSessionEnded removes the session's VirtualIP from session_anti_spoof.
func (p *PEPSync) OnSessionEnded(sess *session.Session, reason string) {
	if p == nil || p.ctrl == nil || sess == nil || sess.VirtualIP == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()

	if err := p.ctrl.RevokeSession(ctx, sess.VirtualIP); err != nil {
		log.Printf("[WARN] p4: failed to revoke session %s (%s, reason=%s): %v", sess.ID, sess.VirtualIP, reason, err)
	}
}
