package gateway

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// LifecycleState represents the operational state of the AegisZTNA gateway.
type LifecycleState string

const (
	// StateProvisioning indicates the gateway is bootstrapping certificates, listeners, and subsystems.
	StateProvisioning LifecycleState = "PROVISIONING"
	// StateRunning indicates the gateway is fully operational and accepting client sessions.
	StateRunning LifecycleState = "RUNNING"
	// StateDraining indicates the gateway is active but refusing new sessions, allowing existing ones to finish.
	StateDraining LifecycleState = "DRAINING"
	// StateTerminating indicates the gateway is shutting down listeners, closing tunnels, and flushing state.
	StateTerminating LifecycleState = "TERMINATING"
	// StateTerminated indicates the gateway has completely halted.
	StateTerminated LifecycleState = "TERMINATED"
	// StateFailed indicates the gateway encountered an unrecoverable runtime fault.
	StateFailed LifecycleState = "FAILED"
)

var (
	// ErrInvalidStateTransition is returned when an illegal lifecycle transition is attempted.
	ErrInvalidStateTransition = errors.New("invalid gateway lifecycle state transition")
	// ErrGatewayNotRunning is returned when session operations are attempted while gateway is not RUNNING.
	ErrGatewayNotRunning = errors.New("gateway is not in RUNNING state")
)

// LifecycleHook is a callback function invoked when a state transition occurs.
type LifecycleHook func(from, to LifecycleState, reason string)

// LifecycleManager manages thread-safe state transitions for a gateway instance.
type LifecycleManager struct {
	mu            sync.RWMutex
	state         LifecycleState
	startedAt     time.Time
	stateChangeAt time.Time
	hooks         []LifecycleHook
}

// NewLifecycleManager initializes a lifecycle manager in PROVISIONING state.
func NewLifecycleManager() *LifecycleManager {
	now := time.Now().UTC()
	return &LifecycleManager{
		state:         StateProvisioning,
		startedAt:     now,
		stateChangeAt: now,
		hooks:         make([]LifecycleHook, 0),
	}
}

// State returns the current lifecycle state.
func (lm *LifecycleManager) State() LifecycleState {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.state
}

// StateName returns the string representation of the current lifecycle state.
func (lm *LifecycleManager) StateName() string {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return string(lm.state)
}

// StartedAt returns the time the lifecycle manager was instantiated.
func (lm *LifecycleManager) StartedAt() time.Time {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.startedAt
}

// StateChangeAt returns the timestamp of the most recent state change.
func (lm *LifecycleManager) StateChangeAt() time.Time {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.stateChangeAt
}

// Uptime returns the duration since the gateway was initialized.
func (lm *LifecycleManager) Uptime() time.Duration {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return time.Since(lm.startedAt)
}

// CanAcceptSessions returns true if and only if the gateway is in the RUNNING state.
func (lm *LifecycleManager) CanAcceptSessions() bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.state == StateRunning
}

// IsTerminal returns true if the gateway is in TERMINATED or FAILED state.
func (lm *LifecycleManager) IsTerminal() bool {
	lm.mu.RLock()
	defer lm.mu.RUnlock()
	return lm.state == StateTerminated || lm.state == StateFailed
}

// RegisterHook adds a listener to be called when states transition.
func (lm *LifecycleManager) RegisterHook(hook LifecycleHook) {
	if hook == nil {
		return
	}
	lm.mu.Lock()
	defer lm.mu.Unlock()
	lm.hooks = append(lm.hooks, hook)
}

// Transition moves the gateway to a new state if valid according to the state machine.
func (lm *LifecycleManager) Transition(to LifecycleState, reason string) error {
	lm.mu.Lock()
	from := lm.state

	if !isValidTransition(from, to) {
		lm.mu.Unlock()
		return fmt.Errorf("%w: cannot transition from %s to %s", ErrInvalidStateTransition, from, to)
	}

	lm.state = to
	lm.stateChangeAt = time.Now().UTC()
	hooks := make([]LifecycleHook, len(lm.hooks))
	copy(hooks, lm.hooks)
	lm.mu.Unlock()

	// Execute hooks outside the mutex lock to prevent deadlocks
	for _, hook := range hooks {
		hook(from, to, reason)
	}

	return nil
}

// isValidTransition enforces the explicit state graph.
func isValidTransition(from, to LifecycleState) bool {
	if from == to {
		return true // idempotent transitions allowed
	}

	switch from {
	case StateProvisioning:
		return to == StateRunning || to == StateFailed || to == StateTerminating
	case StateRunning:
		return to == StateDraining || to == StateTerminating || to == StateFailed
	case StateDraining:
		return to == StateTerminating || to == StateFailed
	case StateTerminating:
		return to == StateTerminated || to == StateFailed
	case StateFailed:
		return to == StateTerminating || to == StateTerminated
	case StateTerminated:
		return false // Terminal state cannot transition to anything
	default:
		return false
	}
}
