package gateway_test

import (
	"sync"
	"testing"

	"aegisztna/internal/gateway"
)

func TestLifecycleManager_ValidTransitions(t *testing.T) {
	lm := gateway.NewLifecycleManager()

	if lm.State() != gateway.StateProvisioning {
		t.Fatalf("expected initial state PROVISIONING, got %s", lm.State())
	}
	if lm.CanAcceptSessions() {
		t.Fatal("expected CanAcceptSessions() == false during PROVISIONING")
	}

	// PROVISIONING -> RUNNING
	if err := lm.Transition(gateway.StateRunning, "bootstrap complete"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lm.State() != gateway.StateRunning {
		t.Fatalf("expected state RUNNING, got %s", lm.State())
	}
	if !lm.CanAcceptSessions() {
		t.Fatal("expected CanAcceptSessions() == true during RUNNING")
	}

	// RUNNING -> DRAINING
	if err := lm.Transition(gateway.StateDraining, "maintenance started"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lm.State() != gateway.StateDraining {
		t.Fatalf("expected state DRAINING, got %s", lm.State())
	}
	if lm.CanAcceptSessions() {
		t.Fatal("expected CanAcceptSessions() == false during DRAINING")
	}

	// DRAINING -> TERMINATING
	if err := lm.Transition(gateway.StateTerminating, "draining completed"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lm.State() != gateway.StateTerminating {
		t.Fatalf("expected state TERMINATING, got %s", lm.State())
	}

	// TERMINATING -> TERMINATED
	if err := lm.Transition(gateway.StateTerminated, "shutdown complete"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if lm.State() != gateway.StateTerminated {
		t.Fatalf("expected state TERMINATED, got %s", lm.State())
	}
	if !lm.IsTerminal() {
		t.Fatal("expected IsTerminal() == true for TERMINATED")
	}
}

func TestLifecycleManager_InvalidTransitions(t *testing.T) {
	lm := gateway.NewLifecycleManager()

	// PROVISIONING cannot jump directly to DRAINING or TERMINATED
	if err := lm.Transition(gateway.StateDraining, "invalid"); err == nil {
		t.Fatal("expected error transitioning PROVISIONING -> DRAINING, got nil")
	}
	if err := lm.Transition(gateway.StateTerminated, "invalid"); err == nil {
		t.Fatal("expected error transitioning PROVISIONING -> TERMINATED, got nil")
	}

	// Move to TERMINATED
	_ = lm.Transition(gateway.StateRunning, "ok")
	_ = lm.Transition(gateway.StateTerminating, "ok")
	_ = lm.Transition(gateway.StateTerminated, "ok")

	// TERMINATED cannot transition anywhere
	if err := lm.Transition(gateway.StateRunning, "invalid restart"); err == nil {
		t.Fatal("expected error transitioning from TERMINATED to RUNNING, got nil")
	}
}

func TestLifecycleManager_Hooks(t *testing.T) {
	lm := gateway.NewLifecycleManager()

	var recorded []string
	lm.RegisterHook(func(from, to gateway.LifecycleState, reason string) {
		recorded = append(recorded, string(from)+"->"+string(to)+":"+reason)
	})

	_ = lm.Transition(gateway.StateRunning, "started")
	_ = lm.Transition(gateway.StateFailed, "hardware crash")

	if len(recorded) != 2 {
		t.Fatalf("expected 2 hook invocations, got %d", len(recorded))
	}
	if recorded[0] != "PROVISIONING->RUNNING:started" {
		t.Errorf("unexpected hook 0: %s", recorded[0])
	}
	if recorded[1] != "RUNNING->FAILED:hardware crash" {
		t.Errorf("unexpected hook 1: %s", recorded[1])
	}
}

func TestLifecycleManager_Concurrency(t *testing.T) {
	lm := gateway.NewLifecycleManager()
	_ = lm.Transition(gateway.StateRunning, "start")

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = lm.State()
			_ = lm.CanAcceptSessions()
			_ = lm.Uptime()
		}()
	}
	wg.Wait()
}
