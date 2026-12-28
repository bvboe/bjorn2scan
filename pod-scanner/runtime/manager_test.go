package runtime

import (
	"context"
	"fmt"
	"testing"
)

// fakeRuntime records which availability path the caller used, so the tests
// below can tell a plain liveness check apart from the reconnecting one.
type fakeRuntime struct {
	available        bool
	isAvailableCalls int
	ensureCalls      int
}

func (f *fakeRuntime) GenerateSBOM(_ context.Context, _ string) ([]byte, error) {
	return nil, fmt.Errorf("not implemented")
}

func (f *fakeRuntime) IsAvailable() bool {
	f.isAvailableCalls++
	return f.available
}

func (f *fakeRuntime) EnsureAvailable() bool {
	f.ensureCalls++
	return f.available
}

func (f *fakeRuntime) Name() string { return "fake" }

// TestManagerHealthyUsesReconnectingPath pins the behaviour that makes a
// containerd restart recoverable: health must go through EnsureAvailable, not
// IsAvailable. IsAvailable reports the cached connection as dead forever,
// which would restart the pod on every containerd blip instead of healing it.
func TestManagerHealthyUsesReconnectingPath(t *testing.T) {
	fake := &fakeRuntime{available: true}
	mgr := &Manager{active: fake}

	if !mgr.Healthy() {
		t.Fatal("Healthy() = false, want true when the runtime is reachable")
	}

	if fake.ensureCalls != 1 {
		t.Errorf("EnsureAvailable called %d times, want 1 — health must use the reconnecting path",
			fake.ensureCalls)
	}
	if fake.isAvailableCalls != 0 {
		t.Errorf("IsAvailable called %d times, want 0 — that path does not reconnect",
			fake.isAvailableCalls)
	}
}

// TestManagerHealthyReportsUnreachableRuntime is the case that went unnoticed
// in production: the HTTP server was up and /health returned OK while every
// SBOM request failed because the runtime was unreachable.
func TestManagerHealthyReportsUnreachableRuntime(t *testing.T) {
	fake := &fakeRuntime{available: false}
	mgr := &Manager{active: fake}

	if mgr.Healthy() {
		t.Error("Healthy() = true, want false when the runtime cannot be reached")
	}
}

// TestManagerHealthyWithNoRuntime guards the nil case so Healthy cannot panic
// on a manager that never found a runtime.
func TestManagerHealthyWithNoRuntime(t *testing.T) {
	mgr := &Manager{}

	if mgr.Healthy() {
		t.Error("Healthy() = true, want false when no runtime was detected")
	}
}

// TestPingContainerdNilClient covers the guard that keeps ensureConnected from
// dereferencing a client that was never built (no usable socket at startup).
func TestPingContainerdNilClient(t *testing.T) {
	if pingContainerd(nil) {
		t.Error("pingContainerd(nil) = true, want false")
	}
}
