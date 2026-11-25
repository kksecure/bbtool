package browserlaunch

import (
	"context"
	"testing"
	"time"
)

// TestAcquireTab_BoundsConcurrency verifies the gate never lets more than
// the configured number of tabs be held at once, and that a blocked
// acquire only proceeds once an earlier holder releases -- "a fixed
// number open, the next one only when an earlier finishes."
func TestAcquireTab_BoundsConcurrency(t *testing.T) {
	ConfigureMaxTabs(2)
	ctx := context.Background()

	r1, err := AcquireTab(ctx)
	if err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	r2, err := AcquireTab(ctx)
	if err != nil {
		t.Fatalf("second acquire: %v", err)
	}

	// Third must block while both slots are held.
	got := make(chan func(), 1)
	go func() {
		r3, _ := AcquireTab(context.Background())
		got <- r3
	}()
	select {
	case <-got:
		t.Fatal("third acquire succeeded while 2/2 slots were held -- gate did not bound concurrency")
	case <-time.After(150 * time.Millisecond):
		// expected: still blocked
	}

	// Release one; the blocked acquire should now proceed.
	r1()
	select {
	case r3 := <-got:
		r3()
	case <-time.After(2 * time.Second):
		t.Fatal("third acquire did not proceed after a slot was released")
	}
	r2()
}

// TestAcquireTab_ReleaseIsIdempotent guards the double-release guard: a
// release called twice must not free a second, unrelated slot.
func TestAcquireTab_ReleaseIsIdempotent(t *testing.T) {
	ConfigureMaxTabs(1)
	ctx := context.Background()

	r1, err := AcquireTab(ctx)
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	r1()
	r1() // second call must be a no-op, not a spurious extra release

	// With a size-1 gate, hold the single slot, then confirm a further
	// acquire blocks (it would NOT if the double-release had wrongly
	// bumped the counter).
	r2, err := AcquireTab(ctx)
	if err != nil {
		t.Fatalf("re-acquire: %v", err)
	}
	blocked := make(chan struct{})
	go func() {
		r3, _ := AcquireTab(context.Background())
		close(blocked)
		r3()
	}()
	select {
	case <-blocked:
		t.Fatal("a slot was free after a double-release -- release is not idempotent")
	case <-time.After(150 * time.Millisecond):
	}
	r2()
}

// TestAcquireTab_RespectsContextCancellation ensures a waiter gives up
// when its context is cancelled instead of blocking forever.
func TestAcquireTab_RespectsContextCancellation(t *testing.T) {
	ConfigureMaxTabs(1)
	hold, err := AcquireTab(context.Background())
	if err != nil {
		t.Fatalf("acquire: %v", err)
	}
	defer hold()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	release, err := AcquireTab(ctx)
	if err == nil {
		release()
		t.Fatal("expected a context error while the only slot was held, got nil")
	}
}
