package streamflow

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

const testFlowChunk = 256 << 10

// fill reserves chunks until the flow has to wait and returns how many fit.
func fill(t *testing.T, flow *Flow) int {
	t.Helper()
	for n := 0; ; n++ {
		flow.sender.mu.Lock()
		admits := flow.admitsLocked(tunnelproto.BodyChunkCapacity(testFlowChunk))
		flow.sender.mu.Unlock()
		if !admits {
			return n
		}
		if err := flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(testFlowChunk)); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNoFlows(t *testing.T, flows *Sender) {
	t.Helper()
	flows.mu.Lock()
	defer flows.mu.Unlock()
	if len(flows.byID) != 0 || flows.inFlight != 0 || flows.active != 0 {
		t.Fatalf("left behind: %d flows, %d bytes, %d active", len(flows.byID), flows.inFlight, flows.active)
	}
}

func TestFlowWaitsForAcknowledgement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows Sender
		flow := flows.Open("a", 8<<20)
		sent := fill(t, flow)
		if held := int64(sent) * tunnelproto.BodyChunkCapacity(testFlowChunk); held > 8<<20 || held < 7<<20 {
			t.Fatalf("a single response holds %d bytes, want close to the whole window", held)
		}
		done := make(chan error, 1)
		go func() { done <- flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(testFlowChunk)) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("sent beyond the window: %v", err)
		default:
		}
		flows.Acknowledge("a", 1)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		flow.Finish()
		if len(flows.byID) != 1 {
			t.Fatal("forgot a body that is still being received")
		}
		flows.Acknowledge("a", sent)
		assertNoFlows(t, &flows)
	})
}

func TestFlowStalledVisitorsLeaveRoom(t *testing.T) {
	var flows Sender
	for _, id := range []string{"a", "b", "c", "d"} {
		fill(t, flows.Open(id, 8<<20))
	}
	if n := fill(t, flows.Open("new", 8<<20)); n == 0 {
		t.Fatal("stalled visitors block a new response")
	}
	// What a receiver may leave unacknowledged must never stop a response.
	idle := flows.Open("idle", 8<<20)
	for range 15 {
		if err := idle.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(100)); err != nil {
			t.Fatal(err)
		}
	}
	if fill(t, idle) == 0 {
		t.Fatal("small unacknowledged events block the next full chunk")
	}
}

func TestFlowCancelReleasesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows Sender
		flow := flows.Open("a", 8<<20)
		fill(t, flow)
		done := make(chan error, 1)
		go func() { done <- flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(testFlowChunk)) }()
		synctest.Wait()
		flows.Cancel("a")
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		// Late events of a finished exchange are harmless.
		flow.Finish()
		flows.Cancel("a")
		flows.Acknowledge("a", 3)
		if err := flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(1)); !errors.Is(err, context.Canceled) {
			t.Fatalf("reserved on a cancelled response: %v", err)
		}
		assertNoFlows(t, &flows)
	})
}

func TestFlowStopsWithRequestContext(t *testing.T) {
	var flows Sender
	flow := flows.Open("a", 8<<20)
	fill(t, flow)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := flow.Reserve(ctx, tunnelproto.BodyChunkCapacity(testFlowChunk)); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestFlowNotOfferedByOlderPeer(t *testing.T) {
	var flows Sender
	flow := flows.Open("a", 0)
	for range 1000 {
		if err := flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(testFlowChunk)); err != nil {
			t.Fatal(err)
		}
	}
	flow.Finish()
	assertNoFlows(t, &flows)
}

// Event streams leave a few small events unacknowledged for as long as they
// are open. Downloads must still get the whole window.
func TestFlowIdleStreamsKeepNoShare(t *testing.T) {
	const window = 8 << 20
	var flows Sender
	alone := fill(t, flows.Open("alone", window))
	flows.Cancel("alone")
	for i := range 100 {
		idle := flows.Open(fmt.Sprintf("idle-%d", i), window)
		for range 15 { // just below what the server acknowledges
			if err := idle.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(100)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := fill(t, flows.Open("download", window)); got != alone {
		t.Fatalf("a download gets %d chunks next to idle streams, %d alone", got, alone)
	}
	flows.Cancel("download")
	for i := range 100 {
		flows.Cancel(fmt.Sprintf("idle-%d", i))
	}
	assertNoFlows(t, &flows)
}

func TestFlowFollowsWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows Sender
		flow := flows.Open("a", 2<<20)
		small := fill(t, flow)
		done := make(chan error, 1)
		go func() { done <- flow.Reserve(t.Context(), tunnelproto.BodyChunkCapacity(testFlowChunk)) }()
		synctest.Wait()
		flows.Resize(8 << 20)
		if err := <-done; err != nil { // a larger window alone wakes it
			t.Fatal(err)
		}
		if large := small + 1 + fill(t, flow); large < 3*small {
			t.Fatalf("%d chunks in flight after growing from %d", large, small)
		}
		flows.Resize(2 << 20)
		flows.Resize(0) // an acknowledgement without a window
		flows.Acknowledge("a", small)
		if fill(t, flow) != 0 {
			t.Fatal("still sending beyond a window that shrank")
		}
	})
}

// Once the receiver only discards a body, nobody acknowledges it any more. The
// sender must get to the end of it without occupying the window.
func TestFlowUnpace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows Sender
		flow := flows.Open("a", 8<<20)
		fill(t, flow)
		done := make(chan error, 1)
		go func() { done <- flow.Reserve(t.Context(), 1<<20) }()
		synctest.Wait()
		flows.Unpace("unknown")
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("another request released the sender: %v", err)
		default:
		}
		flows.Unpace("a")
		for range 100 {
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			go func() { done <- flow.Reserve(t.Context(), 1<<20) }()
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		assertNoFlows(t, &flows)
		flows.Acknowledge("a", 1) // late, on its way when the request ended
		flow.Finish()
		assertNoFlows(t, &flows)
	})
}
