package client

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

const testFlowChunk = streamingChunkSize

// fill reserves chunks until the flow has to wait and returns how many fit.
func fill(t *testing.T, flow *responseFlow) int {
	t.Helper()
	for n := 0; ; n++ {
		flow.flows.mu.Lock()
		admits := flow.admitsLocked(tunnelproto.BodyChunkCapacity(testFlowChunk))
		flow.flows.mu.Unlock()
		if !admits {
			return n
		}
		if err := flow.reserve(t.Context(), testFlowChunk); err != nil {
			t.Fatal(err)
		}
	}
}

func assertNoFlows(t *testing.T, flows *responseFlows) {
	t.Helper()
	flows.mu.Lock()
	defer flows.mu.Unlock()
	if len(flows.byID) != 0 || flows.inFlight != 0 || flows.active != 0 {
		t.Fatalf("left behind: %d flows, %d bytes, %d active", len(flows.byID), flows.inFlight, flows.active)
	}
}

func TestResponseFlowWaitsForAcknowledgement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows responseFlows
		flow := flows.open("a", 8<<20)
		sent := fill(t, flow)
		if held := int64(sent) * tunnelproto.BodyChunkCapacity(testFlowChunk); held > 8<<20 || held < 7<<20 {
			t.Fatalf("a single response holds %d bytes, want close to the whole window", held)
		}
		done := make(chan error, 1)
		go func() { done <- flow.reserve(t.Context(), testFlowChunk) }()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("sent beyond the window: %v", err)
		default:
		}
		flows.acknowledge("a", 1)
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		flow.finish()
		if len(flows.byID) != 1 {
			t.Fatal("forgot a response the visitor is still receiving")
		}
		flows.acknowledge("a", sent)
		assertNoFlows(t, &flows)
	})
}

func TestResponseFlowStalledVisitorsLeaveRoom(t *testing.T) {
	var flows responseFlows
	for _, id := range []string{"a", "b", "c", "d"} {
		fill(t, flows.open(id, 8<<20))
	}
	if n := fill(t, flows.open("new", 8<<20)); n == 0 {
		t.Fatal("stalled visitors block a new response")
	}
	// What a server may leave unacknowledged must never stop a response.
	idle := flows.open("idle", 8<<20)
	for range 15 {
		if err := idle.reserve(t.Context(), 100); err != nil {
			t.Fatal(err)
		}
	}
	if fill(t, idle) == 0 {
		t.Fatal("small unacknowledged events block the next full chunk")
	}
}

func TestResponseFlowCancelReleasesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows responseFlows
		flow := flows.open("a", 8<<20)
		fill(t, flow)
		done := make(chan error, 1)
		go func() { done <- flow.reserve(t.Context(), testFlowChunk) }()
		synctest.Wait()
		flows.cancel("a")
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		// Late events of a finished exchange are harmless.
		flow.finish()
		flows.cancel("a")
		flows.acknowledge("a", 3)
		if err := flow.reserve(t.Context(), 1); !errors.Is(err, context.Canceled) {
			t.Fatalf("reserved on a cancelled response: %v", err)
		}
		assertNoFlows(t, &flows)
	})
}

func TestResponseFlowStopsWithRequestContext(t *testing.T) {
	var flows responseFlows
	flow := flows.open("a", 8<<20)
	fill(t, flow)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := flow.reserve(ctx, testFlowChunk); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
}

func TestResponseFlowNotOfferedByOlderServer(t *testing.T) {
	var flows responseFlows
	flow := flows.open("a", 0)
	for range 1000 {
		if err := flow.reserve(t.Context(), testFlowChunk); err != nil {
			t.Fatal(err)
		}
	}
	flow.finish()
	assertNoFlows(t, &flows)
}

// Event streams leave a few small events unacknowledged for as long as they
// are open. Downloads must still get the whole window.
func TestResponseFlowIdleStreamsKeepNoShare(t *testing.T) {
	const window = 8 << 20
	var flows responseFlows
	alone := fill(t, flows.open("alone", window))
	flows.cancel("alone")
	for i := range 100 {
		idle := flows.open(fmt.Sprintf("idle-%d", i), window)
		for range 15 { // just below what the server acknowledges
			if err := idle.reserve(t.Context(), 100); err != nil {
				t.Fatal(err)
			}
		}
	}
	if got := fill(t, flows.open("download", window)); got != alone {
		t.Fatalf("a download gets %d chunks next to idle streams, %d alone", got, alone)
	}
	flows.cancel("download")
	for i := range 100 {
		flows.cancel(fmt.Sprintf("idle-%d", i))
	}
	assertNoFlows(t, &flows)
}

func TestResponseFlowFollowsWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var flows responseFlows
		flow := flows.open("a", 2<<20)
		small := fill(t, flow)
		done := make(chan error, 1)
		go func() { done <- flow.reserve(t.Context(), testFlowChunk) }()
		synctest.Wait()
		flows.resize(8 << 20)
		if err := <-done; err != nil { // a larger window alone wakes it
			t.Fatal(err)
		}
		if large := small + 1 + fill(t, flow); large < 3*small {
			t.Fatalf("%d chunks in flight after growing from %d", large, small)
		}
		flows.resize(2 << 20)
		flows.resize(0) // an acknowledgement without a window
		flows.acknowledge("a", small)
		if fill(t, flow) != 0 {
			t.Fatal("still sending beyond a window that shrank")
		}
	})
}
