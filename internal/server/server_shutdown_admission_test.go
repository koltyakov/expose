package server

import (
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
)

// A tunnel that reconnects during shutdown is refused. Its earlier session
// goes on until it leaves, and stays recorded.
func TestShutdownRefusalKeepsCurrentSession(t *testing.T) {
	store := newShutdownConnectStore()
	srv := New(config.ServerConfig{}, nil, slog.New(slog.DiscardHandler), "test")
	srv.store = store
	if _, err := srv.ensureLiveRouteForTunnel(t.Context(), "tunnel"); err != nil {
		t.Fatal(err)
	}
	store.connected["tunnel"] = true
	srv.activeTunnels.markConnected("key", "tunnel")
	current := activateShutdownPeer(srv, "tunnel")
	snap, _ := srv.liveRoutes.lookupTunnel("tunnel")
	srv.hub.stopAdmission()

	refused := activateShutdownPeer(srv, "tunnel")
	select {
	case <-refused.gone:
	default:
		t.Error("refused tunnel stayed open")
	}
	select {
	case <-current.gone:
		t.Error("the current session was closed")
	default:
	}
	if got, ok := srv.liveRoutes.lookupTunnel("tunnel"); !ok || got.session != snap.session || got.session == nil {
		t.Error("the live route lost the current session")
	}
	if !srv.activeTunnels.isConnected("tunnel") || !store.connected["tunnel"] {
		t.Error("the current session is no longer recorded as connected")
	}
	if got := srv.connectionsTotal.Load(); got != 1 {
		t.Errorf("connections counted: %d, want 1", got)
	}
	_ = current.Close()
	if !waitGroupWait(&srv.hub.wg, time.Second) {
		t.Error("the session did not end")
	}
}

// No relay may start after stopAdmission, and the wait covers all before it.
func TestHubRelaysAndStop(t *testing.T) {
	for range 500 {
		h := &hub{}
		var running atomic.Int64
		relay := func() {
			running.Add(1)
			time.Sleep(time.Microsecond)
			running.Add(-1)
		}
		var starters sync.WaitGroup
		for range 4 {
			starters.Go(func() {
				for h.startRelays(relay, relay) {
				}
			})
		}
		h.stopAdmission()
		h.wg.Wait()
		if n := running.Load(); n != 0 {
			t.Fatalf("%d relays still ran after the wait", n)
		}
		starters.Wait()
		if h.startRelays(relay) {
			t.Fatal("a relay started after the stop")
		}
		h.wg.Wait()
	}
}
