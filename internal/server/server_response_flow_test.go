package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// A client that did not accept flow control must never see an
// acknowledgement: before it existed, clients ended the session on an unknown
// frame. A client that did must have every chunk acknowledged.
func TestResponseAcknowledgementsNeedClientConsent(t *testing.T) {
	const chunks = 9
	for _, accepted := range []bool{false, true} {
		t.Run(fmt.Sprintf("accepted=%t", accepted), func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			sess, read, _ := newStreamingLimitTestPeer(t, "ws")
			sess.queuedResponses.limit = config.DefaultMaxQueuedResponseBytesPerTunnel
			srv := New(config.ServerConfig{RequestTimeout: 10 * time.Second}, nil, slog.New(slog.NewTextHandler(io.Discard, nil)), "test")
			const host = "flow.example.test"
			srv.hub.sessions[sess.tunnelID] = sess
			srv.routes.set(host, domain.TunnelRoute{
				Domain: domain.Domain{ID: "flow-domain", Hostname: host},
				Tunnel: domain.Tunnel{ID: sess.tunnelID, State: domain.TunnelStateConnected},
			})
			public := httptest.NewServer(http.HandlerFunc(srv.handlePublic))
			defer public.Close()

			chunk := bytes.Repeat([]byte("x"), 20<<10)
			acknowledged := make(chan int, 1)
			peerErr := make(chan error, 1)
			go func() {
				request, err := read()
				if err != nil || request.Request == nil {
					peerErr <- fmt.Errorf("no request: %w", err)
					return
				}
				if got := request.Request.ResponseWindow; got != baseResponseWindow {
					peerErr <- fmt.Errorf("offered window %d", got)
					return
				}
				pending, ok := sess.pendingLoad(request.Request.ID)
				if !ok {
					peerErr <- fmt.Errorf("request is not pending")
					return
				}
				pending.deliverHeader(&tunnelproto.HTTPResponse{ID: request.Request.ID, Status: http.StatusOK, Streamed: true, FlowControl: accepted})
				for range chunks {
					if err := pending.sendBody(bytes.Clone(chunk)); err != nil {
						peerErr <- err
						return
					}
				}
				pending.finish()
				total := 0
				for {
					if accepted && total == chunks { // sent in the background, maybe after the ping
						acknowledged <- total
						return
					}
					msg, err := read()
					if err != nil {
						peerErr <- err
						return
					}
					switch msg.Kind {
					case tunnelproto.KindRespAck:
						if msg.RespAck.ID != request.Request.ID {
							peerErr <- fmt.Errorf("acknowledged %q", msg.RespAck.ID)
							return
						}
						total += msg.RespAck.Chunks
					case tunnelproto.KindPing: // sent below, after the response
						if !accepted {
							acknowledged <- total
							return
						}
					}
				}
			}()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet, public.URL+"/file", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Host = host
			resp, err := public.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if err != nil || len(body) != chunks*len(chunk) {
				t.Fatalf("received %d bytes: %v", len(body), err)
			}
			public.Close() // waits for the handler
			if err := sess.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindPing}); err != nil {
				t.Fatal(err)
			}
			want := 0
			if accepted {
				want = chunks
			}
			select {
			case got := <-acknowledged:
				if got != want {
					t.Fatalf("acknowledged %d chunks, want %d", got, want)
				}
			case err := <-peerErr:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		})
	}
}

func TestResponseWindowLimit(t *testing.T) {
	for _, tc := range []struct{ tunnel, global, want int64 }{
		{32 << 20, 128 << 20, 16 << 20},
		{32 << 20, 4 << 20, 2 << 20},
		{2 << 20, 128 << 20, 0}, // too small to pace, keeps the bounded queue
		{0, 0, 0},
	} {
		srv := &Server{queuedResponses: byteBudget{limit: tc.global}}
		if got := srv.responseWindowLimit(&session{queuedResponses: byteBudget{limit: tc.tunnel}}); got != tc.want {
			t.Errorf("tunnel %d, global %d: limit %d, want %d", tc.tunnel, tc.global, got, tc.want)
		}
	}
}
