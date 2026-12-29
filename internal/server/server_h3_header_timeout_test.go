package server

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// An application that does not answer in time is a timeout on every transport.
// The tunnel itself still works, so this is not "tunnel closed".
func TestH3PublicHeaderTimeout(t *testing.T) {
	const timeout = 200 * time.Millisecond
	upload := func() io.Reader { return bytes.NewReader(make([]byte, 600<<10)) }
	for _, mode := range []string{"h3-multistream", "h3-multistream-v2"} {
		for name, tc := range map[string]struct {
			body    io.Reader
			upgrade bool
			reply   func(id string) tunnelproto.Message // nil if the peer stays silent
			status  int
			message string
		}{
			"silent": {status: http.StatusGatewayTimeout, message: "upstream timeout"},
			"silent after upload": {
				body: upload(), status: http.StatusGatewayTimeout, message: "upstream timeout",
			},
			"silent handshake": {
				upgrade: true, status: http.StatusGatewayTimeout, message: "upstream timeout",
			},
			"wrong reply": {
				reply: func(id string) tunnelproto.Message {
					return tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: &tunnelproto.WSClose{ID: id}}
				},
				status: http.StatusBadGateway, message: "tunnel closed",
			},
			"wrong handshake reply": {
				upgrade: true,
				reply: func(id string) tunnelproto.Message {
					return tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: &tunnelproto.WSClose{ID: id}}
				},
				status: http.StatusBadGateway, message: "tunnel closed",
			},
		} {
			t.Run(mode+"/"+name, func(t *testing.T) {
				t.Parallel()
				sess, read, write := newStreamingLimitTestPeer(t, mode)
				srv := &Server{cfg: config.ServerConfig{RequestTimeout: timeout}, log: slog.New(slog.DiscardHandler)}
				reset := make(chan struct{})
				go func() {
					defer close(reset)
					for {
						msg, err := read()
						if err != nil {
							return // the server gave up the worker
						}
						if tc.reply == nil {
							continue
						}
						if msg.Request != nil {
							_ = write(tc.reply(msg.Request.ID))
						} else if msg.WSOpen != nil {
							_ = write(tc.reply(msg.WSOpen.ID))
						}
					}
				}()
				method := http.MethodGet
				if tc.body != nil {
					method = http.MethodPost
				}
				r := httptest.NewRequest(method, "/", tc.body)
				w := httptest.NewRecorder()
				started := time.Now()
				if tc.upgrade {
					srv.handlePublicWebSocketH3MultiStream(w, r, domain.TunnelRoute{}, sess)
				} else {
					srv.proxyPublicHTTPH3MultiStream(w, r, domain.TunnelRoute{}, sess)
				}
				took := time.Since(started)
				if w.Code != tc.status || strings.TrimSpace(w.Body.String()) != tc.message {
					t.Errorf("HTTP %d %q, want %d %q", w.Code, w.Body, tc.status, tc.message)
				}
				if waited := took >= timeout; waited != (tc.reply == nil) {
					t.Errorf("answered after %s", took)
				}
				select {
				case <-reset:
				case <-time.After(3 * time.Second):
					t.Error("the worker was not reset")
				}
				if sess.pendingCount.Load() != 0 || sess.h3StreamPool.idle() != 0 {
					t.Error("the request kept its slot or its worker was reused")
				}
			})
		}
	}
}

// A lost QUIC connection also calls itself a timeout, but then the tunnel is
// what failed.
func TestH3HeaderFailureStatus(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
	}{
		{os.ErrDeadlineExceeded, http.StatusGatewayTimeout},
		{fmt.Errorf("read frame: %w", os.ErrDeadlineExceeded), http.StatusGatewayTimeout},
		{&quic.IdleTimeoutError{}, http.StatusBadGateway},
		{&quic.HandshakeTimeoutError{}, http.StatusBadGateway},
		{&quic.ApplicationError{Remote: true}, http.StatusBadGateway},
		{&quic.StreamError{Remote: true}, http.StatusBadGateway},
		{&http3.Error{Remote: true}, http.StatusBadGateway},
		{io.EOF, http.StatusBadGateway},
		{io.ErrUnexpectedEOF, http.StatusBadGateway},
		{nil, http.StatusBadGateway},
	} {
		w := httptest.NewRecorder()
		writeH3HeaderFailure(w, tc.err)
		if w.Code != tc.status {
			t.Errorf("%T %v: HTTP %d, want %d", tc.err, tc.err, w.Code, tc.status)
		}
	}
}
