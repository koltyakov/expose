package client

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// A slow application takes 4 MiB/s, so the 16 MiB that a client queues last for
// longer than slowUploadTimeout. A busy CI runner can hold up an upload for more
// than a second, so the timeout must not be much shorter.
const (
	slowUploadTimeout = 3 * time.Second
	slowUploadSize    = 20 << 20
	slowUploadPiece   = 512 << 10
	slowUploadPause   = 125 * time.Millisecond
)

// The server may have sent a whole upload long before a slow application takes
// it. As long as that goes on, the request timeout must not expire.
func TestTunnelEndToEndSteadySlowUpload(t *testing.T) {
	const timeout, size = slowUploadTimeout, slowUploadSize
	for _, transport := range allTunnelTransports {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			h := newEndToEndConfiguredTunnel(t, transport, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var received int64
				for {
					n, err := io.CopyN(io.Discard, r.Body, slowUploadPiece)
					received += n
					if err != nil {
						break
					}
					time.Sleep(slowUploadPause)
				}
				if r.URL.Path == "/stuck" {
					<-r.Context().Done()
					return
				}
				_, _ = fmt.Fprint(w, received)
			}), 5*time.Second, "", func(cfg *config.ServerConfig) { cfg.RequestTimeout = timeout })
			for name, client := range publicUploadClients(h) {
				client.Timeout = 30 * time.Second
				got := h.exchange(t, client, http.MethodPost, "/", io.LimitReader(&patternReader{}, size))
				if got.status != http.StatusOK || got.body != strconv.Itoa(size) {
					t.Errorf("%s: %+v", name, got)
				}
				// An application that has everything and does not answer still
				// runs into the timeout.
				started := time.Now()
				got = h.exchange(t, client, http.MethodPost, "/stuck", strings.NewReader(strings.Repeat("u", 600<<10)))
				if took := time.Since(started); got.status != http.StatusGatewayTimeout || took > 4*timeout {
					t.Errorf("%s: stuck application: %+v after %s", name, got, took)
				}
				h.assertHealthy(t, client)
			}
		})
	}
}

// The idle limit is for exchanges where nothing moves. An application may send
// its headers early and answer only once it has read the upload.
func TestTunnelEndToEndUploadIsNotIdle(t *testing.T) {
	const limit, size = slowUploadTimeout, slowUploadSize
	for _, transport := range allTunnelTransports {
		t.Run(transport, func(t *testing.T) {
			t.Parallel()
			h := newEndToEndConfiguredTunnel(t, transport, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rc := http.NewResponseController(w)
				_ = rc.EnableFullDuplex()
				_, _ = io.WriteString(w, "reading ")
				_ = rc.Flush()
				var received int64
				for {
					n, err := io.CopyN(io.Discard, r.Body, slowUploadPiece)
					received += n
					if err != nil {
						break
					}
					time.Sleep(slowUploadPause)
				}
				if r.URL.Path == "/quiet" {
					<-r.Context().Done()
					return
				}
				_, _ = fmt.Fprint(w, received)
			}), 5*time.Second, "", func(cfg *config.ServerConfig) { cfg.StreamIdleTimeout = limit })
			for name, client := range publicUploadClients(h) {
				client.Timeout = 30 * time.Second
				for what, body := range map[string]struct {
					io.Reader
					size int
				}{
					"slow application": {io.LimitReader(&patternReader{}, size), size},
					"slow visitor":     {&trickle{pieces: 8, piece: 8 << 10, pause: 500 * time.Millisecond}, 8 * 8 << 10},
				} {
					got := h.exchange(t, client, http.MethodPost, "/", body.Reader)
					if got.status != http.StatusOK || got.bodyErr != nil || got.body != fmt.Sprintf("reading %d", body.size) {
						t.Errorf("%s, %s: %+v", name, what, got)
					}
				}
				// Once the upload is through, silence counts again.
				hits := h.limitHits(t, "stream-idle-limit")
				if got := h.exchange(t, client, http.MethodPost, "/quiet", strings.NewReader("small")); got.bodyErr == nil || got.body != "reading " {
					t.Errorf("%s: quiet response: %+v", name, got)
				}
				if got := h.limitHits(t, "stream-idle-limit") - hits; got != 1 {
					t.Errorf("%s: counted %d idle limit hits, want 1", name, got)
				}
				h.assertHealthy(t, client)
			}
		})
	}
}

// trickle is a request body that arrives slowly.
type trickle struct {
	pieces, piece int
	pause         time.Duration
}

func (b *trickle) Read(p []byte) (int, error) {
	if b.pieces == 0 {
		return 0, io.EOF
	}
	time.Sleep(b.pause)
	b.pieces--
	n := min(b.piece, len(p))
	for i := range p[:n] {
		p[i] = 'u'
	}
	return n, nil
}

func TestUploadReporterCoversPartsOfAChunk(t *testing.T) {
	for _, paced := range []bool{false, true} {
		t.Run(fmt.Sprintf("paced=%t", paced), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var reports []int
				u := newUploadReporter(paced, func(chunks int) { reports = append(reports, chunks) })
				u.progress()
				if len(reports) != 0 {
					t.Fatalf("reported at once: %v", reports)
				}
				// Two seconds within one chunk.
				for range 20 {
					time.Sleep(100 * time.Millisecond)
					u.progress()
				}
				if !slices.Equal(reports, []int{0, 0, 0, 0}) {
					t.Fatalf("reports within a chunk: %v", reports)
				}
				reports = nil
				u.consumed(256 << 10)
				if want := map[bool]int{false: 0, true: 1}[paced]; len(reports) != want {
					t.Fatalf("a full chunk made %d reports, want %d", len(reports), want)
				}
				// No chunk may go missing, whatever triggers the report.
				u.consumed(1)
				u.consumed(0)
				time.Sleep(uploadReportInterval)
				u.consumed(1)
				total := 0
				for _, chunks := range reports {
					total += chunks
				}
				if total != 3 {
					t.Fatalf("acknowledged %d chunks in %v, want 3", total, reports)
				}
			})
		})
	}
	var none *uploadReporter
	none.progress()
	none.consumed(1)
}

// frameLog is a worker stream that blocks while the server does not read.
type frameLog struct {
	mu    sync.Mutex
	block chan struct{}
	kinds []string
}

func (l *frameLog) Write(p []byte) (int, error) {
	<-l.block
	var msg tunnelproto.Message
	if err := tunnelproto.ReadStreamMessage(strings.NewReader(string(p)), 1<<20, &msg); err != nil {
		return 0, err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kinds = append(l.kinds, msg.Kind)
	return len(p), nil
}

// The worker may serve another request right after the response, so an
// acknowledgement must never follow it.
func TestWorkerReplyEndsWithTheResponse(t *testing.T) {
	for _, final := range []tunnelproto.Message{
		{Kind: tunnelproto.KindResponse, Response: &tunnelproto.HTTPResponse{ID: "r", Status: 200}},
		{Kind: tunnelproto.KindRespBodyEnd, BodyChunk: &tunnelproto.BodyChunk{ID: "r"}},
	} {
		t.Run(final.Kind, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				log := &frameLog{block: make(chan struct{})}
				reply := &workerReply{stream: log}
				reply.acknowledge("r", 1)
				synctest.Wait() // now it waits for the stream; the rest must not
				for range 100 {
					reply.acknowledge("r", 1)
				}
				close(log.block)
				synctest.Wait()
				if err := reply.write(final); err != nil {
					t.Fatal(err)
				}
				reply.acknowledge("r", 1)
				synctest.Wait()
				reply.end()
				want := []string{tunnelproto.KindReqAck, tunnelproto.KindReqAck, final.Kind}
				if !slices.Equal(log.kinds, want) {
					t.Fatalf("frames %v, want %v", log.kinds, want)
				}
			})
		})
	}
	streaming := &workerReply{stream: io.Discard}
	if err := streaming.write(tunnelproto.Message{Kind: tunnelproto.KindResponse, Response: &tunnelproto.HTTPResponse{ID: "r", Streamed: true}}); err != nil || streaming.ended {
		t.Fatalf("a streamed response ends with its body: %v", err)
	}
	streaming.end()
	if err := streaming.write(tunnelproto.Message{Kind: tunnelproto.KindReqAck, ReqAck: &tunnelproto.RequestAck{ID: "r"}}); !errors.Is(err, errWorkerReplyEnded) {
		t.Fatalf("write after end: %v", err)
	}
}
