package client

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

// The server only sees chunk counts, so both ends must charge a chunk alike,
// and whatever the server may send without an acknowledgement must fit in the
// client's queue: overfilling it fails the request.
func TestPacedUploadFitsClientQueue(t *testing.T) {
	for _, size := range []int{1, 1 << 10, 16 << 10, 100 << 10, 256 << 10} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			var sender streamflow.Sender
			flow := sender.Open("upload", uploadWindow)
			full, cancel := context.WithCancel(t.Context())
			cancel() // Reserve fails instead of waiting once the window is full
			sent := 0
			for flow.Reserve(full, tunnelproto.RequestChunkCharge(size)) == nil {
				sent++
			}
			if sent == 0 || sent > pacedReqBodyBufSize {
				t.Fatalf("the server may send %d chunks, the client queues %d", sent, pacedReqBodyBufSize)
			}
		})
	}
}

// newAckTestRuntime returns a runtime and the acknowledgements it sends.
func newAckTestRuntime(t *testing.T) (*clientSessionRuntime, <-chan tunnelproto.RequestAck) {
	t.Helper()
	local, server := net.Pipe()
	t.Cleanup(func() { _ = server.Close() })
	writer := tunneltransport.NewStreamWritePump(local, 5*time.Second, 4, 4, func() { _ = local.Close() })
	t.Cleanup(writer.Close)
	acked := make(chan tunnelproto.RequestAck, 1000)
	go func() {
		defer close(acked)
		for {
			var msg tunnelproto.Message
			if tunnelproto.ReadStreamMessage(server, 1<<20, &msg) != nil {
				return
			}
			if msg.Kind == tunnelproto.KindReqAck && msg.ReqAck != nil && msg.ReqAck.ID == "upload" {
				acked <- *msg.ReqAck
			}
		}
	}()
	return &clientSessionRuntime{client: &Client{}, ctx: t.Context(), writer: writer}, acked
}

func TestRequestAckerAcknowledgesEveryChunk(t *testing.T) {
	for _, size := range []int{1, 16 << 10, 100 << 10, 256 << 10} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			rt, acked := newAckTestRuntime(t)
			consumed := rt.requestAcker("upload").consumed
			const chunks = 1000
			consumed(0) // an empty chunk is never counted by the server
			for range chunks {
				consumed(size)
			}
			// Less than AckBytes may stay unacknowledged at a pause.
			pending := int((streamflow.AckBytes - 1) / tunnelproto.RequestChunkCharge(size))
			got := 0
			for got < chunks-pending {
				ack, open := <-acked
				if !open {
					t.Fatalf("tunnel closed after %d chunks", got)
				}
				got += ack.Chunks
			}
			if got > chunks {
				t.Fatalf("acknowledged %d of %d chunks", got, chunks)
			}
		})
	}
}
