package tunnelproto

import (
	"bytes"
	"testing"
)

func TestResponseFlowControlRoundTrip(t *testing.T) {
	roundTrip := func(msg Message) Message {
		t.Helper()
		var buf bytes.Buffer
		if err := WriteMessage(&buf, msg); err != nil {
			t.Fatal(err)
		}
		got, err := decodeBinaryFrame(buf.Bytes())
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := roundTrip(Message{Kind: KindRequest, Request: &HTTPRequest{ID: "r", ResponseWindow: 8 << 20}}); got.Request.ResponseWindow != 8<<20 {
		t.Fatalf("window %d", got.Request.ResponseWindow)
	}
	if got := roundTrip(Message{Kind: KindResponse, Response: &HTTPResponse{ID: "r", Streamed: true, FlowControl: true}}); !got.Response.FlowControl {
		t.Fatal("lost the flow control flag")
	}
	got := roundTrip(Message{Kind: KindRespAck, RespAck: &ResponseAck{ID: "r", Chunks: 7, Window: 4 << 20}})
	if got.Kind != KindRespAck || got.RespAck == nil || *got.RespAck != (ResponseAck{ID: "r", Chunks: 7, Window: 4 << 20}) {
		t.Fatalf("got %+v", got)
	}
}

// Senders pace themselves by this number, so it has to match the buffers that
// receivers really hold.
func TestBodyChunkCapacityMatchesPool(t *testing.T) {
	sizes := []int{1}
	for _, size := range chunkSizes {
		sizes = append(sizes, size, size+1)
	}
	for _, n := range sizes {
		buf := getBodyChunkBuf(n)
		if got := BodyChunkCapacity(n); got != int64(cap(buf)) {
			t.Errorf("%d bytes: capacity %d, buffer holds %d", n, got, cap(buf))
		}
		ReleaseBodyChunk(buf)
	}
}
