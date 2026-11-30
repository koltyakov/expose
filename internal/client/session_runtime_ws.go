package client

import (
	"net/http"
	"strings"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/bytebudget"
	"github.com/koltyakov/expose/internal/traffic"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

// expose up can run several clients in the same process.
var processWSQueueBytes bytebudget.Counter

func (rt *clientSessionRuntime) newLocalWebSocket(conn *websocket.Conn, slots int) *localWebSocket {
	return &localWebSocket{conn: conn, queue: tunneltransport.NewWSQueue(slots, &rt.queuedWebSockets, &processWSQueueBytes)}
}

// localWebSocket is one forwarded websocket to the local upstream. Its writer
// goroutine delivers tunnel data in order, so a slow local endpoint never
// stalls the session's message loop and every other request on the tunnel.
type localWebSocket struct {
	conn  *websocket.Conn
	queue *tunneltransport.WSQueue
}

// setWSConn registers an opened local websocket and starts its writer. It
// rejects duplicate stream IDs and new streams during shutdown. On rejection
// the caller still owns streamConn.
func (rt *clientSessionRuntime) setWSConn(id string, streamConn *websocket.Conn) *localWebSocket {
	stream := rt.newLocalWebSocket(streamConn, localWSWriteQueueSize)
	rt.wsMu.Lock()
	if rt.wsClosed || rt.wsConns[id] != nil {
		rt.wsMu.Unlock()
		return nil
	}
	if rt.wsConns == nil {
		rt.wsConns = make(map[string]*localWebSocket)
	}
	rt.wsConns[id] = stream
	rt.wsMu.Unlock()
	rt.requestWG.Go(func() { rt.runLocalWSWriter(id, stream) })
	return stream
}

func (rt *clientSessionRuntime) getWSConn(id string) (*localWebSocket, bool) {
	rt.wsMu.RLock()
	stream, ok := rt.wsConns[id]
	rt.wsMu.RUnlock()
	return stream, ok
}

func (rt *clientSessionRuntime) deleteWSConn(id string, conn *websocket.Conn) {
	rt.closeLocalWS(id, conn, nil)
}

func (rt *clientSessionRuntime) closeLocalWS(id string, conn *websocket.Conn, reason *tunnelproto.WSClose) {
	rt.wsMu.Lock()
	stream := rt.wsConns[id]
	if stream == nil || stream.conn != conn {
		rt.wsMu.Unlock()
		return
	}
	delete(rt.wsConns, id)
	if reason != nil {
		// Transfer ownership before session shutdown can start waiting. No
		// other path may close this socket ahead of the close control frame.
		rt.requestWG.Go(func() {
			<-stream.queue.Done()
			stream.queue.WriteTerminalClose(conn)
			_ = conn.Close()
			// The socket owner can wait for control capacity. A failed write
			// closes the transport, so the peer cannot retain this stream.
			_ = rt.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: reason})
		})
	}
	rt.wsMu.Unlock()

	stream.queue.CloseWithReason(reason)
	if reason == nil {
		_ = conn.Close()
	}
	rt.client.trackWSClose(id)
}

// closeWSConns closes every local websocket and refuses new ones.
func (rt *clientSessionRuntime) closeWSConns() {
	rt.wsMu.Lock()
	rt.wsClosed = true
	streams := rt.wsConns
	rt.wsConns = make(map[string]*localWebSocket)
	rt.wsMu.Unlock()
	for id, stream := range streams {
		stream.queue.Close()
		_ = stream.conn.Close()
		// deleteWSConn no longer finds these streams, so the dashboard's
		// open-socket count must be released here.
		rt.client.trackWSClose(id)
	}
}

func (rt *clientSessionRuntime) runLocalWSWriter(streamID string, stream *localWebSocket) {
	for {
		select {
		case <-stream.queue.Done():
			return
		case write, ok := <-stream.queue.Messages():
			if !ok {
				stream.queue.WriteOrderedClose(stream.conn)
				rt.deleteWSConn(streamID, stream.conn)
				return
			}
			if err := stream.queue.WriteSocket(stream.conn, write, clientWSWriteTimeout); err != nil {
				rt.deleteWSConn(streamID, stream.conn)
				return
			}
			rt.client.recordTraffic(traffic.DirectionInbound, int64(len(write.Data)))
		}
	}
}

func (rt *clientSessionRuntime) startLocalWSReader(streamID string, stream *localWebSocket) {
	streamConn := stream.conn
	streamConn.SetReadLimit(tunneltransport.SharedWSMessageLimit)
	rt.requestWG.Go(func() {
		defer rt.deleteWSConn(streamID, streamConn)

		for {
			msgType, payload, err := streamConn.ReadMessage()
			if err != nil {
				if stream.queue.Rejection(streamID) != nil {
					return // rejection teardown owns the peer notification
				}
				_ = rt.writeJSON(tunnelproto.Message{
					Kind:    tunnelproto.KindWSClose,
					WSClose: tunneltransport.WSReadClose(streamID, err),
				})
				return
			}
			if err := rt.writeBinary(tunnelproto.BinaryFrameWSData, streamID, msgType, payload); err != nil {
				return
			}
			rt.client.recordTraffic(traffic.DirectionOutbound, int64(len(payload)))
		}
	})
}

// handleWSOpen dials the local upstream. It runs outside the session's
// message loop: a slow local handshake must not delay other tunnel traffic.
func (rt *clientSessionRuntime) handleWSOpen(open *tunnelproto.WSOpen) {
	if open == nil {
		return
	}
	streamID := strings.TrimSpace(open.ID)
	if streamID == "" {
		return
	}

	upstreamConn, status, subprotocol, err := rt.client.openLocalWebSocket(rt.ctx, rt.localBase, open)
	if err != nil {
		_ = rt.writeJSON(tunnelproto.Message{
			Kind: tunnelproto.KindWSOpenAck,
			WSOpenAck: &tunnelproto.WSOpenAck{
				ID:     streamID,
				OK:     false,
				Status: status,
				Error:  err.Error(),
			},
		})
		return
	}

	stream := rt.setWSConn(streamID, upstreamConn)
	if stream == nil {
		_ = upstreamConn.Close()
		return
	}
	rt.client.trackWSOpen(streamID, open)

	// The server sends data only after this acknowledgement, so the stream is
	// registered before any of it arrives.
	if err := rt.writeJSON(tunnelproto.Message{
		Kind: tunnelproto.KindWSOpenAck,
		WSOpenAck: &tunnelproto.WSOpenAck{
			ID:          streamID,
			OK:          true,
			Status:      http.StatusSwitchingProtocols,
			Subprotocol: subprotocol,
		},
	}); err != nil {
		rt.deleteWSConn(streamID, upstreamConn)
		return
	}

	rt.startLocalWSReader(streamID, stream)
}

func (rt *clientSessionRuntime) handleWSData(data *tunnelproto.WSData) {
	if data == nil {
		return
	}
	stream, ok := rt.getWSConn(data.ID)
	if !ok {
		return
	}
	if result := stream.queue.Send(tunnelproto.Message{Kind: tunnelproto.KindWSData, WSData: data}, 0); result != tunneltransport.WSEnqueued {
		rt.closeLocalWS(data.ID, stream.conn, result.CloseMessage(data.ID))
	}
}

func (rt *clientSessionRuntime) handleWSClose(closeMsg *tunnelproto.WSClose) {
	if closeMsg == nil {
		return
	}
	stream, ok := rt.getWSConn(closeMsg.ID)
	if !ok {
		return
	}
	stream.queue.Send(tunnelproto.Message{Kind: tunnelproto.KindWSClose, WSClose: closeMsg}, 0)
}
