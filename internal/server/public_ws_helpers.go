package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

func (s *Server) waitForPublicWSOpenAck(
	r *http.Request,
	timer *time.Timer,
	stream *wsStream,
) (*tunnelproto.WSOpenAck, int, string) {
	for {
		select {
		case <-r.Context().Done():
			return nil, 0, ""
		case <-timer.C:
			return nil, http.StatusGatewayTimeout, "upstream timeout"
		case <-stream.Done():
			return nil, http.StatusBadGateway, "tunnel closed"
		case msg, ok := <-stream.Messages():
			if !ok {
				return nil, http.StatusBadGateway, "tunnel closed"
			}
			stream.Release(msg)
			if msg.Ack != nil {
				return msg.Ack, 0, ""
			}
		}
	}
}

// wsShutdownClose ends a visitor WebSocket that opened after shutdown began.
func wsShutdownClose(publicConn *websocket.Conn, streamID string) *tunnelproto.WSClose {
	reason := &tunnelproto.WSClose{ID: streamID, Code: websocket.CloseGoingAway, Text: "server is shutting down"}
	_ = publicConn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(reason.Code, reason.Text), time.Now().Add(wsLimitCloseWait))
	return reason
}

func publicWSReadRelay(
	streamID string,
	sess *session,
	publicConn *websocket.Conn,
	readDone chan<- *tunnelproto.WSClose,
) func() {
	publicConn.SetReadLimit(tunneltransport.SharedWSMessageLimit)
	return func() {
		defer close(readDone)
		for {
			msgType, payload, err := publicConn.ReadMessage()
			if err != nil {
				readDone <- tunneltransport.WSReadClose(streamID, err)
				return
			}
			if err := sess.writeWSData(streamID, msgType, payload); err != nil {
				return
			}
		}
	}
}

func publicWSWriteRelay(
	r *http.Request,
	publicConn *websocket.Conn,
	stream *wsStream,
	relayStop <-chan struct{},
	writeDone chan<- struct{},
) func() {
	return func() {
		defer close(writeDone)
		for {
			select {
			case <-relayStop:
				return
			case <-r.Context().Done():
				return
			case <-stream.Done():
				return
			case msg, ok := <-stream.Messages():
				if !ok {
					stream.WriteOrderedClose(publicConn)
					return
				}
				if err := stream.WriteSocket(publicConn, msg, wsWriteTimeout); err != nil {
					return
				}
			}
		}
	}
}

func publicWSOpenFailure(ack *tunnelproto.WSOpenAck) (status int, message string) {
	status = ack.Status
	if status < http.StatusBadRequest || status > 599 {
		status = http.StatusBadGateway
	}
	if strings.TrimSpace(ack.Error) == "" {
		return status, "websocket upstream open failed"
	}
	return status, ack.Error
}
