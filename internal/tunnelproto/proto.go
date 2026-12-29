// Package tunnelproto defines the tunnel wire protocol exchanged between the
// expose server and its tunnel clients.
package tunnelproto

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"sync"

	"github.com/gorilla/websocket"
)

// Message kinds identify the type of payload carried by a [Message].
const (
	KindRequest     = "request"
	KindResponse    = "response"
	KindReqCancel   = "req_cancel"
	KindReqBody     = "req_body"
	KindReqBodyEnd  = "req_body_end"
	KindRespBody    = "resp_body"
	KindRespBodyEnd = "resp_body_end"
	KindRespAck     = "resp_ack"
	KindReqAck      = "req_ack"
	KindWSOpen      = "ws_open"
	KindWSOpenAck   = "ws_open_ack"
	KindWSData      = "ws_data"
	KindWSClose     = "ws_close"
	KindPing        = "ping"
	KindPong        = "pong"
	KindWorkerCtrl  = "worker_ctrl"
	KindError       = "error"
	KindClose       = "close"
)

const (
	// BinaryFrameReqBody carries request body chunks (server -> client).
	BinaryFrameReqBody byte = 4
	// BinaryFrameRespBody carries response body chunks (client -> server).
	BinaryFrameRespBody byte = 6
	// BinaryFrameWSData carries websocket stream frame payloads.
	BinaryFrameWSData byte = 10
)

const (
	binaryFrameVersion = 2
	binaryFrameHeader  = 14
	maxBinaryFrameID   = 0xffff
)

const (
	frameKindRequest byte = 1 + iota
	frameKindResponse
	frameKindReqCancel
	frameKindReqBody
	frameKindReqBodyEnd
	frameKindRespBody
	frameKindRespBodyEnd
	frameKindWSOpen
	frameKindWSOpenAck
	frameKindWSData
	frameKindWSClose
	frameKindPing
	frameKindPong
	frameKindWorkerCtrl
	frameKindError
	frameKindClose
	frameKindRespAck
	frameKindReqAck
)

// Message is the top-level envelope exchanged on the tunnel WebSocket.
type Message struct {
	Kind       string         `json:"kind"`
	Request    *HTTPRequest   `json:"request,omitempty"`
	Response   *HTTPResponse  `json:"response,omitempty"`
	ReqCancel  *RequestCancel `json:"req_cancel,omitempty"`
	BodyChunk  *BodyChunk     `json:"body_chunk,omitempty"`
	RespAck    *ResponseAck   `json:"resp_ack,omitempty"`
	ReqAck     *RequestAck    `json:"req_ack,omitempty"`
	WSOpen     *WSOpen        `json:"ws_open,omitempty"`
	WSOpenAck  *WSOpenAck     `json:"ws_open_ack,omitempty"`
	WSData     *WSData        `json:"ws_data,omitempty"`
	WSClose    *WSClose       `json:"ws_close,omitempty"`
	Stats      *Stats         `json:"stats,omitempty"`
	WorkerCtrl *WorkerControl `json:"worker_ctrl,omitempty"`
	Error      string         `json:"error,omitempty"`
}

// HTTPRequest represents an inbound public HTTP request forwarded to the client.
type HTTPRequest struct {
	ID        string              `json:"id"`
	Method    string              `json:"method"`
	Path      string              `json:"path"`
	RawPath   string              `json:"raw_path,omitempty"`
	Query     string              `json:"query,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	BodyB64   string              `json:"body_b64,omitempty"`
	Body      []byte              `json:"-"`
	Streamed  bool                `json:"streamed,omitempty"`
	TimeoutMs int                 `json:"timeout_ms,omitempty"`
	// ResponseWindow offers flow control for a streamed response: how much
	// retained chunk capacity all responses on this tunnel may have
	// unacknowledged together. Zero means the server does not support it.
	ResponseWindow int64 `json:"response_window,omitempty"`
	// FlowControl asks the client to acknowledge a streamed request body with
	// [KindReqAck]. On a shared tunnel the server paces the body by that, within
	// the window the client offered when it connected. A dedicated stream is
	// paced by QUIC, and acknowledgements only show that the application still
	// takes the body. Older clients ignore the field. The client acknowledges
	// only when asked, because older servers reject unknown frames.
	FlowControl bool `json:"flow_control,omitempty"`
}

// HTTPResponse is the client's reply to a forwarded [HTTPRequest].
type HTTPResponse struct {
	ID       string              `json:"id"`
	Status   int                 `json:"status"`
	Headers  map[string][]string `json:"headers,omitempty"`
	BodyB64  string              `json:"body_b64,omitempty"`
	Body     []byte              `json:"-"`
	Streamed bool                `json:"streamed,omitempty"`
	// FlowControl accepts the request's ResponseWindow. The server sends
	// [KindRespAck] only then, because older clients reject unknown frames.
	FlowControl bool `json:"flow_control,omitempty"`
}

// ResponseAck tells the client that the visitor has received the oldest
// unacknowledged chunks of a streamed response. Window, if set, replaces the
// ResponseWindow offered before. An ack for no response only does that.
type ResponseAck struct {
	ID     string `json:"id"`
	Chunks int    `json:"chunks"`
	Window int64  `json:"window,omitempty"`
}

// RequestAck tells the server that the local application has taken the oldest
// unacknowledged chunks of a streamed request body. Without any chunks it has
// taken a part of the next one.
type RequestAck struct {
	ID     string `json:"id"`
	Chunks int    `json:"chunks"`
}

// RequestCancel instructs the client to cancel an in-flight forwarded HTTP
// request identified by ID.
type RequestCancel struct {
	ID string `json:"id"`
}

// BodyChunk carries a chunk of request or response body data for streamed
// transfers. Used with [KindReqBody], [KindReqBodyEnd], [KindRespBody],
// and [KindRespBodyEnd] message kinds.
type BodyChunk struct {
	ID      string `json:"id"`
	DataB64 string `json:"data_b64,omitempty"`
	Data    []byte `json:"-"`
	// Error marks a stream that ended abnormally (used with the *BodyEnd
	// kinds): the sender could not produce the rest of the body and the
	// receiver must abort the in-flight request instead of completing it.
	Error string `json:"error,omitempty"`
}

// WSOpen requests opening a local websocket stream on the client.
type WSOpen struct {
	ID      string              `json:"id"`
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	RawPath string              `json:"raw_path,omitempty"`
	Query   string              `json:"query,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}

// WSOpenAck reports websocket stream open result from the client.
type WSOpenAck struct {
	ID          string `json:"id"`
	OK          bool   `json:"ok"`
	Status      int    `json:"status,omitempty"`
	Subprotocol string `json:"subprotocol,omitempty"`
	Error       string `json:"error,omitempty"`
}

// WSData carries websocket frame payloads for a stream.
type WSData struct {
	ID          string `json:"id"`
	MessageType int    `json:"message_type"`
	DataB64     string `json:"data_b64,omitempty"`
	Data        []byte `json:"-"`
}

// WSClose notifies websocket stream closure.
type WSClose struct {
	ID   string `json:"id"`
	Code int    `json:"code,omitempty"`
	Text string `json:"text,omitempty"`
}

// Stats carries optional server-side statistics piggybacked on pong messages.
type Stats struct {
	WAFBlocked int64 `json:"waf_blocked,omitempty"`
}

type WorkerControl struct {
	Desired int `json:"desired,omitempty"`
}

type encodedFrame struct {
	kind          byte
	id            string
	wsMessageType int
	meta          []byte
	payload       []byte
}

type requestMeta struct {
	Method    string              `json:"method"`
	Path      string              `json:"path"`
	RawPath   string              `json:"raw_path,omitempty"`
	Query     string              `json:"query,omitempty"`
	Headers   map[string][]string `json:"headers,omitempty"`
	Streamed  bool                `json:"streamed,omitempty"`
	TimeoutMs int                 `json:"timeout_ms,omitempty"`

	ResponseWindow int64 `json:"response_window,omitempty"`
	FlowControl    bool  `json:"flow_control,omitempty"`
}

type responseMeta struct {
	Status   int                 `json:"status"`
	Headers  map[string][]string `json:"headers,omitempty"`
	Streamed bool                `json:"streamed,omitempty"`

	FlowControl bool `json:"flow_control,omitempty"`
}

type responseAckMeta struct {
	Chunks int   `json:"chunks"`
	Window int64 `json:"window,omitempty"`
}

type requestAckMeta struct {
	Chunks int `json:"chunks"`
}

type wsOpenMeta struct {
	Method  string              `json:"method"`
	Path    string              `json:"path"`
	RawPath string              `json:"raw_path,omitempty"`
	Query   string              `json:"query,omitempty"`
	Headers map[string][]string `json:"headers,omitempty"`
}

type wsOpenAckMeta struct {
	OK          bool   `json:"ok"`
	Status      int    `json:"status,omitempty"`
	Subprotocol string `json:"subprotocol,omitempty"`
	Error       string `json:"error,omitempty"`
}

type wsCloseMeta struct {
	Code int    `json:"code,omitempty"`
	Text string `json:"text,omitempty"`
}

type pongMeta struct {
	Stats *Stats `json:"stats,omitempty"`
}

type errorMeta struct {
	Error string `json:"error,omitempty"`
}

type workerControlMeta struct {
	Desired int `json:"desired,omitempty"`
}

// bodyEndFrameMeta encodes the optional abnormal-end marker for *BodyEnd
// frames. Clean stream ends keep the frame meta empty, matching the codec
// emitted by older peers.
func bodyEndFrameMeta(chunk *BodyChunk) []byte {
	if chunk == nil || chunk.Error == "" {
		return nil
	}
	meta, err := json.Marshal(errorMeta{Error: chunk.Error})
	if err != nil {
		return nil
	}
	return meta
}

func decodeBodyEndChunk(id string, meta []byte) *BodyChunk {
	chunk := &BodyChunk{ID: id}
	if len(meta) > 0 {
		var em errorMeta
		if err := json.Unmarshal(meta, &em); err == nil {
			chunk.Error = em.Error
		}
	}
	return chunk
}

// base64BufPool recycles byte slices used by [EncodeBody] so that hot-path
// body encoding avoids per-call heap allocations.
var base64BufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 4096)
		return &b
	},
}

// EncodeBody base64-encodes a byte slice for JSON transport.
// It uses a pooled buffer to reduce GC pressure on the hot path.
func EncodeBody(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	needed := base64.StdEncoding.EncodedLen(len(b))
	bufPtr := base64BufPool.Get().(*[]byte)
	buf := *bufPtr
	if cap(buf) < needed {
		buf = make([]byte, needed)
	} else {
		buf = buf[:needed]
	}
	base64.StdEncoding.Encode(buf, b)
	s := string(buf)
	*bufPtr = buf
	base64BufPool.Put(bufPtr)
	return s
}

// DecodeBody decodes a base64-encoded body string.
func DecodeBody(s string) ([]byte, error) {
	if s == "" {
		return nil, nil
	}
	return base64.StdEncoding.DecodeString(s)
}

// Payload returns the decoded bytes for an inline request body regardless of
// whether it arrived as a raw payload or JSON base64.
func (r *HTTPRequest) Payload() ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if r.Body != nil {
		return r.Body, nil
	}
	return DecodeBody(r.BodyB64)
}

// Payload returns the decoded bytes for an inline response body regardless of
// whether it arrived as a raw payload or JSON base64.
func (r *HTTPResponse) Payload() ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	if r.Body != nil {
		return r.Body, nil
	}
	return DecodeBody(r.BodyB64)
}

// Payload returns the decoded bytes for a body chunk regardless of whether it
// arrived as JSON base64 or as a binary websocket frame.
func (c *BodyChunk) Payload() ([]byte, error) {
	if c == nil {
		return nil, nil
	}
	if c.Data != nil {
		return c.Data, nil
	}
	return DecodeBody(c.DataB64)
}

// Payload returns the decoded bytes for a websocket data frame regardless of
// whether it arrived as JSON base64 or as a binary websocket frame.
func (d *WSData) Payload() ([]byte, error) {
	if d == nil {
		return nil, nil
	}
	if d.Data != nil {
		return d.Data, nil
	}
	return DecodeBody(d.DataB64)
}

// ReadWSMessage reads the next websocket frame and decodes it into a tunnel
// message. The runtime sends binary frames exclusively; text JSON remains as a
// fallback for older tests and ad hoc peers.
func ReadWSMessage(conn *websocket.Conn, dst *Message) error {
	for {
		msgType, r, err := conn.NextReader()
		if err != nil {
			return err
		}

		switch msgType {
		case websocket.TextMessage:
			data, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			var msg Message
			if err := json.Unmarshal(data, &msg); err != nil {
				return err
			}
			*dst = msg
			return nil
		case websocket.BinaryMessage:
			msg, err := readBinaryFrame(r)
			if err != nil {
				return err
			}
			*dst = msg
			return nil
		}
	}
}

// maxFramePrealloc caps the upfront allocation for a declared frame size so a
// peer cannot force huge allocations by claiming a length it never sends.
// Frames at or below the cap (all hot-path body chunks) are read with a single
// exact-size allocation.
const maxFramePrealloc = 1 << 20

// bodyChunkBufSize fits the largest streamed body chunk the runtime sends: the
// 256KB streaming chunk plus the one-byte inline/streamed probe overhang. If
// the streaming constants ever grow past this, oversized chunks fall back to
// plain allocation.
const bodyChunkBufSize = 256*1024 + 1

// chunkSizes are the pooled buffer sizes. Retained memory stays proportional
// to the decoded chunk, which also decides how much of a response window a
// chunk takes up.
var chunkSizes = [...]int{4 << 10, 32 << 10, 64 << 10, 128 << 10, bodyChunkBufSize}

var chunkPools = func() (pools [len(chunkSizes)]*sync.Pool) {
	for i, size := range chunkSizes {
		pools[i] = &sync.Pool{New: func() any {
			b := make([]byte, size)
			return &b
		}}
	}
	return pools
}()

// BodyChunkCapacity returns the buffer capacity a received body chunk of n
// bytes occupies, which is what its receiver charges to a queue budget.
func BodyChunkCapacity(n int) int64 {
	if n <= 0 {
		return 0
	}
	for _, size := range chunkSizes {
		if n <= size {
			return int64(size)
		}
	}
	return int64(n)
}

// MinRequestChunkCharge is the least a request body chunk takes up of the
// window a client offers for uploads. It bounds how many chunks the client has
// to queue, so it can size that queue up front.
const MinRequestChunkCharge = 16 << 10

// RequestChunkCharge is what a request body chunk of n bytes takes up of the
// client's upload window.
func RequestChunkCharge(n int) int64 {
	if n <= 0 {
		return 0
	}
	return max(BodyChunkCapacity(n), MinRequestChunkCharge)
}

func getBodyChunkBuf(n int) []byte {
	if n <= 0 {
		return nil
	}
	for i, size := range chunkSizes {
		if n <= size {
			return (*chunkPools[i].Get().(*[]byte))[:n]
		}
	}
	return make([]byte, n)
}

// ReleaseBodyChunk returns a req_body/resp_body payload to the internal buffer
// pool. Call it only after the chunk's bytes have been fully consumed (written
// out or copied); the slice must not be used afterwards. Slices that did not
// come from the pool are ignored, so callers do not need to track provenance.
func ReleaseBodyChunk(b []byte) {
	for i, size := range chunkSizes {
		if cap(b) == size {
			buf := b[:size]
			chunkPools[i].Put(&buf)
			return
		}
	}
}

// readFrameID reads the frame id section, keeping typical short ids off the
// heap until the string conversion.
func readFrameID(r io.Reader, n int) (string, error) {
	if n <= 0 {
		return "", nil
	}
	var stack [64]byte
	buf := stack[:]
	if n > len(stack) {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if _, err := io.ReadFull(r, buf); err != nil {
		return "", fmt.Errorf("binary frame truncated: %w", err)
	}
	return string(buf), nil
}

// readPooledBodyChunk reads a req_body/resp_body frame's id and payload,
// placing the payload in a pooled buffer.
func readPooledBodyChunk(r io.Reader, idLen, payloadLen int) (*BodyChunk, error) {
	id, err := readFrameID(r, idLen)
	if err != nil {
		return nil, err
	}
	payload := getBodyChunkBuf(payloadLen)
	if payloadLen > 0 {
		if _, err := io.ReadFull(r, payload); err != nil {
			ReleaseBodyChunk(payload)
			return nil, fmt.Errorf("binary frame truncated: %w", err)
		}
	}
	return &BodyChunk{ID: id, Data: payload}, nil
}

// readBinaryFrame decodes a binary tunnel frame from r without buffering the
// whole websocket message first: the fixed header declares the section sizes,
// so the sections are read into an exactly sized buffer.
func readBinaryFrame(r io.Reader) (Message, error) {
	var header [binaryFrameHeader]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return Message{}, errors.New("binary frame is too short")
		}
		return Message{}, err
	}
	if header[0] != binaryFrameVersion {
		return Message{}, fmt.Errorf("unsupported binary frame version: %d", header[0])
	}

	idLen := int(binary.BigEndian.Uint16(header[4:6]))
	metaLen := int(binary.BigEndian.Uint32(header[6:10]))
	payloadLen := int(binary.BigEndian.Uint32(header[10:14]))

	if metaLen == 0 {
		switch header[1] {
		case frameKindReqBody:
			chunk, err := readPooledBodyChunk(r, idLen, payloadLen)
			if err != nil {
				return Message{}, err
			}
			if n, _ := r.Read(header[:1]); n != 0 {
				ReleaseBodyChunk(chunk.Data)
				return Message{}, errors.New("binary frame length mismatch: trailing data")
			}
			return Message{Kind: KindReqBody, BodyChunk: chunk}, nil
		case frameKindRespBody:
			chunk, err := readPooledBodyChunk(r, idLen, payloadLen)
			if err != nil {
				return Message{}, err
			}
			if n, _ := r.Read(header[:1]); n != 0 {
				ReleaseBodyChunk(chunk.Data)
				return Message{}, errors.New("binary frame length mismatch: trailing data")
			}
			return Message{Kind: KindRespBody, BodyChunk: chunk}, nil
		}
	}

	buf, err := readFrameSections(r, idLen+metaLen+payloadLen)
	if err != nil {
		return Message{}, err
	}
	if n, _ := r.Read(header[:1]); n != 0 {
		return Message{}, errors.New("binary frame length mismatch: trailing data")
	}

	id := ""
	if idLen > 0 {
		id = string(buf[:idLen])
	}
	meta := buf[idLen : idLen+metaLen]
	payload := buf[idLen+metaLen:]
	return decodeFrameParts(header[1], id, int(header[2]), meta, payload)
}

// readFrameSections reads exactly total bytes, capping the upfront allocation
// at maxFramePrealloc so growth beyond the cap only happens as bytes actually
// arrive (the connection read limit bounds the real message size).
func readFrameSections(r io.Reader, total int) ([]byte, error) {
	if total <= 0 {
		return nil, nil
	}
	buf := make([]byte, min(total, maxFramePrealloc))
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, fmt.Errorf("binary frame truncated: %w", err)
	}
	for len(buf) < total {
		grown := make([]byte, min(len(buf)*2, total))
		copy(grown, buf)
		if _, err := io.ReadFull(r, grown[len(buf):]); err != nil {
			return nil, fmt.Errorf("binary frame truncated: %w", err)
		}
		buf = grown
	}
	return buf, nil
}

// WriteMessage writes a unified binary tunnel frame.
func WriteMessage(w io.Writer, msg Message) error {
	enc, err := encodeMessageFrame(msg)
	if err != nil {
		return err
	}
	return writeEncodedFrame(w, enc)
}

// WriteBinaryFrame writes a compact binary tunnel frame for high-volume data.
func WriteBinaryFrame(w io.Writer, frameKind byte, id string, wsMessageType int, payload []byte) error {
	switch frameKind {
	case BinaryFrameReqBody:
		return WriteMessage(w, Message{
			Kind:      KindReqBody,
			BodyChunk: &BodyChunk{ID: id, Data: payload},
		})
	case BinaryFrameRespBody:
		return WriteMessage(w, Message{
			Kind:      KindRespBody,
			BodyChunk: &BodyChunk{ID: id, Data: payload},
		})
	case BinaryFrameWSData:
		return WriteMessage(w, Message{
			Kind: KindWSData,
			WSData: &WSData{
				ID:          id,
				MessageType: wsMessageType,
				Data:        payload,
			},
		})
	default:
		return fmt.Errorf("unsupported binary frame kind: %d", frameKind)
	}
}

func decodeBinaryFrame(data []byte) (Message, error) {
	if len(data) < binaryFrameHeader {
		return Message{}, errors.New("binary frame is too short")
	}
	if data[0] != binaryFrameVersion {
		return Message{}, fmt.Errorf("unsupported binary frame version: %d", data[0])
	}

	frameKind := data[1]
	wsMsgType := int(data[2])
	idLen := int(binary.BigEndian.Uint16(data[4:6]))
	metaLen := int(binary.BigEndian.Uint32(data[6:10]))
	payloadLen := int(binary.BigEndian.Uint32(data[10:14]))

	total := binaryFrameHeader + idLen + metaLen + payloadLen
	if total != len(data) {
		return Message{}, fmt.Errorf("binary frame length mismatch: got %d want %d", len(data), total)
	}
	if idLen < 0 || metaLen < 0 || payloadLen < 0 {
		return Message{}, errors.New("invalid binary frame lengths")
	}

	offset := binaryFrameHeader
	id := ""
	if idLen > 0 {
		id = string(data[offset : offset+idLen])
		offset += idLen
	}
	meta := data[offset : offset+metaLen]
	offset += metaLen
	payload := data[offset : offset+payloadLen]

	return decodeFrameParts(frameKind, id, wsMsgType, meta, payload)
}

func encodeMessageFrame(msg Message) (encodedFrame, error) {
	switch msg.Kind {
	case KindRequest:
		if msg.Request == nil {
			return encodedFrame{}, errors.New("request payload is required")
		}
		body, err := msg.Request.Payload()
		if err != nil {
			return encodedFrame{}, err
		}
		meta, err := json.Marshal(requestMeta{
			Method:    msg.Request.Method,
			Path:      msg.Request.Path,
			RawPath:   msg.Request.RawPath,
			Query:     msg.Request.Query,
			Headers:   msg.Request.Headers,
			Streamed:  msg.Request.Streamed,
			TimeoutMs: msg.Request.TimeoutMs,

			ResponseWindow: msg.Request.ResponseWindow,
			FlowControl:    msg.Request.FlowControl,
		})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindRequest, msg.Request.ID, 0, meta, body)
	case KindResponse:
		if msg.Response == nil {
			return encodedFrame{}, errors.New("response payload is required")
		}
		body, err := msg.Response.Payload()
		if err != nil {
			return encodedFrame{}, err
		}
		meta, err := json.Marshal(responseMeta{
			Status:   msg.Response.Status,
			Headers:  msg.Response.Headers,
			Streamed: msg.Response.Streamed,

			FlowControl: msg.Response.FlowControl,
		})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindResponse, msg.Response.ID, 0, meta, body)
	case KindRespAck:
		if msg.RespAck == nil {
			return encodedFrame{}, errors.New("response ack payload is required")
		}
		meta, err := json.Marshal(responseAckMeta{Chunks: msg.RespAck.Chunks, Window: msg.RespAck.Window})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindRespAck, msg.RespAck.ID, 0, meta, nil)
	case KindReqAck:
		if msg.ReqAck == nil {
			return encodedFrame{}, errors.New("request ack payload is required")
		}
		meta, err := json.Marshal(requestAckMeta{Chunks: msg.ReqAck.Chunks})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindReqAck, msg.ReqAck.ID, 0, meta, nil)
	case KindReqCancel:
		if msg.ReqCancel == nil {
			return encodedFrame{}, errors.New("request cancel payload is required")
		}
		return newEncodedFrame(frameKindReqCancel, msg.ReqCancel.ID, 0, nil, nil)
	case KindReqBody:
		if msg.BodyChunk == nil {
			return encodedFrame{}, errors.New("body chunk payload is required")
		}
		payload, err := msg.BodyChunk.Payload()
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindReqBody, msg.BodyChunk.ID, 0, nil, payload)
	case KindReqBodyEnd:
		if msg.BodyChunk == nil {
			return encodedFrame{}, errors.New("body chunk payload is required")
		}
		return newEncodedFrame(frameKindReqBodyEnd, msg.BodyChunk.ID, 0, bodyEndFrameMeta(msg.BodyChunk), nil)
	case KindRespBody:
		if msg.BodyChunk == nil {
			return encodedFrame{}, errors.New("body chunk payload is required")
		}
		payload, err := msg.BodyChunk.Payload()
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindRespBody, msg.BodyChunk.ID, 0, nil, payload)
	case KindRespBodyEnd:
		if msg.BodyChunk == nil {
			return encodedFrame{}, errors.New("body chunk payload is required")
		}
		return newEncodedFrame(frameKindRespBodyEnd, msg.BodyChunk.ID, 0, bodyEndFrameMeta(msg.BodyChunk), nil)
	case KindWSOpen:
		if msg.WSOpen == nil {
			return encodedFrame{}, errors.New("ws open payload is required")
		}
		meta, err := json.Marshal(wsOpenMeta{
			Method:  msg.WSOpen.Method,
			Path:    msg.WSOpen.Path,
			RawPath: msg.WSOpen.RawPath,
			Query:   msg.WSOpen.Query,
			Headers: msg.WSOpen.Headers,
		})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindWSOpen, msg.WSOpen.ID, 0, meta, nil)
	case KindWSOpenAck:
		if msg.WSOpenAck == nil {
			return encodedFrame{}, errors.New("ws open ack payload is required")
		}
		meta, err := json.Marshal(wsOpenAckMeta{
			OK:          msg.WSOpenAck.OK,
			Status:      msg.WSOpenAck.Status,
			Subprotocol: msg.WSOpenAck.Subprotocol,
			Error:       msg.WSOpenAck.Error,
		})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindWSOpenAck, msg.WSOpenAck.ID, 0, meta, nil)
	case KindWSData:
		if msg.WSData == nil {
			return encodedFrame{}, errors.New("ws data payload is required")
		}
		payload, err := msg.WSData.Payload()
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindWSData, msg.WSData.ID, msg.WSData.MessageType, nil, payload)
	case KindWSClose:
		if msg.WSClose == nil {
			return encodedFrame{}, errors.New("ws close payload is required")
		}
		meta, err := json.Marshal(wsCloseMeta{
			Code: msg.WSClose.Code,
			Text: msg.WSClose.Text,
		})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindWSClose, msg.WSClose.ID, 0, meta, nil)
	case KindPing:
		return newEncodedFrame(frameKindPing, "", 0, nil, nil)
	case KindPong:
		var meta []byte
		var err error
		if msg.Stats != nil {
			meta, err = json.Marshal(pongMeta{Stats: msg.Stats})
			if err != nil {
				return encodedFrame{}, err
			}
		}
		return newEncodedFrame(frameKindPong, "", 0, meta, nil)
	case KindWorkerCtrl:
		if msg.WorkerCtrl == nil {
			return encodedFrame{}, errors.New("worker control payload is required")
		}
		meta, err := json.Marshal(workerControlMeta{Desired: msg.WorkerCtrl.Desired})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindWorkerCtrl, "", 0, meta, nil)
	case KindError:
		meta, err := json.Marshal(errorMeta{Error: msg.Error})
		if err != nil {
			return encodedFrame{}, err
		}
		return newEncodedFrame(frameKindError, "", 0, meta, nil)
	case KindClose:
		return newEncodedFrame(frameKindClose, "", 0, nil, nil)
	default:
		return encodedFrame{}, fmt.Errorf("unsupported message kind: %q", msg.Kind)
	}
}

func newEncodedFrame(kind byte, id string, wsMessageType int, meta, payload []byte) (encodedFrame, error) {
	if len(id) > maxBinaryFrameID {
		return encodedFrame{}, errors.New("binary frame id is too long")
	}
	if wsMessageType < 0 || wsMessageType > 255 {
		return encodedFrame{}, fmt.Errorf("invalid websocket message type for binary frame: %d", wsMessageType)
	}
	return encodedFrame{
		kind:          kind,
		id:            id,
		wsMessageType: wsMessageType,
		meta:          meta,
		payload:       payload,
	}, nil
}

// frameHeadPool recycles buffers used to coalesce the frame header, id, and
// meta sections into a single write on the hot path.
var frameHeadPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 512)
		return &b
	},
}

func writeEncodedFrame(w io.Writer, enc encodedFrame) error {
	headPtr := frameHeadPool.Get().(*[]byte)
	head := appendEncodedFrameHead((*headPtr)[:0], enc)
	_, err := w.Write(head)
	*headPtr = head[:0]
	frameHeadPool.Put(headPtr)
	if err != nil {
		return err
	}
	if len(enc.payload) == 0 {
		return nil
	}
	_, err = w.Write(enc.payload)
	return err
}

func putEncodedFrameHeader(header []byte, enc encodedFrame) {
	header[0] = binaryFrameVersion
	header[1] = enc.kind
	header[2] = byte(enc.wsMessageType)
	binary.BigEndian.PutUint16(header[4:6], uint16(len(enc.id)))
	binary.BigEndian.PutUint32(header[6:10], uint32(len(enc.meta)))
	binary.BigEndian.PutUint32(header[10:14], uint32(len(enc.payload)))
}

// appendEncodedFrameHead appends the fixed frame header plus the id and meta
// sections so they go out in one write instead of three.
func appendEncodedFrameHead(dst []byte, enc encodedFrame) []byte {
	var header [binaryFrameHeader]byte
	putEncodedFrameHeader(header[:], enc)
	dst = append(dst, header[:]...)
	dst = append(dst, enc.id...)
	dst = append(dst, enc.meta...)
	return dst
}

func encodedFrameLen(enc encodedFrame) int {
	return binaryFrameHeader + len(enc.id) + len(enc.meta) + len(enc.payload)
}

func decodeFrameParts(frameKind byte, id string, wsMsgType int, meta, payload []byte) (Message, error) {
	switch frameKind {
	case frameKindRequest:
		var request requestMeta
		if err := decodeFrameMeta(meta, &request); err != nil {
			return Message{}, err
		}
		return Message{
			Kind: KindRequest,
			Request: &HTTPRequest{
				ID:        id,
				Method:    request.Method,
				Path:      request.Path,
				RawPath:   request.RawPath,
				Query:     request.Query,
				Headers:   request.Headers,
				Body:      payload,
				Streamed:  request.Streamed,
				TimeoutMs: request.TimeoutMs,

				ResponseWindow: request.ResponseWindow,
				FlowControl:    request.FlowControl,
			},
		}, nil
	case frameKindResponse:
		var response responseMeta
		if err := decodeFrameMeta(meta, &response); err != nil {
			return Message{}, err
		}
		return Message{
			Kind: KindResponse,
			Response: &HTTPResponse{
				ID:       id,
				Status:   response.Status,
				Headers:  response.Headers,
				Body:     payload,
				Streamed: response.Streamed,

				FlowControl: response.FlowControl,
			},
		}, nil
	case frameKindRespAck:
		var ack responseAckMeta
		if err := decodeFrameMeta(meta, &ack); err != nil {
			return Message{}, err
		}
		return Message{Kind: KindRespAck, RespAck: &ResponseAck{ID: id, Chunks: ack.Chunks, Window: ack.Window}}, nil
	case frameKindReqAck:
		var ack requestAckMeta
		if err := decodeFrameMeta(meta, &ack); err != nil {
			return Message{}, err
		}
		return Message{Kind: KindReqAck, ReqAck: &RequestAck{ID: id, Chunks: ack.Chunks}}, nil
	case frameKindReqCancel:
		return Message{Kind: KindReqCancel, ReqCancel: &RequestCancel{ID: id}}, nil
	case frameKindReqBody:
		return Message{Kind: KindReqBody, BodyChunk: &BodyChunk{ID: id, Data: payload}}, nil
	case frameKindReqBodyEnd:
		return Message{Kind: KindReqBodyEnd, BodyChunk: decodeBodyEndChunk(id, meta)}, nil
	case frameKindRespBody:
		return Message{Kind: KindRespBody, BodyChunk: &BodyChunk{ID: id, Data: payload}}, nil
	case frameKindRespBodyEnd:
		return Message{Kind: KindRespBodyEnd, BodyChunk: decodeBodyEndChunk(id, meta)}, nil
	case frameKindWSOpen:
		var open wsOpenMeta
		if err := decodeFrameMeta(meta, &open); err != nil {
			return Message{}, err
		}
		return Message{
			Kind: KindWSOpen,
			WSOpen: &WSOpen{
				ID:      id,
				Method:  open.Method,
				Path:    open.Path,
				RawPath: open.RawPath,
				Query:   open.Query,
				Headers: open.Headers,
			},
		}, nil
	case frameKindWSOpenAck:
		var ack wsOpenAckMeta
		if err := decodeFrameMeta(meta, &ack); err != nil {
			return Message{}, err
		}
		return Message{
			Kind: KindWSOpenAck,
			WSOpenAck: &WSOpenAck{
				ID:          id,
				OK:          ack.OK,
				Status:      ack.Status,
				Subprotocol: ack.Subprotocol,
				Error:       ack.Error,
			},
		}, nil
	case frameKindWSData:
		// WS data has no metadata. Do not retain an unused metadata prefix
		// via a small payload slice while the socket writer is queued.
		if len(meta) != 0 {
			payload = bytes.Clone(payload)
		}
		return Message{
			Kind: KindWSData,
			WSData: &WSData{
				ID:          id,
				MessageType: wsMsgType,
				Data:        payload,
			},
		}, nil
	case frameKindWSClose:
		var closeMsg wsCloseMeta
		if err := decodeFrameMeta(meta, &closeMsg); err != nil {
			return Message{}, err
		}
		return Message{
			Kind: KindWSClose,
			WSClose: &WSClose{
				ID:   id,
				Code: closeMsg.Code,
				Text: closeMsg.Text,
			},
		}, nil
	case frameKindPing:
		return Message{Kind: KindPing}, nil
	case frameKindPong:
		var pong pongMeta
		if err := decodeFrameMeta(meta, &pong); err != nil {
			return Message{}, err
		}
		return Message{Kind: KindPong, Stats: pong.Stats}, nil
	case frameKindWorkerCtrl:
		var ctrl workerControlMeta
		if err := decodeFrameMeta(meta, &ctrl); err != nil {
			return Message{}, err
		}
		return Message{Kind: KindWorkerCtrl, WorkerCtrl: &WorkerControl{Desired: ctrl.Desired}}, nil
	case frameKindError:
		var errMeta errorMeta
		if err := decodeFrameMeta(meta, &errMeta); err != nil {
			return Message{}, err
		}
		return Message{Kind: KindError, Error: errMeta.Error}, nil
	case frameKindClose:
		return Message{Kind: KindClose}, nil
	default:
		return Message{}, fmt.Errorf("unsupported binary frame kind: %d", frameKind)
	}
}

func decodeFrameMeta(meta []byte, dst any) error {
	if len(meta) == 0 {
		return nil
	}
	return json.Unmarshal(meta, dst)
}

// CloneHeaders returns a deep copy of an HTTP header map.
func CloneHeaders(h map[string][]string) map[string][]string {
	out := make(map[string][]string, len(h))
	for k, v := range h {
		c := make([]string, len(v))
		copy(c, v)
		out[k] = c
	}
	return out
}

// ShallowCloneHeaders copies the header map but reuses the existing value
// slices. Use it only when callers mutate keys, delete entries, or replace
// whole header values without appending to existing slices in-place.
func ShallowCloneHeaders(h map[string][]string) map[string][]string {
	if len(h) == 0 {
		return map[string][]string{}
	}
	out := make(map[string][]string, len(h))
	maps.Copy(out, h)
	return out
}
