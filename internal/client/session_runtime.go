package client

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/koltyakov/expose/internal/bytebudget"
	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/tunnelproto"
	"github.com/koltyakov/expose/internal/tunneltransport"
)

const streamedReqBodyDispatchWait = 100 * time.Millisecond

// tunnelSilentPingIntervals is how many ping intervals may pass without any
// inbound message before the session is declared dead. The server answers
// pings asynchronously and may drop a pong under backpressure, so a single
// missing pong is tolerated.
const tunnelSilentPingIntervals = 3

// errTunnelUnresponsive reports a tunnel that accepts writes but delivers
// nothing back, such as a path that died without FIN or RST.
var errTunnelUnresponsive = errors.New("tunnel unresponsive: no message from server")

type streamedRequestState struct {
	ch     chan []byte
	mu     sync.Mutex
	closed bool
}

func newStreamedRequestState(bufSize int) *streamedRequestState {
	return &streamedRequestState{ch: make(chan []byte, bufSize)}
}

func (s *streamedRequestState) send(data []byte, wait time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}

	if wait <= 0 {
		select {
		case s.ch <- data:
			return true
		default:
			return false
		}
	}

	select {
	case s.ch <- data:
		return true
	default:
	}

	timer := timerpool.Acquire(wait)
	defer timerpool.Release(timer)

	select {
	case s.ch <- data:
		return true
	case <-timer.C:
		return false
	}
}

func (s *streamedRequestState) close() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return false
	}
	s.closed = true
	close(s.ch)
	return true
}

type clientSessionRuntime struct {
	client    *Client
	localBase *url.URL
	transport tunneltransport.Transport
	writer    *tunneltransport.WritePump
	kind      string

	ctx    context.Context
	cancel context.CancelFunc

	closeOnce sync.Once

	requestWG  sync.WaitGroup
	requestSem chan struct{}
	requestMu  sync.Mutex
	reqCancel  map[string]context.CancelFunc
	abandoned  map[string]struct{} // see abandonRequest

	pingSentMu sync.Mutex
	pingSentAt time.Time
	// lastRecvAt is the unix-nano time of the last inbound message.
	lastRecvAt atomic.Int64

	msgCh        chan tunnelproto.Message
	readErr      chan error
	keepaliveErr chan error

	wsMu             sync.RWMutex
	wsConns          map[string]*localWebSocket
	wsClosed         bool
	queuedWebSockets bytebudget.Counter

	streamedMu       sync.Mutex
	streamedReqState map[string]*streamedRequestState

	responses   streamflow.Sender // paces what this client sends
	requestAcks streamflow.Acks   // lets the server pace uploads
}

func newClientSessionRuntimeFromConn(c *Client, parentCtx context.Context, localBase *url.URL, conn sessionTransportConn) (*clientSessionRuntime, error) {
	return newClientSessionRuntime(c, parentCtx, parentCtx, localBase, conn)
}

// newClientSessionRuntime bounds the initial ping by readyCtx and runs the
// session on parentCtx.
func newClientSessionRuntime(c *Client, parentCtx, readyCtx context.Context, localBase *url.URL, conn sessionTransportConn) (*clientSessionRuntime, error) {
	sessionCtx, cancel := context.WithCancel(parentCtx)
	rt := &clientSessionRuntime{
		client:           c,
		localBase:        localBase,
		transport:        conn.transport,
		writer:           conn.writer,
		kind:             conn.name,
		ctx:              sessionCtx,
		cancel:           cancel,
		requestSem:       make(chan struct{}, maxConcurrentForwardsFor(c.cfg)),
		reqCancel:        make(map[string]context.CancelFunc),
		msgCh:            make(chan tunnelproto.Message, wsMessageBufferSize),
		readErr:          make(chan error, 1),
		keepaliveErr:     make(chan error, 1),
		wsConns:          make(map[string]*localWebSocket),
		streamedReqState: make(map[string]*streamedRequestState),
	}
	rt.transport.SetReadLimit(clientWSReadLimit)
	rt.lastRecvAt.Store(time.Now().UnixNano())

	go func() {
		<-rt.ctx.Done()
		_ = rt.transport.Close()
	}()

	if err := sendBeforeReady(readyCtx, func() { _ = rt.transport.Close() }, rt.sendInitialPing); err != nil {
		rt.close()
		return nil, err
	}
	rt.startKeepaliveLoop()
	rt.startReadLoop()
	return rt, nil
}

func (rt *clientSessionRuntime) transportKind() string {
	if rt == nil {
		return ""
	}
	return rt.kind
}

func (rt *clientSessionRuntime) close() {
	rt.closeOnce.Do(func() {
		rt.cancel()
		if rt.transport != nil {
			_ = rt.transport.Close()
		}
		if rt.writer != nil {
			rt.writer.Close()
		}

		rt.closeWSConns()

		rt.streamedMu.Lock()
		states := make([]*streamedRequestState, 0, len(rt.streamedReqState))
		for id, state := range rt.streamedReqState {
			delete(rt.streamedReqState, id)
			states = append(states, state)
		}
		rt.streamedMu.Unlock()
		for _, state := range states {
			state.close()
		}

		rt.requestMu.Lock()
		cancels := make([]context.CancelFunc, 0, len(rt.reqCancel))
		for id, cancel := range rt.reqCancel {
			delete(rt.reqCancel, id)
			cancels = append(cancels, cancel)
		}
		rt.requestMu.Unlock()
		for _, cancel := range cancels {
			cancel()
		}

		rt.requestWG.Wait()
	})
}

func (rt *clientSessionRuntime) run() error {
	for {
		select {
		case <-rt.ctx.Done():
			return rt.ctx.Err()
		case err := <-rt.keepaliveErr:
			if rt.ctx.Err() != nil {
				return rt.ctx.Err()
			}
			return err
		case err := <-rt.readErr:
			if rt.ctx.Err() != nil {
				return rt.ctx.Err()
			}
			return err
		case msg := <-rt.msgCh:
			if err := rt.handleMessage(msg); err != nil {
				return err
			}
		}
	}
}

func (rt *clientSessionRuntime) handleMessage(msg tunnelproto.Message) error {
	switch msg.Kind {
	case tunnelproto.KindRequest:
		rt.handleRequest(msg.Request)
	case tunnelproto.KindReqBody:
		return rt.handleReqBody(msg.BodyChunk)
	case tunnelproto.KindReqBodyEnd:
		rt.handleReqBodyEnd(msg.BodyChunk)
	case tunnelproto.KindReqCancel:
		rt.handleRequestCancel(msg.ReqCancel)
	case tunnelproto.KindRespAck:
		if msg.RespAck != nil {
			rt.responses.Resize(msg.RespAck.Window)
			rt.responses.Acknowledge(msg.RespAck.ID, msg.RespAck.Chunks)
		}
	case tunnelproto.KindWSOpen:
		open := msg.WSOpen
		rt.requestWG.Go(func() { rt.handleWSOpen(open) })
	case tunnelproto.KindWSData:
		rt.handleWSData(msg.WSData)
	case tunnelproto.KindWSClose:
		rt.handleWSClose(msg.WSClose)
	case tunnelproto.KindPong, tunnelproto.KindPing:
		return rt.handlePingPong(msg)
	case tunnelproto.KindClose:
		return errors.New("server closed tunnel")
	}
	return nil
}

func (rt *clientSessionRuntime) sendInitialPing() error {
	rt.pingSentMu.Lock()
	rt.pingSentAt = time.Now()
	rt.pingSentMu.Unlock()
	return rt.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindPing})
}

func (rt *clientSessionRuntime) startKeepaliveLoop() {
	if rt.client.cfg.PingInterval <= 0 {
		return
	}
	go func() {
		interval := rt.client.cfg.PingInterval
		silentLimit := tunnelSilentPingIntervals * interval
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		fail := func(err error) {
			select {
			case rt.keepaliveErr <- err:
			default:
			}
		}
		for {
			select {
			case <-rt.ctx.Done():
				return
			case now := <-ticker.C:
				if silent := now.Sub(time.Unix(0, rt.lastRecvAt.Load())); silent > silentLimit {
					fail(fmt.Errorf("%w for %s", errTunnelUnresponsive, silent.Round(time.Second)))
					return
				}
				rt.pingSentMu.Lock()
				rt.pingSentAt = now
				rt.pingSentMu.Unlock()
				if err := rt.writeJSON(tunnelproto.Message{Kind: tunnelproto.KindPing}); err != nil {
					fail(err)
					return
				}
			}
		}
	}()
}

func (rt *clientSessionRuntime) startReadLoop() {
	go func() {
		for {
			var msg tunnelproto.Message
			if err := rt.transport.ReadMessage(&msg); err != nil {
				select {
				case rt.readErr <- err:
				default:
				}
				return
			}
			rt.lastRecvAt.Store(time.Now().UnixNano())
			select {
			case rt.msgCh <- msg:
			case <-rt.ctx.Done():
				return
			}
		}
	}()
}

func (rt *clientSessionRuntime) writeJSON(msg tunnelproto.Message) error {
	if rt.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return rt.writer.WriteJSON(msg)
}

// writeJSONAsync is only for self-contained control messages. Shared message
// dispatch must not wait behind a blocked tunnel writer or queue pooled bytes.
func (rt *clientSessionRuntime) writeJSONAsync(msg tunnelproto.Message) error {
	if rt.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return rt.writer.WriteJSONAsync(msg)
}

func (rt *clientSessionRuntime) writeBinary(frameKind byte, id string, wsMessageType int, payload []byte) error {
	if rt.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return rt.writer.WriteBinaryFrame(frameKind, id, wsMessageType, payload)
}

func (rt *clientSessionRuntime) handleRequest(req *tunnelproto.HTTPRequest) {
	if req == nil {
		return
	}

	reqCopy := *req
	var body *requestBody
	if reqCopy.Streamed {
		body = rt.openStreamedRequest(reqCopy.ID, reqCopy.FlowControl)
	}
	reqCtx, cancel := requestContext(rt.ctx, &reqCopy)
	rt.storeRequestCancel(reqCopy.ID, cancel)
	flow := rt.responses.Open(reqCopy.ID, reqCopy.ResponseWindow)
	admitted := false
	select {
	case rt.requestSem <- struct{}{}:
		admitted = true
	default:
	}
	rt.requestWG.Add(1)

	go func(forwardReq tunnelproto.HTTPRequest, streamedBody *requestBody, hasSlot bool) {
		defer rt.requestWG.Done()
		defer rt.deleteRequestCancel(forwardReq.ID)
		defer rt.reportAbandoned(forwardReq.ID)
		defer rt.closeAndRemoveStreamedRequest(forwardReq.ID)
		defer flow.Finish()
		defer cancel()

		if !hasSlot {
			waitCtx, stopWait := requestQueueContext(reqCtx, &forwardReq)
			defer stopWait()
			select {
			case rt.requestSem <- struct{}{}:
				stopWait()
			case <-waitCtx.Done():
				return
			}
		}
		defer func() { <-rt.requestSem }()

		rt.client.forwardAndSend(reqCtx, rt.localBase, &forwardReq, streamedBody, rt.writeJSON, func(id string, payload []byte) error {
			if err := flow.Reserve(reqCtx, tunnelproto.BodyChunkCapacity(len(payload))); err != nil {
				return err
			}
			return rt.writeBinary(tunnelproto.BinaryFrameRespBody, id, 0, payload)
		})
	}(reqCopy, body, admitted)
}

func (rt *clientSessionRuntime) handleReqBody(chunk *tunnelproto.BodyChunk) error {
	if chunk == nil {
		return nil
	}

	state, ok := rt.getStreamedRequestState(chunk.ID)
	if !ok {
		tunnelproto.ReleaseBodyChunk(chunk.Data)
		return nil
	}

	data, err := chunk.Payload()
	if err != nil {
		tunnelproto.ReleaseBodyChunk(chunk.Data)
		rt.abandonRequest(chunk.ID)
		return nil
	}

	if ok := state.send(data, streamedReqBodyDispatchWait); ok {
		return nil
	}

	tunnelproto.ReleaseBodyChunk(data)
	rt.abandonRequest(chunk.ID)
	if rt.client.log != nil {
		rt.client.log.Warn("dropping stalled streamed request body", "request_id", chunk.ID)
	}
	return nil
}

func (rt *clientSessionRuntime) handleReqBodyEnd(chunk *tunnelproto.BodyChunk) {
	if chunk == nil {
		return
	}
	if strings.TrimSpace(chunk.Error) != "" {
		rt.cancelRequest(chunk.ID)
		return
	}
	rt.closeAndRemoveStreamedRequest(chunk.ID)
}

// openStreamedRequest queues the body chunks of a request until the local
// application takes them. A paced body never overfills its queue. The body of
// an older server may, which then costs the request, see handleReqBody.
func (rt *clientSessionRuntime) openStreamedRequest(id string, paced bool) *requestBody {
	if strings.TrimSpace(id) == "" {
		return nil
	}

	size, body := streamingReqBodyBufSize, &requestBody{}
	if paced {
		size, body.report = pacedReqBodyBufSize, rt.requestAcker(id)
	}
	state := newStreamedRequestState(size)
	body.chunks = state.ch

	rt.streamedMu.Lock()
	if prev, exists := rt.streamedReqState[id]; exists {
		delete(rt.streamedReqState, id)
		prev.close()
	}
	rt.streamedReqState[id] = state
	rt.streamedMu.Unlock()
	return body
}

// requestAcker acknowledges the chunks of one paced request body.
func (rt *clientSessionRuntime) requestAcker(id string) *uploadReporter {
	return newUploadReporter(true, func(chunks int) {
		rt.requestAcks.Add(id, chunks, 0, rt.sendRequestAck)
	})
}

func (rt *clientSessionRuntime) sendRequestAck(id string, chunks int, _ int64) error {
	if rt.writer == nil {
		return tunneltransport.ErrWritePumpClosed
	}
	return rt.writer.WriteJSONWait(tunnelproto.Message{Kind: tunnelproto.KindReqAck, ReqAck: &tunnelproto.RequestAck{ID: id, Chunks: chunks}})
}

func (rt *clientSessionRuntime) getStreamedRequestState(id string) (*streamedRequestState, bool) {
	rt.streamedMu.Lock()
	state, ok := rt.streamedReqState[id]
	rt.streamedMu.Unlock()
	return state, ok
}

func (rt *clientSessionRuntime) closeAndRemoveStreamedRequest(id string) {
	if strings.TrimSpace(id) == "" {
		return
	}
	rt.streamedMu.Lock()
	state, ok := rt.streamedReqState[id]
	if ok {
		delete(rt.streamedReqState, id)
	}
	rt.streamedMu.Unlock()
	if ok {
		state.close()
	}
}

func (rt *clientSessionRuntime) handleRequestCancel(cancelMsg *tunnelproto.RequestCancel) {
	if cancelMsg == nil {
		return
	}
	rt.cancelRequest(cancelMsg.ID)
	rt.responses.Cancel(cancelMsg.ID)
}

func (rt *clientSessionRuntime) storeRequestCancel(id string, cancel context.CancelFunc) {
	id = strings.TrimSpace(id)
	if id == "" || cancel == nil {
		return
	}

	rt.requestMu.Lock()
	if prev, exists := rt.reqCancel[id]; exists {
		delete(rt.reqCancel, id)
		prev()
	}
	rt.reqCancel[id] = cancel
	rt.requestMu.Unlock()
}

func (rt *clientSessionRuntime) deleteRequestCancel(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}

	rt.requestMu.Lock()
	delete(rt.reqCancel, id)
	delete(rt.abandoned, id)
	rt.requestMu.Unlock()
}

// abandonRequest cancels a request that the server still waits for. Its
// forwarding goroutine tells the server, whatever it was doing.
func (rt *clientSessionRuntime) abandonRequest(id string) {
	id = strings.TrimSpace(id)
	rt.requestMu.Lock()
	if _, running := rt.reqCancel[id]; running {
		if rt.abandoned == nil {
			rt.abandoned = make(map[string]struct{})
		}
		rt.abandoned[id] = struct{}{}
	}
	rt.requestMu.Unlock()
	rt.cancelRequest(id)
}

// reportAbandoned ends an abandoned request on the server, which would
// otherwise keep the visitor waiting until its timeout. The server ignores
// this if the response has already ended.
func (rt *clientSessionRuntime) reportAbandoned(id string) {
	rt.requestMu.Lock()
	_, abandoned := rt.abandoned[strings.TrimSpace(id)]
	rt.requestMu.Unlock()
	if !abandoned || rt.writer == nil {
		return
	}
	_ = rt.writer.WriteJSONWait(tunnelproto.Message{
		Kind:      tunnelproto.KindRespBodyEnd,
		BodyChunk: &tunnelproto.BodyChunk{ID: id, Error: "request cancelled by client"},
	})
}

func (rt *clientSessionRuntime) cancelRequest(id string) {
	id = strings.TrimSpace(id)
	if id == "" {
		return
	}

	rt.requestMu.Lock()
	cancel, ok := rt.reqCancel[id]
	if ok {
		delete(rt.reqCancel, id)
	}
	rt.requestMu.Unlock()

	if ok {
		cancel()
	}
}

// Request lifetime follows cancellation. TimeoutMs bounds queue waits and the
// wait for response headers. How long a response may stay quiet or last is up
// to the server, which cancels the request.
func requestContext(parent context.Context, _ *tunnelproto.HTTPRequest) (context.Context, context.CancelFunc) {
	return context.WithCancel(parent)
}

func requestQueueContext(parent context.Context, req *tunnelproto.HTTPRequest) (context.Context, context.CancelFunc) {
	if req != nil && req.TimeoutMs > 0 {
		return context.WithTimeout(parent, time.Duration(req.TimeoutMs)*time.Millisecond)
	}
	return context.WithCancel(parent)
}

func (rt *clientSessionRuntime) handlePingPong(msg tunnelproto.Message) error {
	if msg.Kind == tunnelproto.KindPing {
		if err := rt.writeJSONAsync(tunnelproto.Message{Kind: tunnelproto.KindPong}); err != nil && !errors.Is(err, tunneltransport.ErrWritePumpBackpressure) && rt.ctx.Err() == nil {
			return err
		}
	}

	if msg.Kind == tunnelproto.KindPong {
		rt.pingSentMu.Lock()
		sentAt := rt.pingSentAt
		rt.pingSentMu.Unlock()
		if !sentAt.IsZero() {
			rtt := time.Since(sentAt)
			if rt.client.display != nil {
				rt.client.display.ShowLatency(rtt)
			} else if rt.client.log != nil {
				rt.client.log.Info("latency", "duration", rtt.String())
			}
		}
		if msg.Stats != nil {
			if rt.client.display != nil {
				rt.client.display.ShowWAFStats(msg.Stats.WAFBlocked)
			} else if rt.client.log != nil {
				rt.client.log.Info("waf stats", "blocked", msg.Stats.WAFBlocked)
			}
		}
	}

	return nil
}
