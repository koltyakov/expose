package tunneltransport

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

var ErrWritePumpClosed = errors.New("transport write pump closed")
var ErrWritePumpBackpressure = errors.New("transport write pump backpressure")

const (
	defaultWriteControlEnqueueTimeout = 2 * time.Second
	defaultWriteDataEnqueueTimeout    = 500 * time.Millisecond
)

type writeRequest struct {
	msg           tunnelproto.Message
	frameKind     byte
	id            string
	wsMessageType int
	payload       []byte
	binary        bool
	done          *writeCompletion
}

type writeCompletion struct {
	ch      chan error
	request writeRequest // owned by the synchronous caller until completion
}

// complete delivers the write result to a waiting caller. Requests queued by
// WriteJSONAsync have no waiter and carry a nil completion.
func (r writeRequest) complete(err error) {
	if r.done == nil {
		return
	}
	r.done.ch <- err
}

type WritePump struct {
	writeFn     func(writeRequest) error
	closeFn     func()
	high        chan *writeRequest
	low         chan *writeRequest
	stop        chan struct{}
	done        chan struct{}
	closed      atomic.Bool
	stopOnce    sync.Once
	enqueueMu   sync.RWMutex
	highTimeout time.Duration
	lowTimeout  time.Duration
	// controlBurst counts consecutive control-lane writes. Only touched by
	// run(), so it needs no synchronisation.
	controlBurst int
}

var writeCompletionPool = sync.Pool{
	New: func() any {
		return &writeCompletion{ch: make(chan error, 1)}
	},
}

func NewWritePump(
	writeFn func(writeRequest) error,
	closeFn func(),
	highCap, lowCap int,
	highTimeout, lowTimeout time.Duration,
) *WritePump {
	if highCap <= 0 {
		highCap = 1
	}
	if lowCap <= 0 {
		lowCap = 1
	}
	if highTimeout <= 0 {
		highTimeout = defaultWriteControlEnqueueTimeout
	}
	if lowTimeout <= 0 {
		lowTimeout = defaultWriteDataEnqueueTimeout
	}
	p := &WritePump{
		writeFn:     writeFn,
		closeFn:     closeFn,
		high:        make(chan *writeRequest, highCap),
		low:         make(chan *writeRequest, lowCap),
		stop:        make(chan struct{}),
		done:        make(chan struct{}),
		highTimeout: highTimeout,
		lowTimeout:  lowTimeout,
	}
	go p.run()
	return p
}

func (p *WritePump) WriteJSON(msg tunnelproto.Message) error {
	return p.enqueue(writeRequest{
		msg:  msg,
		done: acquireWriteCompletion(),
	}, true)
}

// WriteJSONAsync queues msg on the control lane without waiting for the write
// to complete, and without blocking if the lane is full.
//
// It exists for callers that must never stall, notably the session read loop:
// WriteJSON blocks until the pump has drained ahead of the message and
// finished writing it (bounded only by the write deadline), so a single slow
// peer mid-way through a large frame would stop the read loop and with it
// every multiplexed request on that tunnel. Suitable only for self-contained
// control messages: unlike WriteJSON it gives no guarantee that pooled buffers
// referenced by msg are done being read.
func (p *WritePump) WriteJSONAsync(msg tunnelproto.Message) error {
	if p.closed.Load() {
		return ErrWritePumpClosed
	}

	p.enqueueMu.RLock()
	defer p.enqueueMu.RUnlock()
	if p.closed.Load() {
		return ErrWritePumpClosed
	}
	select {
	case <-p.stop:
		return ErrWritePumpClosed
	default:
	}

	select {
	case p.high <- &writeRequest{msg: msg}:
		return nil
	default:
		// Deliberately does not trigger backpressure teardown: a transiently
		// full control lane should cost one dropped control frame, not the
		// whole tunnel.
		return ErrWritePumpBackpressure
	}
}

// WriteJSONWait writes msg on the control lane, waiting as long as it takes
// for room. The other writers treat a lane that stays full as a dead peer and
// close the pump. This one is for messages that a stalled peer may simply
// receive later. Callers should send them one at a time to leave the lane to
// others.
func (p *WritePump) WriteJSONWait(msg tunnelproto.Message) error {
	if p.closed.Load() {
		return ErrWritePumpClosed
	}
	// Not pooled: a request that is queued while the pump stops may never be
	// completed, and then still refers to this.
	done := &writeCompletion{ch: make(chan error, 1)}
	select {
	case p.high <- &writeRequest{msg: msg, done: done}:
	case <-p.stop:
		return ErrWritePumpClosed
	}
	select {
	case err := <-done.ch:
		return err
	case <-p.done:
		return ErrWritePumpClosed
	}
}

func (p *WritePump) WriteBinaryFrame(frameKind byte, id string, wsMessageType int, payload []byte) error {
	return p.enqueue(writeRequest{
		frameKind:     frameKind,
		id:            id,
		wsMessageType: wsMessageType,
		payload:       payload,
		binary:        true,
		done:          acquireWriteCompletion(),
	}, false)
}

func (p *WritePump) Close() {
	p.closed.Store(true)
	p.signalStop()
	<-p.done
}

func (p *WritePump) enqueue(req writeRequest, high bool) error {
	if p.closed.Load() {
		releaseWriteCompletion(req.done)
		return ErrWritePumpClosed
	}
	p.enqueueMu.RLock()
	if p.closed.Load() {
		p.enqueueMu.RUnlock()
		releaseWriteCompletion(req.done)
		return ErrWritePumpClosed
	}
	select {
	case <-p.stop:
		p.enqueueMu.RUnlock()
		releaseWriteCompletion(req.done)
		return ErrWritePumpClosed
	default:
	}

	target := p.low
	req.done.request = req
	wait := p.lowTimeout
	if high {
		target = p.high
		wait = p.highTimeout
	}

	select {
	case target <- &req.done.request:
		p.enqueueMu.RUnlock()
		err := <-req.done.ch
		releaseWriteCompletion(req.done)
		return err
	default:
	}

	timer := timerpool.Acquire(wait)
	defer timerpool.Release(timer)

	select {
	case target <- &req.done.request:
		p.enqueueMu.RUnlock()
	case <-timer.C:
		p.enqueueMu.RUnlock()
		releaseWriteCompletion(req.done)
		p.triggerBackpressure()
		return ErrWritePumpBackpressure
	}
	err := <-req.done.ch
	releaseWriteCompletion(req.done)
	return err
}

func (p *WritePump) run() {
	defer close(p.done)

	for {
		req, ok := p.next()
		if !ok {
			p.failPending(ErrWritePumpClosed)
			return
		}
		err := p.write(*req)
		req.complete(err)
		if err != nil {
			p.closed.Store(true)
			p.signalStop()
			p.failPending(err)
			return
		}
		if p.closed.Load() {
			p.signalStop()
			p.failPending(ErrWritePumpClosed)
			return
		}
	}
}

// maxControlBurst is how many control messages may be written back-to-back
// before the data lane is given a turn. Control traffic is normally sparse,
// but a WebSocket-churn workload can keep the high lane permanently non-empty,
// and strict priority would then starve data frames indefinitely.
const maxControlBurst = 32

func (p *WritePump) next() (*writeRequest, bool) {
	if p.controlBurst < maxControlBurst {
		select {
		case req := <-p.high:
			p.controlBurst++
			return req, true
		default:
		}
	} else {
		// Control lane has had its burst; let one data frame through first.
		select {
		case req := <-p.low:
			p.controlBurst = 0
			return req, true
		default:
		}
		p.controlBurst = 0
	}

	select {
	case <-p.stop:
		return nil, false
	case req := <-p.high:
		p.controlBurst++
		return req, true
	case req := <-p.low:
		p.controlBurst = 0
		return req, true
	}
}

func (p *WritePump) write(req writeRequest) error {
	if p.writeFn == nil {
		return ErrWritePumpClosed
	}
	return p.writeFn(req)
}

func acquireWriteCompletion() *writeCompletion {
	comp := writeCompletionPool.Get().(*writeCompletion)
	select {
	case staleErr := <-comp.ch:
		_ = staleErr // Discard a previous completion before reusing the channel.
	default:
	}
	return comp
}

func releaseWriteCompletion(comp *writeCompletion) {
	if comp == nil {
		return
	}
	select {
	case staleErr := <-comp.ch:
		_ = staleErr // The caller has already handled the write result.
	default:
	}
	comp.request = writeRequest{}
	writeCompletionPool.Put(comp)
}

func (p *WritePump) signalStop() {
	p.stopOnce.Do(func() {
		p.enqueueMu.Lock()
		close(p.stop)
		p.enqueueMu.Unlock()
		if p.closeFn != nil {
			p.closeFn()
		}
	})
}

func (p *WritePump) triggerBackpressure() {
	p.closed.Store(true)
	p.signalStop()
}

func (p *WritePump) failPending(err error) {
	failQueue := func(ch <-chan *writeRequest) {
		for {
			select {
			case req := <-ch:
				req.complete(err)
			default:
				return
			}
		}
	}
	failQueue(p.high)
	failQueue(p.low)
}
