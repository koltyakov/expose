package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/netutil"
	"github.com/koltyakov/expose/internal/streamflow"
	"github.com/koltyakov/expose/internal/timerpool"
	"github.com/koltyakov/expose/internal/traffic"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

var (
	bufferPool = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
	responseFirstChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, streamingThreshold+1)
			return &b
		},
	}
	responseSmallChunkPool = sync.Pool{New: func() any {
		b := make([]byte, 4<<10)
		return &b
	}}
	responseMediumChunkPool = sync.Pool{New: func() any {
		b := make([]byte, 32<<10)
		return &b
	}}
	responseStreamChunkPool = sync.Pool{
		New: func() any {
			b := make([]byte, streamingChunkSize)
			return &b
		},
	}
)

func joinForwardTarget(base *url.URL, path, rawPath, rawQuery string) url.URL {
	target := *base
	target.Path, target.RawPath = netutil.ForwardPath(base, &url.URL{Path: path, RawPath: rawPath}, "")
	target.RawQuery = rawQuery
	return target
}

// newForwardRequest builds the upstream request from an already-built URL.
// Formatting target and having http.NewRequest parse it back cost a string
// build and a full URL parse on every forwarded request.
func newForwardRequest(ctx context.Context, method string, target url.URL, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, "/", body)
	if err != nil {
		return nil, err
	}
	req.URL = &target
	req.Host = target.Host
	return req, nil
}

func (c *Client) forwardLocal(ctx context.Context, base *url.URL, req *tunnelproto.HTTPRequest) *tunnelproto.HTTPResponse {
	// This buffered helper does not use forwardAndSend's activity timer. Keep
	// its lifetime bounded now that the shared transport has no fixed header cap.
	ctx, cancel := context.WithTimeout(ctx, c.upstreamIdleTimeout(req))
	defer cancel()
	target := joinForwardTarget(base, req.Path, req.RawPath, req.Query)

	body, err := req.Payload()
	if err != nil {
		return &tunnelproto.HTTPResponse{ID: req.ID, Status: http.StatusBadGateway}
	}
	localReq, err := newForwardRequest(ctx, req.Method, target, newTrafficCountingReader(bytes.NewReader(body), func(n int) {
		c.recordTraffic(traffic.DirectionInbound, int64(n))
	}))
	if err != nil {
		return &tunnelproto.HTTPResponse{ID: req.ID, Status: http.StatusBadGateway}
	}
	headers := tunnelproto.ShallowCloneHeaders(req.Headers)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(headers)
	forwardedHost := strings.TrimSpace(firstHeaderValueCI(headers, "Host"))
	localReq.Header = headers
	localReq.Header.Del("Host")
	setForwardedContentLength(localReq, headers, int64(len(body)))
	if forwardedHost != "" {
		localReq.Host = forwardedHost
	} else {
		localReq.Host = base.Host
	}

	resp, err := c.fwdClient.Do(localReq)
	if err != nil {
		return &tunnelproto.HTTPResponse{
			ID:      req.ID,
			Status:  http.StatusBadGateway,
			Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:    []byte("local upstream unavailable"),
		}
	}
	defer func() { _ = resp.Body.Close() }()
	respHeaders := tunnelproto.ShallowCloneHeaders(resp.Header)
	if resp.StatusCode == http.StatusSwitchingProtocols {
		netutil.RemoveHopByHopHeadersPreserveUpgrade(respHeaders)
		return &tunnelproto.HTTPResponse{
			ID:      req.ID,
			Status:  resp.StatusCode,
			Headers: respHeaders,
		}
	}
	buf := bufferPool.Get().(*bytes.Buffer)
	buf.Reset()
	_, err = buf.ReadFrom(io.LimitReader(newTrafficCountingReader(resp.Body, func(n int) {
		c.recordTraffic(traffic.DirectionOutbound, int64(n))
	}), localForwardResponseMaxB64+1))
	if err != nil {
		bufferPool.Put(buf)
		return &tunnelproto.HTTPResponse{
			ID:      req.ID,
			Status:  http.StatusBadGateway,
			Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:    []byte("failed to read local upstream response"),
		}
	}
	if buf.Len() > localForwardResponseMaxB64 {
		bufferPool.Put(buf)
		return &tunnelproto.HTTPResponse{
			ID:      req.ID,
			Status:  http.StatusBadGateway,
			Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
			Body:    []byte("local upstream response too large"),
		}
	}
	// Take ownership of the buffer contents without copying. The buffer is
	// not returned to the pool when the response body is used — this trades a
	// small pool miss for avoiding a full body copy (up to 10MB).
	bodyBytes := buf.Bytes()
	netutil.RemoveHopByHopHeadersPreserveUpgrade(respHeaders)
	return &tunnelproto.HTTPResponse{
		ID:      req.ID,
		Status:  resp.StatusCode,
		Headers: respHeaders,
		Body:    bodyBytes,
	}
}

// requestBody is a streamed request body that arrives in chunks.
type requestBody struct {
	chunks <-chan []byte
	report *uploadReporter // nil if the server does not want to know
}

// release recycles a chunk received from chunks.
func (b *requestBody) release(chunk []byte) {
	size := len(chunk)
	tunnelproto.ReleaseBodyChunk(chunk)
	b.report.consumed(size)
}

// uploadReportInterval is how often the server hears that a slow application
// still takes an upload. It must stay well below any useful request timeout.
const uploadReportInterval = 500 * time.Millisecond

// uploadPieceSize is how much of a chunk the application has to take to count as
// progress.
const uploadPieceSize = 32 << 10

// uploadReporter tells the server how far the local application has taken one
// streamed request body. The server paces uploads on a shared tunnel by it, and
// restarts its timeouts. It is not safe for concurrent use, and nil reports
// nothing.
type uploadReporter struct {
	send  func(chunks int) // acknowledges the oldest chunks; must not block
	paced bool             // the server waits for acknowledgements

	chunks int   // consumed since the last report
	charge int64 // what the server counts for them
	last   time.Time
}

func newUploadReporter(paced bool, send func(chunks int)) *uploadReporter {
	return &uploadReporter{send: send, paced: paced, last: time.Now()}
}

// progress notes that the application took a piece of the current chunk.
func (u *uploadReporter) progress() {
	if u != nil && time.Since(u.last) >= uploadReportInterval {
		u.flush()
	}
}

// consumed notes that a chunk has left the queue, whether the application got it
// or not. Chunks are counted in order.
func (u *uploadReporter) consumed(size int) {
	if u == nil || size == 0 { // the server never counts empty chunks
		return
	}
	u.chunks++
	u.charge += tunnelproto.RequestChunkCharge(size)
	if u.paced && u.charge >= streamflow.AckBytes {
		u.flush()
		return
	}
	u.progress()
}

func (u *uploadReporter) flush() {
	u.send(u.chunks)
	u.chunks, u.charge, u.last = 0, 0, time.Now()
}

// forwardAndSend handles a tunnelled HTTP request, optionally with a streamed
// request body, forwards it to the local upstream, and sends
// the response back through writeMsg. Large response bodies (exceeding
// streamingThreshold) are streamed as multiple messages instead of being
// buffered entirely in memory.
func (c *Client) forwardAndSend(
	ctx context.Context,
	base *url.URL,
	req *tunnelproto.HTTPRequest,
	streamedBody *requestBody,
	writeMsg func(tunnelproto.Message) error,
	writeRespBodyChunk func(id string, payload []byte) error,
) {
	started := time.Now()
	target := joinForwardTarget(base, req.Path, req.RawPath, req.Query)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	activity := newRequestActivity(c.upstreamIdleTimeout(req), cancel)
	defer activity.stop()

	// Build request body reader.
	var body io.Reader
	var pipeReader *io.PipeReader
	contentLength := int64(-1)
	if streamedBody != nil {
		pr, pw := io.Pipe()
		pipeReader = pr
		go func() {
			defer func() { _ = pw.Close() }()
			defer func() {
				// The application wants no more. Keep taking chunks, so the
				// visitor can finish sending and read the response.
				for chunk := range streamedBody.chunks {
					streamedBody.release(chunk)
				}
			}()
			for {
				select {
				case chunk, ok := <-streamedBody.chunks:
					if !ok {
						return
					}
					data := chunk
					for len(data) > 0 {
						// A write returns only when the application took all of it.
						written, err := pw.Write(data[:min(len(data), uploadPieceSize)])
						if written > 0 {
							c.recordTraffic(traffic.DirectionInbound, int64(written))
							activity.touch()
							streamedBody.report.progress()
							data = data[written:]
						}
						if err != nil {
							streamedBody.release(chunk)
							return
						}
					}
					// The pipe reader has copied every byte once Write returns,
					// so the chunk's pooled buffer can be recycled.
					streamedBody.release(chunk)
				case <-ctx.Done():
					pw.CloseWithError(ctx.Err())
					return
				}
			}
		}()
		body = pr
	} else {
		data, err := req.Payload()
		if err != nil {
			_ = writeMsg(tunnelproto.Message{
				Kind:     tunnelproto.KindResponse,
				Response: &tunnelproto.HTTPResponse{ID: req.ID, Status: http.StatusBadGateway},
			})
			c.logForwardResult(req, http.StatusBadGateway, started)
			return
		}
		body = newTrafficCountingReader(bytes.NewReader(data), func(n int) {
			c.recordTraffic(traffic.DirectionInbound, int64(n))
			activity.touch()
		})
		contentLength = int64(len(data))
	}
	if pipeReader != nil {
		// Ensure the body pump goroutine unblocks if forwarding fails before the
		// local upstream reads the streamed request body.
		defer func() { _ = pipeReader.Close() }()
	}

	localReq, err := newForwardRequest(ctx, req.Method, target, body)
	if err != nil {
		_ = writeMsg(tunnelproto.Message{
			Kind:     tunnelproto.KindResponse,
			Response: &tunnelproto.HTTPResponse{ID: req.ID, Status: http.StatusBadGateway},
		})
		c.logForwardResult(req, http.StatusBadGateway, started)
		return
	}

	headers := tunnelproto.ShallowCloneHeaders(req.Headers)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(headers)
	forwardedHost := strings.TrimSpace(firstHeaderValueCI(headers, "Host"))
	localReq.Header = headers
	localReq.Header.Del("Host")
	setForwardedContentLength(localReq, headers, contentLength)
	if forwardedHost != "" {
		localReq.Host = forwardedHost
	} else {
		localReq.Host = base.Host
	}

	resp, err := c.fwdClient.Do(localReq)
	activity.stop()
	if err != nil {
		status, message := http.StatusBadGateway, "local upstream unavailable"
		switch {
		case activity.timedOut():
			status, message = http.StatusGatewayTimeout, "local upstream timed out"
		case ctx.Err() != nil:
			// The public request was cancelled (visitor gone or session
			// closing). Nobody reads a reply; record it as client-closed.
			c.logForwardResult(req, statusClientClosedRequest, started)
			return
		}
		_ = writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindResponse,
			Response: &tunnelproto.HTTPResponse{
				ID:      req.ID,
				Status:  status,
				Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
				Body:    []byte(message),
			},
		})
		c.logForwardResult(req, status, started)
		return
	}
	defer func() { _ = resp.Body.Close() }()

	respHeaders := tunnelproto.ShallowCloneHeaders(resp.Header)
	netutil.RemoveHopByHopHeadersPreserveUpgrade(respHeaders)

	if resp.StatusCode == http.StatusSwitchingProtocols {
		_ = writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindResponse,
			Response: &tunnelproto.HTTPResponse{
				ID:      req.ID,
				Status:  resp.StatusCode,
				Headers: respHeaders,
			},
		})
		return
	}

	// Send bodies that complete promptly inline with their headers. Anything
	// still arriving after inlineResponseWindow, or larger than
	// streamingThreshold, is streamed as it arrives, so slow producers such as
	// server-sent events and long polls are not held back.
	if resp.Body == http.NoBody || req.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		_ = writeMsg(tunnelproto.Message{Kind: tunnelproto.KindResponse, Response: &tunnelproto.HTTPResponse{
			ID: req.ID, Status: resp.StatusCode, Headers: respHeaders,
		}})
		c.logForwardResult(req, resp.StatusCode, started)
		return
	}
	events := isEventStream(resp)
	pump := startResponseBodyPump(resp.Body, resp.ContentLength, events, func(n int) {
		c.recordTraffic(traffic.DirectionOutbound, int64(n))
	})
	defer pump.close()

	var (
		head     bodyRead // the first read owns the buffer that small bodies accumulate in
		buffered []byte
		overflow bodyRead
		complete bool
		readErr  error
	)
	defer func() { head.release() }()
	if resp.ContentLength <= streamingThreshold && !events {
		window := timerpool.Acquire(inlineResponseWindow)
		defer timerpool.Release(window)
	collect:
		for len(buffered) <= streamingThreshold {
			select {
			case read := <-pump.reads:
				switch {
				case read.n == 0:
				case head.ref == nil:
					head, buffered = read, read.data()
				case len(buffered)+read.n <= cap(buffered):
					buffered = append(buffered, read.data()...)
					read.release()
				default:
					overflow = read
				}
				if read.err != nil {
					if errors.Is(read.err, io.EOF) {
						complete = true
					} else {
						readErr = read.err
					}
					break collect
				}
				if overflow.ref != nil {
					break collect
				}
			case <-window.C:
				break collect
			}
		}
	}
	defer func() { overflow.release() }()

	if readErr != nil {
		_ = writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindResponse,
			Response: &tunnelproto.HTTPResponse{
				ID:      req.ID,
				Status:  http.StatusBadGateway,
				Headers: map[string][]string{"Content-Type": {"text/plain; charset=utf-8"}},
				Body:    []byte("failed to read local upstream response"),
			},
		})
		c.logForwardResult(req, http.StatusBadGateway, started)
		return
	}

	if complete && overflow.ref == nil && len(buffered) <= streamingThreshold {
		// Passing the pooled buffer without a copy is safe: writeMsg blocks
		// until the message has been fully written (or failed).
		_ = writeMsg(tunnelproto.Message{
			Kind: tunnelproto.KindResponse,
			Response: &tunnelproto.HTTPResponse{
				ID:      req.ID,
				Status:  resp.StatusCode,
				Headers: respHeaders,
				Body:    buffered,
			},
		})
		c.logForwardResult(req, resp.StatusCode, started)
		return
	}

	if err := writeMsg(tunnelproto.Message{
		Kind: tunnelproto.KindResponse,
		Response: &tunnelproto.HTTPResponse{
			ID:       req.ID,
			Status:   resp.StatusCode,
			Headers:  respHeaders,
			Streamed: true,

			FlowControl: req.ResponseWindow > 0,
		},
	}); err != nil {
		c.logForwardResult(req, resp.StatusCode, started)
		return
	}

	sendChunk := func(data []byte) error {
		if len(data) == 0 {
			return nil
		}
		if writeRespBodyChunk != nil {
			return writeRespBodyChunk(req.ID, data)
		}
		return writeMsg(tunnelproto.Message{
			Kind:      tunnelproto.KindRespBody,
			BodyChunk: &tunnelproto.BodyChunk{ID: req.ID, Data: append([]byte(nil), data...)},
		})
	}
	if err := sendChunk(buffered); err != nil {
		c.logForwardResult(req, resp.StatusCode, started)
		return
	}
	// Both writers finish consuming the bytes before returning. Clear the
	// deferred owner so long streams do not retain this probe.
	head.release()
	head = bodyRead{}
	if err := sendChunk(overflow.data()); err != nil {
		c.logForwardResult(req, resp.StatusCode, started)
		return
	}
	overflow.release()
	overflow = bodyRead{}

	for !complete {
		read := <-pump.reads
		err := sendChunk(read.data())
		read.release()
		if err != nil {
			c.logForwardResult(req, resp.StatusCode, started)
			return
		}
		if read.err == nil {
			continue
		}
		if !errors.Is(read.err, io.EOF) {
			// Tell the server the stream failed so it aborts the public
			// request, which may otherwise wait for more without a limit.
			_ = writeMsg(tunnelproto.Message{
				Kind:      tunnelproto.KindRespBodyEnd,
				BodyChunk: &tunnelproto.BodyChunk{ID: req.ID, Error: "local upstream read failed"},
			})
			c.logForwardResult(req, http.StatusBadGateway, started)
			return
		}
		complete = true
	}

	// Signal end of response buffered.
	_ = writeMsg(tunnelproto.Message{
		Kind:      tunnelproto.KindRespBodyEnd,
		BodyChunk: &tunnelproto.BodyChunk{ID: req.ID},
	})
	c.logForwardResult(req, resp.StatusCode, started)
}

func isEventStream(resp *http.Response) bool {
	contentType, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return strings.EqualFold(strings.TrimSpace(contentType), "text/event-stream")
}

// bodyRead is one read from a local response body. Its pooled buffer belongs
// to whoever holds the bodyRead, which returns it with release.
type bodyRead struct {
	ref  *[]byte
	pool *sync.Pool
	n    int
	err  error
}

func (r bodyRead) data() []byte {
	if r.ref == nil {
		return nil
	}
	return (*r.ref)[:r.n]
}

func (r bodyRead) release() {
	if r.ref != nil {
		r.pool.Put(r.ref)
	}
}

// responseBodyPump reads a local response body in the background, so the
// forwarder can choose inline or streamed delivery without blocking on a slow
// producer. The first read uses a buffer that can hold a whole inline body.
type responseBodyPump struct {
	reads chan bodyRead
	stop  chan struct{}
}

func startResponseBodyPump(body io.Reader, length int64, events bool, onRead func(int)) *responseBodyPump {
	p := &responseBodyPump{reads: make(chan bodyRead), stop: make(chan struct{})}
	go p.run(body, length, events, onRead)
	return p
}

func (p *responseBodyPump) run(body io.Reader, length int64, events bool, onRead func(int)) {
	pool, size := &responseFirstChunkPool, streamingThreshold+1
	switch {
	case events || (length > 0 && length <= 4<<10):
		pool, size = &responseSmallChunkPool, 4<<10
	case length > 0 && length <= 32<<10:
		pool, size = &responseMediumChunkPool, 32<<10
	}
	for {
		ref := pool.Get().(*[]byte)
		if cap(*ref) < size {
			*ref = make([]byte, size)
		}
		*ref = (*ref)[:size]
		n, err := body.Read(*ref)
		if n > 0 && onRead != nil {
			onRead(n)
		}
		if n == 0 && err == nil {
			pool.Put(ref)
			continue
		}
		read := bodyRead{ref: ref, pool: pool, n: n, err: err}
		if n == 0 {
			pool.Put(ref)
			read.ref = nil
		}
		select {
		case p.reads <- read:
		case <-p.stop:
			read.release()
			return
		}
		if err != nil {
			return
		}
		if n > 0 && (pool == &responseFirstChunkPool || (events && n == size)) {
			pool, size = &responseStreamChunkPool, streamingChunkSize
		}
	}
}

// close stops delivery. A read still blocked on the body ends once the
// caller closes the body.
func (p *responseBodyPump) close() {
	close(p.stop)
}

func setForwardedContentLength(req *http.Request, headers map[string][]string, fallback int64) {
	contentLength := fallback
	if value := strings.TrimSpace(firstHeaderValueCI(headers, "Content-Length")); value != "" {
		if parsed, err := strconv.ParseInt(value, 10, 64); err == nil && parsed >= 0 {
			contentLength = parsed
		}
	}
	if contentLength < 0 {
		return
	}
	req.ContentLength = contentLength
	if contentLength == 0 {
		req.Body = http.NoBody
	}
}

type trafficCountingReader struct {
	reader io.Reader
	onRead func(int)
}

func newTrafficCountingReader(reader io.Reader, onRead func(int)) io.Reader {
	if reader == nil || onRead == nil {
		return reader
	}
	return &trafficCountingReader{reader: reader, onRead: onRead}
}

func (r *trafficCountingReader) Read(p []byte) (int, error) {
	if r == nil || r.reader == nil {
		return 0, io.EOF
	}
	n, err := r.reader.Read(p)
	if n > 0 && r.onRead != nil {
		r.onRead(n)
	}
	return n, err
}

// logForwardResult logs the forwarded request result via display or logger.
// statusClientClosedRequest is the de facto status (nginx's 499) logged for a
// request the visitor abandoned before the upstream answered.
const statusClientClosedRequest = 499

func (c *Client) logForwardResult(req *tunnelproto.HTTPRequest, status int, started time.Time) {
	if c.display == nil && !c.requestLogEnabled() {
		return // skip sanitizing and formatting a record nobody keeps
	}
	method := config.SanitizeTerminalString(req.Method)
	path := config.SanitizeTerminalString(req.Path)
	query := strings.TrimSpace(req.Query)
	if query != "" {
		path = path + "?" + config.SanitizeTerminalString(query)
	}
	elapsed := time.Since(started)
	if c.display != nil {
		c.display.LogRequest(method, path, status, elapsed, req.Headers)
	} else {
		logPath := config.SanitizeTerminalString(req.Path)
		if query != "" {
			logPath = logPath + "?" + config.RedactQueryValues(query)
		}
		fp := visitorFingerprint(req.Headers)
		if fp != "" {
			c.log.Info("forwarded request", "method", method, "path", logPath, "status", status, "duration", elapsed.String(), "client_fingerprint", fp)
		} else {
			c.log.Info("forwarded request", "method", method, "path", logPath, "status", status, "duration", elapsed.String())
		}
	}
}

func (c *Client) requestLogEnabled() bool {
	return c.log != nil && !c.cfg.OmitRequestLogs && c.log.Enabled(context.Background(), slog.LevelInfo)
}
