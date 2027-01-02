package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"github.com/gorilla/websocket"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/tunnelproto"
)

// fatalStore sees the context of each connect request, which names the server
// that got it. It refuses every token that starts with "probe", and holds the
// request with the token "busy" until idle is closed.
type fatalStore struct {
	*shutdownConnectStore
	https      chan *http.Server
	h3         chan *http3.Server
	busy, idle chan struct{}
}

func newFatalStore() *fatalStore {
	return &fatalStore{newShutdownConnectStore(), make(chan *http.Server, 1), make(chan *http3.Server, 1), make(chan struct{}), make(chan struct{})}
}

func (s *fatalStore) ConsumeConnectToken(ctx context.Context, token string) (string, error) {
	switch token {
	case "probe https":
		s.https <- ctx.Value(http.ServerContextKey).(*http.Server)
		return "", errors.New("probe")
	case "probe http3":
		s.h3 <- ctx.Value(http3.ServerContextKey).(*http3.Server)
		return "", errors.New("probe")
	case "busy":
		close(s.busy)
		<-s.idle
		return "", errors.New("busy")
	}
	return s.shutdownConnectStore.ConsumeConnectToken(ctx, token)
}

func connectOverHTTPS(addr, token string) error {
	transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+serviceapi.Connect, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// openH3Connect opens a stream to path. It does not wait for the response.
func openH3Connect(t *testing.T, client *http3.ClientConn, addr, path string, headers ...string) *http3.RequestStream {
	t.Helper()
	stream, err := client.OpenRequestStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, "https://"+addr+path, nil)
	for i := 0; i < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if err := stream.SendRequestHeader(req); err != nil {
		t.Fatal(err)
	}
	return stream
}

// hiddenField returns a field of the struct that p points to, exported or not.
func hiddenField(p reflect.Value, name string) reflect.Value {
	f := p.Elem().FieldByName(name)
	return reflect.NewAt(f.Type(), unsafe.Pointer(f.UnsafeAddr())).Elem()
}

// listenerFailure returns a function that closes the socket under a running
// listener of the server. Production offers no way to do so, and neither
// net/http nor quic-go takes this for a shutdown: the listener just fails.
func listenerFailure(t *testing.T, store *fatalStore, addr, listener string) (fail func()) {
	t.Helper()
	if listener == "https" {
		if err := connectOverHTTPS(addr, "probe https"); err != nil {
			t.Fatal(err)
		}
		server := reflect.ValueOf(<-store.https)
		mu := hiddenField(server, "mu").Addr().Interface().(*sync.Mutex)
		mu.Lock()
		defer mu.Unlock()
		for ln := range hiddenField(server, "listeners").Interface().(map[*net.Listener]struct{}) {
			return func() { _ = (*ln).Close() }
		}
		t.Fatal("the HTTPS server has no listener")
	}
	client, closeClient := newLoopbackHTTP3Client(t, addr)
	defer closeClient()
	if _, err := openH3Connect(t, client, addr, serviceapi.ConnectH3, "Authorization", "Bearer probe http3").ReadResponse(); err != nil {
		t.Fatal(err)
	}
	server := reflect.ValueOf(<-store.h3)
	mu := hiddenField(server, "mutex").Addr().Interface().(*sync.Mutex)
	mu.Lock()
	defer mu.Unlock()
	ln := hiddenField(hiddenField(server, "listeners").Index(0).Addr(), "ln").Interface().(*http3.QUICListener)
	transport := hiddenField(hiddenField(reflect.ValueOf((*ln).(*quic.EarlyListener)), "baseServer"), "tr")
	socket := hiddenField(transport, "Conn").Interface().(net.PacketConn)
	return func() { _ = socket.Close() }
}

// checkListenerError wants the error of the failed socket, with its server.
func checkListenerError(t *testing.T, listener string, err error) {
	t.Helper()
	op := map[string]string{"https": "accept", "http3": "read"}[listener]
	var opErr *net.OpError
	if err == nil || !strings.HasPrefix(err.Error(), listener+" server: ") || !errors.Is(err, net.ErrClosed) || !errors.As(err, &opErr) || opErr.Op != op {
		t.Errorf("Run: %v, want the %s error of the %s listener", err, op, listener)
	}
}

func waitForRun(t *testing.T, done <-chan error, limit time.Duration) error {
	t.Helper()
	start := time.Now()
	select {
	case err := <-done:
		return err
	case <-time.After(limit):
	}
	t.Errorf("the server still ran after %s", limit)
	err := <-done
	t.Logf("it stopped after %s", time.Since(start))
	return err
}

// A tunnel that is connecting when a listener fails must not connect, neither
// while the server stops nor after that.
func TestFatalErrorRefusesConnectingTunnel(t *testing.T) {
	for _, listener := range []string{"https", "http3"} {
		for _, transport := range []string{"ws", "quic"} {
			for _, when := range []string{"while draining", "after the drain"} {
				t.Run(listener+" fails/"+transport+"/"+when, func(t *testing.T) {
					store := newFatalStore()
					srv, addr, _, done := runShutdownConnectServer(t, store)
					fail := listenerFailure(t, store, addr, listener)
					hasSession := func(id string) bool {
						srv.hub.mu.RLock()
						defer srv.hub.mu.RUnlock()
						return srv.hub.sessions[id] != nil
					}
					// An earlier tunnel tells when the sessions were closed. It cannot
					// finish while late is held, so the server would not stop.
					firstClosed := func() bool { return true }
					if when == "while draining" {
						ended := dialShutdownTunnel(t, transport, addr, "first")
						for deadline := time.Now().Add(3 * time.Second); !hasSession("first"); time.Sleep(time.Millisecond) {
							if time.Now().After(deadline) {
								t.Fatal("first tunnel did not connect")
							}
						}
						srv.hub.mu.RLock()
						token := srv.hub.sessions["first"].h3AuthToken
						srv.hub.mu.RUnlock()
						firstClosed = func() bool { return len(ended) > 0 || token != "" && srv.lookupSessionByH3Token(token) == nil }
					}
					store.hold.Store("late")
					late := dialShutdownTunnel(t, transport, addr, "late")
					<-store.entered
					// Holds the server at the drain of its HTTPS connections, which
					// comes after the sessions were closed and before the wait.
					busyDone := make(chan error, 1)
					go func() { busyDone <- connectOverHTTPS(addr, "busy") }()
					<-store.busy

					fail()
					for deadline := time.Now().Add(3 * time.Second); !firstClosed(); time.Sleep(time.Millisecond) {
						if time.Now().After(deadline) {
							t.Fatal("first tunnel was not closed")
						}
					}
					time.Sleep(50 * time.Millisecond)
					if len(done) > 0 {
						t.Fatal("the server stopped before its HTTPS connections were idle")
					}
					var runErr error
					if when == "while draining" {
						close(store.release)
						srv.routeLifecycleMu.Lock()   // the handler of late is done
						srv.routeLifecycleMu.Unlock() //nolint:staticcheck // see above
						if hasSession("late") {
							t.Error("late tunnel connected")
						}
						close(store.idle)
						runErr = waitForRun(t, done, time.Second)
					} else {
						close(store.idle)
						if transport == "ws" {
							// The upgraded connection is no longer the HTTPS server's.
							runErr = waitForRun(t, done, time.Second)
							close(store.release)
						} else {
							// Closing the HTTP/3 server waits for the handler.
							time.Sleep(200 * time.Millisecond)
							close(store.release)
							runErr = waitForRun(t, done, time.Second)
						}
					}
					checkListenerError(t, listener, runErr)
					if err := <-busyDone; err != nil {
						t.Errorf("busy request: %v", err)
					}
					// The client of a failed UDP socket hears nothing.
					if listener != "http3" || transport != "quic" {
						select {
						case how := <-late:
							if how != "closed" {
								t.Errorf("late tunnel: %s, want closed", how)
							}
						case <-time.After(2 * time.Second):
							t.Error("late tunnel stayed connected")
						}
					}
					srv.routeLifecycleMu.Lock()
					defer srv.routeLifecycleMu.Unlock()
					if hasSession("late") || srv.activeTunnels.isConnected("late") {
						t.Error("late tunnel is still recorded as active")
					}
					if _, ok := srv.liveRoutes.lookupTunnel("late"); ok {
						t.Error("late tunnel kept its route")
					}
					store.mu.Lock()
					defer store.mu.Unlock()
					if store.connected["late"] {
						t.Error("late tunnel is still connected in the store")
					}
				})
			}
		}
	}
}

// Tunnels keep connecting and leaving while a listener fails. An Add that meets
// the Wait for them is a data race, and may panic.
func TestFatalErrorWaitGroupSurvivesConnects(t *testing.T) {
	certFile, keyFile := writeTLSKeyPairFiles(t, selfSignedCertForLoopback(t))
	for round := range 40 {
		listener := []string{"https", "http3"}[round%2]
		store := newFatalStore()
		srv, addr, _, done := runShutdownConnectServerWithCert(t, store, certFile, keyFile)
		fail := listenerFailure(t, store, addr, listener)
		stop := make(chan struct{})
		var tunnels sync.WaitGroup
		for _, id := range []string{"a", "b"} {
			tunnels.Go(func() {
				for {
					_ = activateShutdownPeer(srv, id).Close()
					select {
					case <-stop:
						return
					case <-time.After(20 * time.Microsecond):
					}
				}
			})
		}
		time.Sleep(time.Millisecond)
		fail()
		checkListenerError(t, listener, waitForRun(t, done, time.Second))
		last := activateShutdownPeer(srv, "last")
		select {
		case <-last.gone:
		default:
			t.Error("a tunnel connected after the server stopped")
			_ = last.Close()
		}
		close(stop)
		tunnels.Wait()
		srv.hub.mu.RLock()
		left := len(srv.hub.sessions)
		srv.hub.mu.RUnlock()
		if left != 0 {
			t.Errorf("%d tunnels left", left)
		}
		if t.Failed() {
			t.Fatalf("round %d", round)
		}
	}
}

// answerUploads serves one tunnel stream: it answers each request at once, with
// size bytes, and throws the uploads away.
func answerUploads(size int, read func(*tunnelproto.Message) error, write func(tunnelproto.Message) error) {
	for {
		var msg tunnelproto.Message
		if read(&msg) != nil {
			return
		}
		if msg.Kind != tunnelproto.KindRequest {
			continue
		}
		if write(tunnelproto.Message{Kind: tunnelproto.KindResponse, Response: &tunnelproto.HTTPResponse{
			ID: msg.Request.ID, Status: http.StatusOK, Body: make([]byte, size),
			Headers: map[string][]string{"Content-Length": {strconv.Itoa(size)}},
		}}) != nil {
			return
		}
	}
}

// connectAnsweringTunnel connects a tunnel through the listeners of the server.
func connectAnsweringTunnel(t *testing.T, transport, addr, id string, size, streams int) {
	t.Helper()
	if transport == "ws" {
		dialer := websocket.Dialer{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}, HandshakeTimeout: 5 * time.Second}
		conn, _, err := dialer.Dial("wss://"+addr+serviceapi.Connect, http.Header{"Authorization": {"Bearer " + id}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		go answerUploads(size, func(msg *tunnelproto.Message) error { return tunnelproto.ReadWSMessage(conn, msg) },
			func(msg tunnelproto.Message) error {
				w, err := conn.NextWriter(websocket.BinaryMessage)
				if err != nil {
					return err
				}
				return errors.Join(tunnelproto.WriteMessage(w, msg), w.Close())
			})
		return
	}
	client, closeClient := newLoopbackHTTP3Client(t, addr)
	t.Cleanup(closeClient)
	headers := []string{"Authorization", "Bearer " + id}
	if transport == "h3-multistream-v2" {
		headers = append(headers, "X-Expose-H3-Mode", "multistream-v2")
	}
	control := openH3Connect(t, client, addr, serviceapi.ConnectH3, headers...)
	resp, err := control.ReadResponse()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("connect: %v, %v", resp, err)
	}
	if transport == "h3-compat" {
		go answerUploads(size, func(msg *tunnelproto.Message) error {
			return tunnelproto.ReadStreamMessage(control, minWSReadLimit, msg)
		},
			func(msg tunnelproto.Message) error { return tunnelproto.WriteStreamJSON(control, msg) })
		return
	}
	for range streams {
		var worker *http3.RequestStream
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			worker = openH3Connect(t, client, addr, serviceapi.ConnectH3Stream, h3SessionHeader, resp.Header.Get(h3SessionHeader))
			workerResp, err := worker.ReadResponse()
			if err == nil && workerResp.StatusCode == http.StatusOK {
				break
			}
			if time.Now().After(deadline) { // the session may start after the response
				t.Fatalf("worker: %v, %v", workerResp, err)
			}
		}
		go answerUploads(size, func(msg *tunnelproto.Message) error {
			return tunnelproto.ReadStreamMessageV2(worker, minWSReadLimit, msg)
		},
			func(msg tunnelproto.Message) error { return tunnelproto.WriteStreamJSONV2(worker, msg) })
	}
}

// uploadPastResponse reads the whole response to an upload that never ends, and
// keeps sending. over is closed once the server ends the connection.
func uploadPastResponse(t *testing.T, addr, host string, size int) (over <-chan struct{}) {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "POST / HTTP/1.1\r\nHost: "+host+"\r\nTransfer-Encoding: chunked\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = conn.Close() }()
		body, chunk := httputil.NewChunkedWriter(conn), make([]byte, 1024)
		for {
			if _, err := body.Write(chunk); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != int64(size) || resp.StatusCode != http.StatusOK {
		t.Fatalf("response: status %d, %d bytes, %v", resp.StatusCode, n, err)
	}
	return done
}

// A listener that fails stops the server. The uploads that still drain must not
// hold that up, and Run returns the error of the listener.
func TestListenerFailureEndsUploadDrain(t *testing.T) {
	const size, visitors, limit = 1000, 3, 1500 * time.Millisecond
	for _, listener := range []string{"https", "http3"} {
		for _, transport := range []string{"ws", "h3-compat", "h3-multistream-v2"} {
			t.Run(listener+" fails/"+transport, func(t *testing.T) {
				store := newFatalStore()
				_, addr, _, done := runShutdownConnectServer(t, store)
				fail := listenerFailure(t, store, addr, listener)
				connectAnsweringTunnel(t, transport, addr, "upload", size, visitors)
				var open []<-chan struct{}
				for range visitors {
					open = append(open, uploadPastResponse(t, addr, "upload.localhost", size))
				}
				time.Sleep(100 * time.Millisecond)
				for _, over := range open {
					select {
					case <-over:
						t.Fatal("a drain ended before the error")
					default:
					}
				}
				fail()
				checkListenerError(t, listener, waitForRun(t, done, limit))
				for _, over := range open {
					select {
					case <-over:
					case <-time.After(time.Second):
						t.Error("a visitor's connection outlived the server")
					}
				}
			})
		}
	}
}

var _ serverStore = (*fatalStore)(nil)
