package netutil

import (
	"io"
	"net"
	"net/http"
	"runtime"
	"testing"
	"time"
)

// Without the bound, a connection that carried a fast upload before takes 4 MiB
// or more from the next one, although the application reads none of it.
func TestBoundLocalWriteBuffer(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("socket buffers are only measured on Linux and macOS")
	}
	const fast, most = 128 << 20, 3 << 20
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	received, stop := make(chan error, 1), make(chan struct{})
	defer close(stop)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_, err = io.CopyN(io.Discard, conn, fast)
		received <- err
		<-stop
	}()
	tr := &http.Transport{}
	BoundLocalWriteBuffer(tr)
	conn, err := tr.DialContext(t.Context(), "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	chunk := make([]byte, 32<<10)
	for range fast / len(chunk) {
		if _, err := conn.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := <-received; err != nil {
		t.Fatal(err)
	}
	queued := 0
	for {
		_ = conn.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
		n, err := conn.Write(chunk)
		queued += n
		if err != nil {
			break
		}
	}
	if queued > most {
		t.Fatalf("the system queued %d bytes for an application that does not read", queued)
	}
}
