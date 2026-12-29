package netutil

import (
	"context"
	"net"
	"net/http"
)

// localWriteBuffer does not slow down a loopback connection, whose round trip
// takes microseconds.
const localWriteBuffer = 256 << 10

// BoundLocalWriteBuffer limits how much of a request body the operating system
// queues for a local application. The queue otherwise grows to several MiB. A
// slow application may need longer than the request timeout to read that, while
// the sender sees no progress because everything seems to have arrived.
func BoundLocalWriteBuffer(tr *http.Transport) {
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := dial(ctx, network, addr)
		if tcp, ok := conn.(*net.TCPConn); ok && err == nil {
			if remote, ok := tcp.RemoteAddr().(*net.TCPAddr); ok && remote.IP.IsLoopback() {
				_ = tcp.SetWriteBuffer(localWriteBuffer)
			}
		}
		return conn, err
	}
}
