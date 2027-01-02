package server

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

// steadyBody delivers a byte every 10ms until it runs out. It then ends, or
// goes quiet until the read deadline, like a visitor's connection.
type steadyBody struct {
	reads int
	quiet bool
	w     *deadlineSignalWriter
}

func (b *steadyBody) Read(p []byte) (int, error) {
	if b.reads == 0 {
		if !b.quiet {
			return 0, io.EOF
		}
		<-b.w.expired
		return 0, os.ErrDeadlineExceeded
	}
	b.reads--
	time.Sleep(10 * time.Millisecond)
	return copy(p, "u"), nil
}

func (*steadyBody) Close() error { return nil }

type deadlineSignalWriter struct {
	*httptest.ResponseRecorder
	expired chan struct{}
}

func (w *deadlineSignalWriter) SetReadDeadline(time.Time) error {
	select {
	case w.expired <- struct{}{}:
	default:
	}
	return nil
}

func TestUploadDrainBounds(t *testing.T) {
	const endless = 1 << 30
	for _, tc := range []struct {
		name     string
		reads    int
		quiet    bool
		blocked  bool // the tunnel takes no upload data until interrupted
		min, max time.Duration
	}{
		{"visitor finishes", 200, false, false, 1900 * time.Millisecond, 2100 * time.Millisecond},
		{"visitor goes quiet", 100, true, false, 1400 * time.Millisecond, 2100 * time.Millisecond},
		{"visitor never stops", endless, false, false, uploadDrainLimit, uploadDrainLimit + 100*time.Millisecond},
		{"blocked tunnel write", 200, false, true, 1900 * time.Millisecond, 2600 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &deadlineSignalWriter{httptest.NewRecorder(), make(chan struct{}, 1)}
				r := httptest.NewRequest(http.MethodPost, "/upload", &steadyBody{tc.reads, tc.quiet, w})
				r.ContentLength = -1
				interrupted := make(chan struct{})
				var interrupt func()
				if tc.blocked {
					interrupt = func() {
						select {
						case <-interrupted:
						default:
							close(interrupted)
						}
					}
				}
				u := (&Server{}).startRequestUpload(w, r, "upload", func(tunnelproto.Message) error {
					return nil
				}, func([]byte) error {
					if tc.blocked {
						<-interrupted
						return os.ErrDeadlineExceeded
					}
					return nil
				}, interrupt, nil)
				time.Sleep(15 * time.Millisecond)
				start := time.Now()
				u.finish(true)
				if took := time.Since(start); took < tc.min || took > tc.max {
					t.Errorf("drain took %s, want %s to %s", took, tc.min, tc.max)
				}
				if u.completed() || u.failure() != nil {
					t.Errorf("stopped upload: completed=%t failure=%v", u.completed(), u.failure())
				}
			})
		})
	}
}

// Shutdown ends a drain that runs, and one that starts later.
func TestUploadDrainEndsOnShutdown(t *testing.T) {
	for _, after := range []time.Duration{0, 700 * time.Millisecond} {
		t.Run(after.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				w := &deadlineSignalWriter{httptest.NewRecorder(), make(chan struct{}, 1)}
				r := httptest.NewRequest(http.MethodPost, "/upload", &steadyBody{1 << 30, false, w})
				r.ContentLength = -1
				stop := make(chan struct{})
				u := (&Server{stopUploadDrains: stop}).startRequestUpload(w, r, "upload",
					func(tunnelproto.Message) error { return nil }, func([]byte) error { return nil }, nil, nil)
				time.Sleep(15 * time.Millisecond)
				if u.completed() {
					t.Fatal("upload ended early")
				}
				time.AfterFunc(after, func() { close(stop) })
				if after == 0 {
					<-stop
				}
				start := time.Now()
				u.finish(true)
				if took := time.Since(start); took < after || took > after+50*time.Millisecond {
					t.Errorf("drain took %s, want %s", took, after)
				}
				if u.failure() != nil {
					t.Errorf("stopped upload failed: %v", u.failure())
				}
			})
		})
	}
}
