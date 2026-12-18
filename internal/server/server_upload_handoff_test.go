package server

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/koltyakov/expose/internal/tunnelproto"
)

type closeTrackingBody struct {
	io.Reader
	closed atomic.Bool
}

func (b *closeTrackingBody) Close() error {
	b.closed.Store(true)
	return nil
}

func waitSettled(t *testing.T, settled <-chan bool) bool {
	t.Helper()
	select {
	case completed := <-settled:
		return completed
	case <-time.After(5 * time.Second):
		t.Fatal("handed-off upload never settled")
		return false
	}
}

// The peer can read the end marker and answer before the upload goroutine
// returns from writing it. However late that goroutine runs, the handed-off
// upload still settles as completed, so the worker stays reusable.
func TestUploadHandOffKeepsDelayedCompletion(t *testing.T) {
	body := &closeTrackingBody{Reader: strings.NewReader("body")}
	r := httptest.NewRequest(http.MethodPost, "/upload", nil)
	r.Body = body
	sendingEnd := make(chan struct{})
	release := make(chan struct{})
	u := (&Server{}).startRequestUpload(httptest.NewRecorder(), r, "upload", func(msg tunnelproto.Message) error {
		if msg.Kind == tunnelproto.KindReqBodyEnd {
			close(sendingEnd)
			<-release // The goroutine is descheduled after the frame went out.
		}
		return nil
	}, func([]byte) error { return nil }, func() { t.Error("handed-off upload was interrupted") }, nil)

	<-sendingEnd
	if !body.closed.Load() {
		t.Fatal("request body still open while only tunnel writes remain")
	}
	settled := make(chan bool, 1)
	if !u.handOff(func(completed bool) { settled <- completed }) {
		t.Fatal("upload past the visitor's body was not handed off")
	}
	close(release)
	if !waitSettled(t, settled) || !u.completed() {
		t.Fatalf("delayed completion settled as failed: %v", u.failure())
	}
}

// A tail write that never completes is bounded by its own deadline, not by
// the handler: handOff returns at once, and the upload settles as failed when
// the write gives up, so the worker is closed rather than reused.
func TestUploadHandOffStuckWriteSettlesUnreusable(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader("body"))
	writing := make(chan struct{})
	deadline := make(chan struct{})
	u := (&Server{}).startRequestUpload(httptest.NewRecorder(), r, "upload", func(msg tunnelproto.Message) error {
		if msg.Kind != tunnelproto.KindReqBodyEnd {
			return nil
		}
		close(writing)
		<-deadline
		return os.ErrDeadlineExceeded
	}, func([]byte) error { return nil }, func() { t.Error("handed-off upload was interrupted") }, nil)

	<-writing
	settled := make(chan bool, 1)
	if !u.handOff(func(completed bool) { settled <- completed }) {
		t.Fatal("upload stuck in its tail was not handed off")
	}
	close(deadline)
	if waitSettled(t, settled) || u.completed() {
		t.Fatal("stuck tunnel write settled as a completed upload")
	}
	if err := u.failure(); !isUploadTunnelError(err) || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("stuck write failure=%v", err)
	}
}

// While the visitor is still sending, the upload cannot be handed off: the
// handler must stop it and join it, so the body is not read after it returns.
// An upload that already ended is not handed off either.
func TestUploadHandOffDeclinedWhileVisitorSends(t *testing.T) {
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	go func() { _, _ = pw.Write([]byte("partial")) }()
	r := httptest.NewRequest(http.MethodPost, "/upload", pr)
	forwarded := make(chan struct{}, 1)
	u := (&Server{}).startRequestUpload(httptest.NewRecorder(), r, "upload", func(msg tunnelproto.Message) error {
		if msg.Kind == tunnelproto.KindReqBodyEnd {
			t.Error("unfinished upload sent its end marker")
		}
		return nil
	}, func([]byte) error {
		forwarded <- struct{}{}
		return nil
	}, nil, nil)

	<-forwarded
	settle := func(bool) { t.Error("declined hand-off settled") }
	if u.handOff(settle) {
		t.Fatal("upload still reading the visitor's body was handed off")
	}
	u.finish(false)
	if u.completed() || u.failure() != nil {
		t.Fatalf("stopped upload: completed=%t failure=%v", u.completed(), u.failure())
	}
	if u.handOff(settle) {
		t.Fatal("ended upload was handed off")
	}
}
