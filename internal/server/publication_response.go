package server

import (
	"net/http"
	"slices"
)

// publicationResponseWriter releases the directory-lifetime lock once a
// handler has assembled its response, before any potentially blocking write.
// The caller also defers release for paths that return without a response.
type publicationResponseWriter struct {
	http.ResponseWriter
	release func()
}

func (w *publicationResponseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *publicationResponseWriter) WriteHeader(status int) {
	w.release()
	w.ResponseWriter.WriteHeader(status)
}

func (w *publicationResponseWriter) Write(p []byte) (int, error) {
	w.release()
	// A whole listing can exceed one write interval even with a responsive
	// client. Give the deadline writer a chance to renew it between chunks.
	total := 0
	for chunk := range slices.Chunk(p, 32<<10) {
		n, err := w.ResponseWriter.Write(chunk)
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
