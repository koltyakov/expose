package server

import (
	"errors"
	"fmt"
	"net/http"
	"sync"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/serviceapi"
	sqlite3 "modernc.org/sqlite/lib"
)

const (
	rejectionPublishSize  = "publish-size-limit"
	rejectionPublishFiles = "publish-file-limit"
	rejectionStorageFull  = "storage-full"
)

// siteResourceError handles the same failure at extraction, delta completion
// and commit. The operator's log gets the cause and attrs, which say whose site
// it was. The response never includes a server filesystem path.
func (s *Server) siteResourceError(w http.ResponseWriter, err error, attrs ...any) bool {
	status := http.StatusRequestEntityTooLarge
	var reason, message string
	var dbErr interface{ Code() int }
	switch {
	case errors.Is(err, publish.ErrSiteTooLarge):
		reason = rejectionPublishSize
		message = fmt.Sprintf("publish-max-bytes exceeded (%d bytes)", s.cfg.PublishMaxBytes)
	case errors.Is(err, publish.ErrTooManyEntries):
		reason = rejectionPublishFiles
		message = fmt.Sprintf("publish-max-files exceeded (%d entries)", s.cfg.PublishMaxFiles)
	case publish.IsStorageFull(err), errors.As(err, &dbErr) && dbErr.Code() == sqlite3.SQLITE_FULL:
		status, reason = http.StatusInsufficientStorage, rejectionStorageFull
		message = "server storage full or disk quota exhausted"
	default:
		return false
	}
	s.limitHits.forReason(reason).Add(1)
	// A client may retry at once. Bound the log like that of other rejections.
	if s.log != nil && s.rejectionLogLimiter.allow(reason) {
		attrs = append([]any{"reason", reason, "status", status, "err", err}, attrs...)
		if reason == rejectionStorageFull {
			s.log.Error("published site operation failed", attrs...)
		} else {
			s.log.Warn("published site rejected", attrs...)
		}
	}
	w.Header().Set(serviceapi.ErrorHeader, reason)
	w.Header().Set("Cache-Control", "no-store")
	http.Error(w, message, status)
	return true
}

// siteUploadLimiter admits without queuing. Only active keys are retained.
// Its zero value is ready for use.
type siteUploadLimiter struct {
	mu     sync.Mutex
	active int
	byKey  map[string]int
}

func (l *siteUploadLimiter) acquire(key string, totalLimit, perKeyLimit int) (func(), int) {
	if totalLimit <= 0 {
		totalLimit = config.DefaultPublishMaxConcurrentUploads
	}
	if perKeyLimit <= 0 {
		perKeyLimit = config.DefaultPublishMaxConcurrentUploadsPerKey
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byKey[key] >= perKeyLimit {
		return nil, http.StatusTooManyRequests
	}
	if l.active >= totalLimit {
		return nil, http.StatusServiceUnavailable
	}
	if l.byKey == nil {
		l.byKey = make(map[string]int)
	}
	l.active++
	l.byKey[key]++
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.active--
		l.byKey[key]--
		if l.byKey[key] == 0 {
			delete(l.byKey, key)
		}
	}), 0
}
