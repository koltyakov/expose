package server

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
	"github.com/koltyakov/expose/internal/serviceapi"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

type siteStore interface {
	CreatePublishedSite(context.Context, domain.PublishedSite) error
	ReplacePublishedSite(context.Context, domain.PublishedSite) error
	FindPublishedSite(context.Context, string) (domain.PublishedSite, error)
	ListPublishedSites(context.Context, string) ([]domain.PublishedSite, error)
	OwnedPublishedSite(context.Context, string, string, string) (domain.PublishedSite, error)
	PublishedSiteMatches(context.Context, string, string, string) ([]domain.PublishedSite, error)
	DeletePublishedSite(context.Context, string, string) error
}

// siteRootCacheSize bounds the publication directories kept open for serving.
// Requests for further sites open their directory per request.
const siteRootCacheSize = 256

func (s *Server) publishDir() string {
	if s.cfg.PublishDir != "" {
		return s.cfg.PublishDir
	}
	return s.cfg.DBPath + ".sites"
}

// RootSiteLabel selects the base domain itself (https://example.com) as a
// publication target. Only service admin keys may publish there.
const RootSiteLabel = "@"

// adminKeyStore reports the service admin role of an active API key.
type adminKeyStore interface {
	IsAPIKeyAdmin(ctx context.Context, keyID string) (bool, error)
}

func (s *Server) publishedHostname(label string) (string, error) {
	label = strings.ToLower(strings.TrimSpace(label))
	if label == "" {
		return "", fmt.Errorf("domain is required")
	}
	if label == RootSiteLabel {
		base := normalizeHost(s.cfg.BaseDomain)
		if base == "" {
			return "", fmt.Errorf("server has no base domain for a root site")
		}
		return base, nil
	}
	if err := config.ValidateTunnelSubdomain(label); err != nil {
		return "", err
	}
	return label + "." + normalizeHost(s.cfg.BaseDomain), nil
}

func (s *Server) isRootSiteHost(host string) bool {
	base := normalizeHost(s.cfg.BaseDomain)
	return base != "" && host == base
}

// Only active service admins may publish the root site or disable expiry.
func (s *Server) authorizeSiteUpload(w http.ResponseWriter, r *http.Request, key, host string, noExpiry bool) bool {
	root := s.isRootSiteHost(host)
	if !root && !noExpiry {
		return true
	}
	st, ok := s.store.(adminKeyStore)
	if !ok {
		http.Error(w, "service admin role unavailable", http.StatusForbidden)
		return false
	}
	admin, err := st.IsAPIKeyAdmin(r.Context(), key)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		s.siteError(w, err)
		return false
	}
	if !admin {
		message := "only a service admin API key can publish without expiry"
		if root {
			message = "only a service admin API key can publish the root site"
		}
		http.Error(w, message, http.StatusForbidden)
		return false
	}
	return true
}

func (s *Server) handleSites(w http.ResponseWriter, r *http.Request) {
	if !s.allowPreAuthRequest(w, r) {
		return
	}
	key, ok := s.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	st, ok := s.store.(siteStore)
	if !ok {
		http.Error(w, "publishing unavailable", http.StatusServiceUnavailable)
		return
	}
	if s.regLimiter != nil && r.Method != http.MethodGet && !s.regLimiter.allow(key) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	id := strings.TrimPrefix(r.URL.Path, serviceapi.Sites)
	id = strings.TrimPrefix(id, "/")
	filesRequest := id == "files" && (r.URL.Query().Has("domain") || r.URL.Query().Has("source_id"))
	statsRequest := strings.HasSuffix(id, "/stats")
	if statsRequest {
		id = strings.TrimSuffix(id, "/stats")
	}
	if strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if (statsRequest && id == "") || ((statsRequest || filesRequest) && r.Method != http.MethodGet) {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Method == http.MethodPost && id == "" {
		s.uploadSite(w, r, st, key)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodDelete {
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var release func()
	if r.Method == http.MethodGet {
		// Cold listings hash the entire revision; totals may walk every file.
		// Apply the write timeout per network write, including the final flush.
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Time{})
		timeout := durationOr(s.cfg.HTTPSWriteTimeout, httpsWriteTimeout)
		defer func() { _ = controller.SetWriteDeadline(time.Now().Add(timeout)) }()
		w = &publicDeadlineWriter{ResponseWriter: w, controller: controller, timeout: timeout, multiplexed: r.ProtoMajor >= 2}
		s.sitesMu.RLock()
		release = sync.OnceFunc(s.sitesMu.RUnlock)
	} else {
		s.sitesMu.Lock()
		release = sync.OnceFunc(s.sitesMu.Unlock)
	}
	defer release()
	w = &publicationResponseWriter{ResponseWriter: w, release: release}
	if filesRequest {
		s.writeSiteFiles(w, r, st, key, release)
		return
	}
	if r.Method == http.MethodGet && id == "" {
		sites, err := st.ListPublishedSites(r.Context(), key)
		if err != nil {
			s.siteError(w, err)
			return
		}
		for i := range sites {
			sites[i] = withSiteURL(r, sites[i])
		}
		writeJSON(w, http.StatusOK, sites)
		return
	}
	hostname, _ := s.publishedHostname(id)
	site, err := st.OwnedPublishedSite(r.Context(), key, id, hostname)
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.siteError(w, err)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if statsRequest {
			s.writeSiteStats(w, r, site, release)
		} else {
			writeJSON(w, http.StatusOK, withSiteURL(r, site))
		}
	case http.MethodDelete:
		tomb, err := s.deleteSite(r.Context(), st, site)
		if err != nil {
			s.siteError(w, err)
			return
		}
		release()
		s.removeSiteTombstones(tomb)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *Server) uploadSite(w http.ResponseWriter, r *http.Request, st siteStore, key string) {
	sourceID, err := siteSourceID(r.URL.Query().Get("source_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	incremental := false
	ws := false
	if r.URL.Query().Has("ws") {
		ws, err = strconv.ParseBool(r.URL.Query().Get("ws"))
		if err != nil {
			http.Error(w, "ws must be a boolean", http.StatusBadRequest)
			return
		}
	}
	if raw := r.URL.Query().Get("incremental"); raw != "" {
		incremental, err = strconv.ParseBool(raw)
		if err != nil {
			http.Error(w, "incremental must be a boolean", http.StatusBadRequest)
			return
		}
	}
	if incremental && r.Header.Get("If-Match") == "" {
		http.Error(w, "incremental publishing requires If-Match from the file listing", http.StatusPreconditionRequired)
		return
	}
	if incremental && sourceID == "" && r.URL.Query().Get("domain") == "" {
		http.Error(w, "incremental publishing requires domain or source_id", http.StatusBadRequest)
		return
	}
	var ttl time.Duration
	rawTTL := r.URL.Query().Get("ttl")
	if rawTTL != "" {
		ttl, err = time.ParseDuration(rawTTL)
		if err != nil || ttl < 0 {
			http.Error(w, "ttl must be a non-negative duration", http.StatusBadRequest)
			return
		}
	}
	noExpiry := rawTTL != "" && ttl == 0
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		s.siteError(w, err)
		return
	}
	id := "site_" + hex.EncodeToString(random[:])
	label := r.URL.Query().Get("domain")
	if label == "" {
		label = hex.EncodeToString(random[:6])
	}
	host, err := s.publishedHostname(label)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if _, reserved := s.bypasses[host]; reserved {
		http.Error(w, s.hostnameConflict(r.Context(), key, host).Error(), http.StatusConflict)
		return
	}
	owner := []any{"key_id", key} // for the log
	if r.URL.Query().Get("domain") != "" {
		owner = append(owner, "host", host) // otherwise a random one so far
	}
	if !s.authorizeSiteUpload(w, r, key, host, noExpiry) {
		return
	}
	releaseUpload, rejectionStatus := s.siteUploads.acquire(key, s.cfg.PublishMaxConcurrentUploads, s.cfg.PublishMaxConcurrentUploadsPerKey)
	if releaseUpload == nil {
		// HTTP/1 otherwise tries to drain the rejected body before replying.
		// A stalled sender must not turn admission rejection into a wait.
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		w.Header().Set("Retry-After", "1")
		http.Error(w, "too many active site uploads; retry publishing", rejectionStatus)
		return
	}
	defer releaseUpload()
	// Active uploads may outlive ordinary absolute deadlines. Arm a deadline
	// for net/http's final buffered response flush only after staging cleanup.
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Time{})
	writeTimeout := durationOr(s.cfg.HTTPSWriteTimeout, httpsWriteTimeout)
	defer func() { _ = controller.SetWriteDeadline(time.Now().Add(writeTimeout)) }()
	if err := os.MkdirAll(s.publishDir(), 0700); err != nil {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		s.siteError(w, err, owner...)
		return
	}
	// An active upload can outlive the orphan cleanup grace period without
	// changing the staging directory's own modification time.
	s.sitesMu.RLock()
	dir, err := os.MkdirTemp(s.publishDir(), ".upload-")
	if err == nil {
		defer s.pinSiteDir(dir)()
	}
	s.sitesMu.RUnlock()
	if err != nil {
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		s.siteError(w, err, owner...)
		return
	}
	defer func() { _ = os.RemoveAll(dir) }()
	idleTimeout := durationOr(s.cfg.PublishUploadIdleTimeout, config.DefaultPublishUploadIdleTimeout)
	body := &publicDeadlineBody{ReadCloser: r.Body, controller: controller, timeout: idleTimeout}
	r.Body = body
	defer func() { _ = body.Close() }()
	writer := &publicDeadlineWriter{ResponseWriter: w, controller: controller, timeout: writeTimeout, multiplexed: r.ProtoMajor >= 2}
	if r.ProtoMajor == 1 {
		writer.drainTimeout = idleTimeout
	}
	w = writer
	// Content-Length describes gzip bytes, not the final site's contents.
	limits := publish.Limits{MaxBytes: s.cfg.PublishMaxBytes, MaxFiles: s.cfg.PublishMaxFiles}
	manifest, err := limits.ExtractArchive(r.Body, dir, incremental)
	if err != nil {
		if r.ProtoMajor == 1 {
			// An early rejection must not wait for a sender to finish the body
			// in net/http's implicit drain or the deferred Close.
			w.Header().Set("Connection", "close")
			body.timeout = 0
		}
		if s.siteResourceError(w, err, owner...) {
			return
		}
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			http.Error(w, "site upload timed out; retry publishing", http.StatusRequestTimeout)
			return
		}
		http.Error(w, "invalid site archive: "+err.Error(), http.StatusBadRequest)
		return
	}
	selectorHost := host
	if r.URL.Query().Get("domain") == "" {
		selectorHost = ""
	}
	// Validate both before preparing the delta and at commit. A concurrent
	// replace or delete can proceed while the pinned revision is being read.
	lookup := func(w http.ResponseWriter) (*domain.PublishedSite, bool) {
		matches, err := st.PublishedSiteMatches(r.Context(), key, selectorHost, sourceID)
		if err != nil {
			s.siteError(w, err, owner...)
			return nil, false
		}
		previous, err := matchingPublishedSite(matches, host, sourceID, selectorHost != "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return nil, false
		}
		if expected := r.URL.Query().Get("site_id"); expected != "" && (previous == nil || previous.ID != expected) {
			http.Error(w, "watched publication no longer exists", http.StatusNotFound)
			return nil, false
		}
		if incremental && r.Header.Get("If-Match") != publishedSiteRevision(previous) {
			http.Error(w, "publication changed since file listing; retry incremental publishing", http.StatusPreconditionFailed)
			return nil, false
		}
		return previous, true
	}
	if incremental {
		// Pinning needs only the shared lock: replacement and deletion take
		// it exclusively before retiring the base revision.
		s.sitesMu.RLock()
		prepUnlock := sync.OnceFunc(s.sitesMu.RUnlock)
		defer prepUnlock()
		base, ok := lookup(&publicationResponseWriter{ResponseWriter: w, release: prepUnlock})
		if !ok {
			prepUnlock()
			return
		}
		baseDir := ""
		var unpin func()
		var baseManifest []domain.PublishedFile
		if base != nil {
			baseDir = filepath.Join(s.publishDir(), base.StorageID())
			unpin = s.pinSiteDir(baseDir)
			baseManifest = s.cachedManifest(base.StorageID())
		}
		prepUnlock()
		err := func() error {
			if unpin != nil {
				defer unpin()
			}
			if err := limits.CompleteDeltaWithBase(baseDir, dir, manifest, baseManifest); err != nil {
				return err
			}
			// Unchanged files reuse the pinned base's gzip variants.
			return s.precompressSite(dir, baseDir, limits.MaxBytes)
		}()
		if err != nil {
			if s.siteResourceError(w, err, owner...) {
				return
			}
			http.Error(w, "invalid incremental site: "+err.Error(), http.StatusBadRequest)
			return
		}
	} else if err := s.precompressSite(dir, "", limits.MaxBytes); err != nil {
		s.siteError(w, err, owner...)
		return
	}
	s.sitesMu.Lock()
	release := sync.OnceFunc(s.sitesMu.Unlock)
	defer release()
	w = &publicationResponseWriter{ResponseWriter: w, release: release}
	previous, ok := lookup(w)
	if !ok {
		return
	}
	publishedAt := time.Now().UTC()
	site := domain.PublishedSite{ID: id, ContentID: id, APIKeyID: key, SourceID: sourceID, Hostname: host, WS: ws, CreatedAt: publishedAt}
	if previous != nil {
		site.ID = previous.ID
		site.Hostname = previous.Hostname
		site.CreatedAt = previous.CreatedAt
		if site.SourceID == "" {
			site.SourceID = previous.SourceID
		}
	}
	if _, reserved := s.bypasses[site.Hostname]; reserved {
		http.Error(w, s.hostnameConflict(r.Context(), key, site.Hostname).Error(), http.StatusConflict)
		return
	}
	// A folder can resolve to the root site, and the key may have lost
	// its admin role while the upload was in progress.
	if !s.authorizeSiteUpload(w, r, key, site.Hostname, noExpiry) {
		return
	}
	if rawTTL == "" && !s.isRootSiteHost(site.Hostname) {
		ttl = 7 * 24 * time.Hour
	}
	if ttl > 0 {
		expires := publishedAt.Add(ttl)
		site.ExpiresAt = &expires
	}
	final := filepath.Join(s.publishDir(), id)
	if err := os.Rename(dir, final); err != nil {
		s.siteError(w, err, owner...)
		return
	}
	if previous != nil {
		err = st.ReplacePublishedSite(r.Context(), site)
	} else {
		err = st.CreatePublishedSite(r.Context(), site)
	}
	if err != nil {
		_ = os.RemoveAll(final)
		if isHostnameInUseError(err) {
			http.Error(w, s.hostnameConflict(r.Context(), key, site.Hostname).Error(), http.StatusConflict)
			return
		}
		s.siteError(w, err, owner...)
		return
	}
	status := http.StatusCreated
	retiredDir := ""
	if previous != nil {
		status = http.StatusOK
		// Retire before priming: a stats or files read still pinned to the
		// previous revision then cannot overwrite the new revision's totals.
		if !s.retireSiteRevision(previous.StorageID()) {
			retiredDir = filepath.Join(s.publishDir(), previous.StorageID())
		}
	}
	s.siteHosts.Store(site.Hostname, site)
	s.siteLookups.invalidate(site.Hostname)
	// The manifest was verified while extracting (and completing the delta),
	// so the next watch-mode save need not hash the published files again,
	// and stats polls need not walk them.
	count, size, primed := s.primeSiteManifest(site.StorageID(), manifest)
	if !site.WS {
		s.closeSitePresence(site.ID)
	}
	tracker := s.statsForSite(site.ID)
	if primed {
		tracker.primeFileTotals(site.StorageID(), count, size)
	}
	if retiredDir != "" {
		// This revision has been unpublished; no new reader can acquire it.
		release()
		s.removeRetiredSiteDir(retiredDir)
	}
	writeJSON(w, status, withSiteURL(r, site))
}

// withSiteURL sets the public URL clients should print, keeping the port the
// API was reached on when it is not the HTTPS default.
func withSiteURL(r *http.Request, site domain.PublishedSite) domain.PublishedSite {
	host := site.Hostname
	if port := authorityPort(r.Host); port != "" && port != "443" {
		host = net.JoinHostPort(host, port)
	}
	site.URL = "https://" + host
	return site
}

func siteSourceID(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	decoded, err := hex.DecodeString(raw)
	if err != nil || len(decoded) != 32 {
		return "", fmt.Errorf("invalid source_id")
	}
	return strings.ToLower(raw), nil
}

func matchingPublishedSite(sites []domain.PublishedSite, host, sourceID string, byDomain bool) (*domain.PublishedSite, error) {
	var previous *domain.PublishedSite
	for _, existing := range sites {
		match := existing.Hostname == host
		if !byDomain {
			match = sourceID != "" && existing.SourceID == sourceID
		}
		if !match {
			continue
		}
		if previous != nil {
			return nil, fmt.Errorf("multiple publications match this folder; select one with --domain")
		}
		previous = &existing
	}
	return previous, nil
}

func publishedSiteRevision(site *domain.PublishedSite) string {
	if site == nil {
		return `"new"`
	}
	return strconv.Quote(site.StorageID())
}

// writeSiteFiles is called with sitesMu held; release drops it. The ETag
// names the revision resolved under the lock, and that revision stays pinned
// while a cold manifest is hashed unlocked, so both describe one snapshot even
// if the publication is replaced or deleted meanwhile.
func (s *Server) writeSiteFiles(w http.ResponseWriter, r *http.Request, st siteStore, key string, release func()) {
	sourceID, err := siteSourceID(r.URL.Query().Get("source_id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	label := r.URL.Query().Get("domain")
	host := ""
	if label != "" {
		host, err = s.publishedHostname(label)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	} else if sourceID == "" {
		http.Error(w, "provide domain or source_id", http.StatusBadRequest)
		return
	}
	sites, err := st.PublishedSiteMatches(r.Context(), key, host, sourceID)
	if err != nil {
		s.siteError(w, err)
		return
	}
	site, err := matchingPublishedSite(sites, host, sourceID, label != "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	data := []byte("[]\n")
	if site != nil {
		var cached bool
		if data, cached = s.siteManifests.get(site.StorageID()); !cached {
			unpin := s.pinSiteDir(filepath.Join(s.publishDir(), site.StorageID()))
			release()
			data, err = s.publishedManifest(*site)
			unpin()
		}
		if err != nil {
			s.siteError(w, err)
			return
		}
	}
	w.Header().Set("ETag", publishedSiteRevision(site))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// siteError answers a failed operation on a published site. attrs are added to
// its log record.
func (s *Server) siteError(w http.ResponseWriter, err error, attrs ...any) {
	if s.siteResourceError(w, err, attrs...) {
		return
	}
	if errors.Is(err, sqlite.ErrHostnameInUse) {
		http.Error(w, "hostname already in use", http.StatusConflict)
		return
	}
	if errors.Is(err, sql.ErrNoRows) {
		http.Error(w, "site not found", http.StatusNotFound)
		return
	}
	if s.log != nil {
		s.log.Error("published site operation failed", append([]any{"err", err}, attrs...)...)
	}
	http.Error(w, "published site operation failed", http.StatusInternalServerError)
}

func (s *Server) servePublishedSite(w http.ResponseWriter, r *http.Request, host string) bool {
	if _, known := s.siteHosts.Load(host); !known {
		return false
	}
	st, ok := s.store.(siteStore)
	if !ok {
		return false
	}
	s.sitesMu.RLock()
	locked := true
	unlock := func() {
		if locked {
			locked = false
			s.sitesMu.RUnlock()
		}
	}
	defer unlock()
	site, err := s.lookupPublishedSite(r.Context(), st, host)
	if errors.Is(err, sql.ErrNoRows) {
		return false
	}
	if err != nil {
		unlock()
		s.siteError(w, err)
		return true
	}
	// Upgrade before wrapping the writer for file stats. The presence handler
	// releases sitesMu before waiting on the socket.
	if site.WS && (r.URL.Path == publish.PresencePath || r.URL.Path == publish.PresenceScriptPath) {
		route := domain.TunnelRoute{Domain: domain.Domain{Hostname: host}}
		if !s.allowPublicRequest(route, r) {
			unlock()
			s.writePublicRejection(w, r, http.StatusTooManyRequests, "rate limit exceeded", rejectionRateLimit)
			return true
		}
		if r.URL.Path == publish.PresenceScriptPath || r.Method != http.MethodGet {
			unlock()
		}
		run := s.prepareSitePresence(w, r, site)
		unlock()
		if run != nil {
			run()
		}
		return true
	}
	stats := s.statsForSite(site.ID)
	started := time.Now()
	recorder := &siteStatsWriter{ResponseWriter: w}
	w = recorder
	defer func() {
		status := recorder.status
		if status == 0 {
			status = http.StatusOK
		}
		stats.record(domain.PublishedSiteRequest{
			Time: started.UTC(), Method: r.Method, Path: r.URL.Path, Status: status,
			DurationMS: float64(time.Since(started)) / float64(time.Millisecond), ResponseBytes: recorder.bytes,
			RejectionReason: recorder.rejectionReason,
		}, s.clientIP(r), r.UserAgent())
	}()
	route := domain.TunnelRoute{Domain: domain.Domain{Hostname: host}}
	if !s.allowPublicRequest(route, r) {
		unlock()
		s.writePublicRejection(w, r, http.StatusTooManyRequests, "rate limit exceeded", rejectionRateLimit)
		return true
	}
	s.queueDomainTouch(site.ID)
	// Keep the directory stable only until its file is open. Holding sitesMu
	// during network writes lets one stalled download block cleanup, which then
	// prevents every new publication read from acquiring the shared lock.
	publish.ServeWithOptions(w, r, filepath.Join(s.publishDir(), site.StorageID()), publish.ServeOptions{WS: site.WS, Roots: s.siteRoots, BeforeServe: unlock})
	return true
}

// siteTombstonePrefix names publication directories that were unpublished
// and await removal. Large directories are removed after releasing sitesMu.
// Tombstones are named .trash-STORAGEID-SUFFIX, outside the site_ and .upload- names that
// cleanup otherwise ages before removal.
const siteTombstonePrefix = ".trash-"

// retireSiteRevision drops the cached state of a revision the database no
// longer references. The caller holds sitesMu exclusively. Pinned readers are
// marked before caches are dropped, so a manifest or file totals they are
// still computing is not cached again (see unlessSiteDirRetired). It reports
// whether the last of those readers will remove the directory.
func (s *Server) retireSiteRevision(storageID string) bool {
	dir := filepath.Join(s.publishDir(), storageID)
	s.siteRoots.Close(dir)
	pinned := s.deferPinnedRemoval(dir)
	s.siteManifests.delete(storageID)
	return pinned
}

// deleteSite unpublishes site. The caller holds sitesMu exclusively and must
// pass the returned directory, if any, to removeSiteTombstones after
// unlocking.
//
// The database deletion commits before any file moves. A failure or crash
// before the commit leaves the publication intact; one after it leaves only
// files nothing references, which cleanup removes. Retiring files first
// would lose live content whenever the commit did not happen.
func (s *Server) deleteSite(ctx context.Context, st siteStore, site domain.PublishedSite) (string, error) {
	if err := st.DeletePublishedSite(ctx, site.APIKeyID, site.ID); err != nil {
		// Nothing is retired. Drop the cached lookup in case the outcome is
		// ambiguous, so requests consult the database again.
		s.siteLookups.invalidate(site.Hostname)
		return "", err
	}
	s.siteHosts.Delete(site.Hostname)
	s.siteLookups.invalidate(site.Hostname)
	s.closeSitePresence(site.ID)
	s.siteStats.Delete(site.ID)
	if s.retireSiteRevision(site.StorageID()) {
		return "", nil // the last pinned reader removes it
	}
	dir := filepath.Join(s.publishDir(), site.StorageID())
	tomb := filepath.Join(s.publishDir(), siteTombstonePrefix+site.StorageID()+"-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err := os.Rename(dir, tomb); errors.Is(err, os.ErrNotExist) {
		return "", nil
	} else if err != nil {
		// Unpublished all the same, and no new reader can reach it; remove
		// it in place.
		if s.log != nil {
			s.log.Warn("retire deleted site files", "site", site.ID, "err", err)
		}
		return dir, nil
	}
	return tomb, nil
}

// removeSiteTombstones deletes unpublished site directories. Call it without
// sitesMu held.
func (s *Server) removeSiteTombstones(tombs ...string) {
	for _, tomb := range tombs {
		if tomb != "" {
			s.removeRetiredSiteDir(tomb)
		}
	}
}

// tombstoneRevision returns the known storage ID a tombstone name was made
// from, .trash-ID-SUFFIX by deleteSite or .trash-ID for an aged orphan, and
// the deletion time encoded in SUFFIX, if any.
func tombstoneRevision(name string, known map[string]bool) (string, int64, bool) {
	rest, ok := strings.CutPrefix(name, siteTombstonePrefix)
	if !ok {
		return "", 0, false
	}
	if known[rest] {
		return rest, 0, true
	}
	i := strings.LastIndexByte(rest, '-')
	if i <= 0 || !known[rest[:i]] {
		return "", 0, false
	}
	at, _ := strconv.ParseInt(rest[i+1:], 36, 64)
	return rest[:i], at, true
}

// recoverSiteTombstones restores the files of published revisions that an
// earlier release retired before its deletion committed: it renamed the
// directory to a tombstone first, so a failed commit or a crash before it
// left the site published with its content awaiting removal. It returns the
// tombstones cleanup must keep because they may still hold live content.
// The caller holds sitesMu exclusively.
func (s *Server) recoverSiteTombstones(known map[string]bool, entries []os.DirEntry) map[string]bool {
	candidates := make(map[string][]string)
	for _, entry := range entries {
		// Only a real directory can hold a revision. A file or symlink with a
		// tombstone name is never promoted; cleanup reaps it like any other.
		if !entry.IsDir() {
			continue
		}
		if id, _, ok := tombstoneRevision(entry.Name(), known); ok {
			candidates[id] = append(candidates[id], entry.Name())
		}
	}
	keep := make(map[string]bool)
	for id, names := range candidates {
		dir := filepath.Join(s.publishDir(), id)
		info, err := os.Lstat(dir)
		if err == nil && info.IsDir() {
			continue // the revision is in place; these are stale copies
		}
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			// Something other than the revision occupies its path, or the
			// path cannot be inspected. Keep the copies for the operator.
			for _, name := range names {
				keep[name] = true
			}
			if s.log != nil {
				if err == nil {
					err = fmt.Errorf("not a directory: %s", info.Mode().Type())
				}
				s.log.Error("inspect published site files", "dir", dir, "err", err)
			}
			continue
		}
		// Prefer the most recent attempt; revisions are immutable, so any
		// copy holds the same files.
		slices.SortFunc(names, func(a, b string) int {
			_, atA, _ := tombstoneRevision(a, known)
			_, atB, _ := tombstoneRevision(b, known)
			return cmp.Compare(atB, atA)
		})
		if err := os.Rename(filepath.Join(s.publishDir(), names[0]), dir); err != nil {
			for _, name := range names {
				keep[name] = true
			}
			if s.log != nil {
				s.log.Error("recover published site files", "dir", dir, "err", err)
			}
			continue
		}
		keep[names[0]] = true // no longer present; nothing to remove
		if s.log != nil {
			s.log.Warn("recovered published site files from an interrupted deletion", "dir", dir)
		}
	}
	return keep
}

func (s *Server) cleanupPublishedSites(ctx context.Context) error {
	st, ok := s.store.(siteStore)
	if !ok {
		return nil
	}
	var tombs []string
	defer func() { s.removeSiteTombstones(tombs...) }() // runs after the unlock below
	s.sitesMu.Lock()
	defer s.sitesMu.Unlock()
	sites, err := st.ListPublishedSites(ctx, "")
	if err != nil {
		return err
	}
	known := make(map[string]bool, len(sites))
	for _, site := range sites {
		known[site.StorageID()] = true
	}
	entries, err := os.ReadDir(s.publishDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// Before reaping anything, put back live content an earlier release
	// moved aside ahead of a deletion that never committed.
	keep := s.recoverSiteTombstones(known, entries)
	for _, site := range sites {
		if site.ExpiresAt == nil || time.Now().Before(*site.ExpiresAt) {
			s.siteHosts.Store(site.Hostname, site)
			s.statsForSite(site.ID)
			continue
		}
		tomb, err := s.deleteSite(ctx, st, site)
		if err != nil {
			s.log.Error("delete expired site", "site", site.ID, "err", err)
		}
		tombs = append(tombs, tomb)
	}
	// Recover archives abandoned by a process crash. Recent staging directories
	// may belong to uploads still in progress, so leave those alone.
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), siteTombstonePrefix) {
			// Left by a process that stopped before removing it.
			if !keep[entry.Name()] {
				tombs = append(tombs, filepath.Join(s.publishDir(), entry.Name()))
			}
			continue
		}
		if known[entry.Name()] || (!strings.HasPrefix(entry.Name(), "site_") && !strings.HasPrefix(entry.Name(), ".upload-")) {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if time.Since(info.ModTime()) < 24*time.Hour {
			continue
		}
		dir := filepath.Join(s.publishDir(), entry.Name())
		if s.siteDirPinned(dir) {
			continue
		}
		s.siteRoots.Close(dir)
		tomb := filepath.Join(s.publishDir(), siteTombstonePrefix+entry.Name())
		if err := os.Rename(dir, tomb); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		tombs = append(tombs, tomb)
	}
	return nil
}
