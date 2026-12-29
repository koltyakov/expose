package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/domain"
	"github.com/koltyakov/expose/internal/publish"
)

type pubWatchTiming struct {
	Poll, Debounce, Stats, Retry, Verify time.Duration
	// StatsIdle caps the backoff for unchanged stats; Stats resumes on change.
	StatsIdle time.Duration
	// PollIdle caps the polling interval while notifications are unavailable
	// and nothing changes; Poll resumes on any change.
	PollIdle time.Duration
	// NotifyRetry is the first delay before re-creating file notifications
	// after they failed; it doubles up to a minute while they keep failing.
	NotifyRetry time.Duration
}

func (t pubWatchTiming) defaults() pubWatchTiming {
	if t.Poll <= 0 {
		t.Poll = 250 * time.Millisecond
	}
	if t.Debounce <= 0 {
		t.Debounce = 200 * time.Millisecond
	}
	if t.Stats <= 0 {
		t.Stats = time.Second
	}
	if t.StatsIdle < t.Stats {
		t.StatsIdle = 5 * t.Stats
	}
	if t.Retry <= 0 {
		t.Retry = time.Second
	}
	if t.Verify <= 0 {
		t.Verify = 5 * time.Minute
	}
	if t.PollIdle < t.Poll {
		t.PollIdle = max(t.Poll, 2*time.Second)
	}
	if t.NotifyRetry <= 0 {
		t.NotifyRetry = 2 * time.Second
	}
	return t
}

const pubWatchNotifyRetryMax = time.Minute

// newPubWatchNotifierFunc is replaced in tests to observe re-creation.
var newPubWatchNotifierFunc = newPubWatchNotifier

type pubWatchStatus struct {
	Folder, State, StatsError string
	PublishError              string
	LastPublished             time.Time
	Diff                      publish.FileDiff
	Syncing                   bool
	SyncFrame                 int
	SyncPercent               int
}

var pubWatchSyncFrames = []rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")

type pubWatchFileStats struct {
	Files int   `json:"files"`
	Bytes int64 `json:"bytes"`
}

type pubWatchChanges struct {
	New       pubWatchFileStats `json:"new"`
	Updated   pubWatchFileStats `json:"updated"`
	Deleted   pubWatchFileStats `json:"deleted"`
	Unchanged pubWatchFileStats `json:"unchanged"`
}

type pubWatchEvent struct {
	Type    string                     `json:"type"`
	Time    time.Time                  `json:"time"`
	Site    *domain.PublishedSite      `json:"site,omitempty"`
	Stats   *domain.PublishedSiteStats `json:"stats,omitempty"`
	Changes *pubWatchChanges           `json:"changes,omitempty"`
	Message string                     `json:"message,omitempty"`
}

type pubWatchUpdate struct {
	kind      string
	message   string
	result    pubUploadResult
	snapshot  map[string]os.FileInfo
	stats     domain.PublishedSiteStats
	roundTrip time.Duration
	percent   int
	err       error
}

func samePubSnapshot(a, b map[string]os.FileInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for name, current := range a {
		previous, exists := b[name]
		if !exists || current.Size() != previous.Size() || !current.ModTime().Equal(previous.ModTime()) || current.Mode() != previous.Mode() || !os.SameFile(current, previous) || !reflect.DeepEqual(pubFileChangeTime(current), pubFileChangeTime(previous)) {
			return false
		}
	}
	return true
}

// New editor placeholders do not trigger comparisons until they have content.
// Keep published empty files so truncations and deletions are still detected.
func filterPubWatchSnapshot(snapshot map[string]os.FileInfo, published map[string]bool) {
	for name, info := range snapshot {
		if info.Size() == 0 && !published[name] {
			delete(snapshot, name)
		}
	}
}

// Unix change times usually catch writes that preserve size and modification time.
// Multiple writes within a filesystem clock tick can still have identical metadata;
// the watch loop periodically compares content to cover those collisions.
// FileInfo.Sys is platform-specific; other platforms use the portable fields.
func pubFileChangeTime(info os.FileInfo) any {
	value := reflect.ValueOf(info.Sys())
	if value.Kind() == reflect.Pointer && !value.IsNil() {
		value = value.Elem()
	}
	if value.Kind() == reflect.Struct {
		for _, name := range []string{"Ctim", "Ctimespec", "Ctime"} {
			field := value.FieldByName(name)
			if field.IsValid() && field.CanInterface() {
				return field.Interface()
			}
		}
	}
	return nil
}

// watchPublishedSite owns all terminal output. HTTP workers report through a
// channel so stats continue refreshing while an upload is in progress.
func watchPublishedSite(parent context.Context, client *http.Client, opts pubUploadOptions, initial pubUploadResult, baseline map[string]os.FileInfo, out io.Writer, interactive, jsonOutput bool, timing pubWatchTiming) error {
	timing = timing.defaults()
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer func() { cancel(); workers.Wait() }()
	status := pubWatchStatus{Folder: opts.Folder, State: "Watching for changes", LastPublished: time.Now(), Diff: initial.Diff}
	display := pubStatsDisplay{out: out, interactive: interactive && !jsonOutput, watch: &status}
	defer display.close()
	encoder := json.NewEncoder(out)
	emit := func(event pubWatchEvent) error {
		event.Time = time.Now().UTC()
		return encoder.Encode(event)
	}
	emitPublished := func(result pubUploadResult) error {
		diff := result.Diff
		return emit(pubWatchEvent{Type: "published", Site: &result.Site, Changes: &pubWatchChanges{
			New: pubWatchFileStats{diff.Added, diff.AddedBytes}, Updated: pubWatchFileStats{diff.Updated, diff.UpdatedBytes},
			Deleted: pubWatchFileStats{diff.Deleted, diff.DeletedBytes}, Unchanged: pubWatchFileStats{diff.Unchanged, diff.UnchangedBytes},
		}})
	}
	if jsonOutput {
		if err := emitPublished(initial); err != nil {
			return err
		}
	} else {
		if err := writePublishedSiteResult(out, initial.Site, opts.Server, interactive && os.Getenv("NO_COLOR") == ""); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(out, "Watching %s for local changes. Ctrl+C stops watching; the site stays hosted.\n", config.SanitizeTerminalString(opts.Folder)); err != nil {
			return err
		}
	}
	opts.Full, opts.SkipUnchanged, opts.ExpectedSiteID, opts.Progress = false, true, initial.Site.ID, nil
	opts.IgnoreNewEmpty = true
	published := pubPublishedPaths(initial.Files)
	filterPubWatchSnapshot(baseline, published)
	events := make(chan pubWatchUpdate, 16)
	send := func(event pubWatchUpdate) {
		select {
		case events <- event:
		case <-ctx.Done():
		}
	}
	statsClient := *client
	statsClient.Timeout = 10 * time.Second
	statsBusy, uploadBusy := false, false
	var syncTicker *time.Ticker
	var syncTicks <-chan time.Time
	defer func() {
		if syncTicker != nil {
			syncTicker.Stop()
		}
	}()
	startStats := func() {
		statsBusy = true
		workers.Add(1)
		go func() {
			defer workers.Done()
			started := time.Now()
			stats, err := fetchPublishedStats(ctx, &statsClient, opts.Endpoint+"/"+url.PathEscape(initial.Site.ID)+"/stats", opts.Key)
			if err == nil && stats.Site.ID != initial.Site.ID {
				err = pubStatsHTTPError{status: http.StatusNotFound}
			}
			send(pubWatchUpdate{kind: "stats", stats: stats, roundTrip: time.Since(started), err: err})
		}()
	}
	startUpload := func(snapshot map[string]os.FileInfo) {
		uploadBusy = true
		status.PublishError = ""
		status.Syncing, status.SyncFrame = true, 0
		status.SyncPercent = -1
		if display.interactive {
			syncTicker = time.NewTicker(100 * time.Millisecond)
			syncTicks = syncTicker.C
		}
		status.State = "Publishing local changes"
		uploadOpts := opts
		if !jsonOutput {
			uploadOpts.Progress = &pubProgress{out: io.Discard, interactive: true, notifyUpload: func(percent int) {
				send(pubWatchUpdate{kind: "sync", percent: percent})
			}, notify: func(text string) {
				// Progress can be dropped; completion events must be delivered.
				select {
				case events <- pubWatchUpdate{kind: "progress", message: text}:
				default:
				}
			}}
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			result, err := uploadPublishedSite(ctx, client, uploadOpts)
			send(pubWatchUpdate{kind: "publish", result: result, snapshot: snapshot, err: err})
		}()
	}
	var lastStats *domain.PublishedSiteStats
	var lastRoundTrip time.Duration
	redraw := func() error {
		if !jsonOutput && interactive && lastStats != nil {
			return display.render(*lastStats, lastRoundTrip)
		}
		return nil
	}
	reportError := func(err error) error {
		text := config.SanitizeTerminalString(err.Error())
		if jsonOutput {
			return emit(pubWatchEvent{Type: "error", Message: text})
		}
		if !interactive || lastStats == nil {
			_, err = fmt.Fprintln(out, "Watch:", text)
			return err
		}
		return redraw()
	}
	poll := time.NewTicker(timing.Poll)
	defer poll.Stop()
	var changes <-chan fsnotify.Event
	var notifyErrors <-chan error
	// Without notifications the loop polls. It re-creates the notifier after
	// a clean snapshot, backing off while that keeps failing, and stretches
	// the polling interval toward PollIdle while nothing changes.
	var notifier *pubWatchNotifier
	var notifyBackoff time.Duration
	var notifyRetryAt, notifyStartedAt time.Time
	idlePoll := timing.Poll
	scheduleNotifyRetry := func(now time.Time) {
		notifyBackoff = min(max(2*notifyBackoff, timing.NotifyRetry), pubWatchNotifyRetryMax)
		notifyRetryAt = now.Add(notifyBackoff)
	}
	startNotifications := func(now time.Time) {
		if notifier = newPubWatchNotifierFunc(ctx, opts); notifier != nil {
			changes, notifyErrors = notifier.Events, notifier.Errors
			notifyStartedAt = now
			idlePoll = timing.Poll
			return
		}
		scheduleNotifyRetry(now)
	}
	stopNotifications := func() {
		if changes != nil {
			changes, notifyErrors = nil, nil
			_ = notifier.Close()
			poll.Reset(timing.Poll) // polling is now the only change detector
			now := time.Now()
			if now.Sub(notifyStartedAt) > pubWatchNotifyRetryMax {
				notifyBackoff = 0 // it worked for a while: retry promptly
			}
			scheduleNotifyRetry(now)
		}
	}
	startNotifications(time.Now())
	defer stopNotifications()
	scanPending := true // include changes between the initial upload and watch setup
	var nextScan time.Time
	// Stats are requested again only after each response, sooner while they change.
	statsPoll := time.NewTimer(timing.Stats)
	statsPoll.Stop()
	defer statsPoll.Stop()
	statsPace := pubStatsPacer{base: timing.Stats, idle: timing.StatsIdle}
	observed := baseline
	nextVerify := time.Now().Add(timing.Verify)
	var changedAt, nextRetry time.Time
	// With working notifications and nothing pending, sleep until the next
	// fallback scan, verification or retry instead of every Poll interval.
	// A notification restores the fast interval.
	pollDelay := func(now time.Time) time.Duration {
		if changes == nil || scanPending || uploadBusy {
			return timing.Poll
		}
		wake := nextScan
		if opts.Staged == nil && nextVerify.Before(wake) {
			wake = nextVerify
		}
		if !nextRetry.IsZero() && nextRetry.Before(wake) {
			wake = nextRetry
		}
		return max(timing.Poll, wake.Sub(now))
	}
	retryDelay := timing.Retry
	scanError, uploadError := "", ""
	startStats()
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-changes:
			if !ok {
				stopNotifications()
				continue
			}
			changed, err := notifier.changed(e)
			scanPending = scanPending || changed
			if changed {
				poll.Reset(timing.Poll)
			}
			if err != nil {
				stopNotifications()
			}
		case err := <-notifyErrors:
			// Fall back to polling on any watcher error or channel closure.
			_ = err
			stopNotifications()
		case <-syncTicks:
			status.SyncFrame = (status.SyncFrame + 1) % len(pubWatchSyncFrames)
			if err := redraw(); err != nil {
				return err
			}
		case <-statsPoll.C:
			if !statsBusy {
				startStats()
			}
		case <-poll.C:
			now := time.Now()
			verify := !uploadBusy && opts.Staged == nil && !now.Before(nextVerify)
			if changes != nil && !scanPending && !verify && now.Before(nextScan) {
				poll.Reset(pollDelay(now))
				continue
			}
			scanPending = false
			nextScan = now.Add(10 * time.Second)
			var snapshot map[string]os.FileInfo
			var err error
			// Queue staged object IDs while keeping the upload source immutable.
			if opts.Staged != nil && uploadBusy {
				err = opts.Staged.observe(ctx)
			} else {
				snapshot, err = opts.watchSnapshot(ctx)
			}
			if err != nil {
				scanPending = true
				poll.Reset(timing.Poll)
				if !uploadBusy {
					status.State = "Waiting for valid local files: " + err.Error()
				}
				if scanError != err.Error() {
					scanError = err.Error()
					if err := reportError(err); err != nil {
						return err
					}
				}
				continue
			}
			if opts.Staged != nil && uploadBusy {
				continue
			}
			if changes == nil && !now.Before(notifyRetryAt) {
				startNotifications(now)
			}
			filterPubWatchSnapshot(snapshot, published)
			if scanError != "" {
				scanError = ""
				if !uploadBusy {
					status.State = "Watching for changes"
					if err := redraw(); err != nil {
						return err
					}
				}
			}
			if !samePubSnapshot(snapshot, observed) {
				observed, changedAt = snapshot, time.Now()
				nextRetry, retryDelay = time.Time{}, timing.Retry
				idlePoll = timing.Poll
			}
			dirty := !samePubSnapshot(snapshot, baseline)
			// A periodic content comparison catches
			// same-size, same-timestamp saves, including coarse filesystem clocks.
			// Staged sources already compare Git object identities.
			scanPending = dirty && !uploadBusy
			if scanPending {
				poll.Reset(timing.Poll) // debounce or retry the pending change
			}
			if !uploadBusy && (dirty || verify) && (!dirty || time.Since(changedAt) >= timing.Debounce) && !time.Now().Before(nextRetry) {
				scanPending = false
				startUpload(snapshot)
				poll.Reset(timing.Poll) // staged sources observe the index while uploading
				if err := redraw(); err != nil {
					return err
				}
			} else if changes == nil && !scanPending && !uploadBusy {
				// Polling only and nothing pending: slow down until a change.
				poll.Reset(idlePoll)
				idlePoll = min(idlePoll*3/2, timing.PollIdle)
			}
		case event := <-events:
			if ctx.Err() != nil {
				return nil
			}
			switch event.kind {
			case "sync":
				status.SyncPercent = event.percent
				if err := redraw(); err != nil {
					return err
				}
			case "progress":
				text, _, _ := strings.Cut(event.message, "\n")
				if text != pubChangeHeading {
					status.State = text
				}
				if !interactive && !strings.HasPrefix(text, "Archiving:") && !strings.HasPrefix(text, "Uploading:") {
					if _, err := fmt.Fprintln(out, event.message); err != nil {
						return err
					}
				}
				if err := redraw(); err != nil {
					return err
				}
			case "publish":
				scanPending = true
				poll.Reset(timing.Poll)
				uploadBusy = false
				status.Syncing = false
				status.SyncPercent = -1
				if syncTicker != nil {
					syncTicker.Stop()
					syncTicker, syncTicks = nil, nil
				}
				if event.err != nil {
					var httpErr pubHTTPError
					terminal := errors.As(event.err, &httpErr) && (httpErr.status == 401 || httpErr.status == 403 || httpErr.status == 404 || httpErr.status == 410)
					status.State = "Publish failed; retrying: " + event.err.Error()
					if terminal {
						status.State = "Watch stopped: " + event.err.Error()
					} else if httpErr.resourceLimit() {
						status.PublishError = httpErr.Error()
						status.State = "Waiting for changes"
					}
					if event.err.Error() != uploadError {
						uploadError = event.err.Error()
						if err := reportError(event.err); err != nil {
							return err
						}
					}
					if terminal {
						return event.err
					}
					if httpErr.resourceLimit() {
						// Skip retries for this snapshot. Saves made during the
						// upload and the next periodic verification still compare
						// against the actual server listing.
						baseline = event.snapshot
						nextVerify = time.Now().Add(timing.Verify)
						nextRetry, retryDelay = time.Time{}, timing.Retry
						continue
					}
					nextRetry = time.Now().Add(retryDelay)
					retryDelay = min(retryDelay*2, 10*time.Second)
					if err := redraw(); err != nil {
						return err
					}
					continue
				}
				// Use the pre-upload snapshot. A save during the upload must trigger
				// another comparison, not be mistaken for already-published content.
				published = pubPublishedPaths(event.result.Files)
				filterPubWatchSnapshot(event.snapshot, published)
				baseline = event.snapshot
				nextVerify = time.Now().Add(timing.Verify)
				uploadError, nextRetry, retryDelay = "", time.Time{}, timing.Retry
				status.State = "Watching for changes"
				if event.result.Uploaded {
					// New content changes the stats; show them promptly.
					statsPace.reset()
					if !statsBusy {
						statsPoll.Reset(timing.Stats)
					}
					status.LastPublished = time.Now()
					// Count committed changes for the whole watch session. Comparisons
					// and failed uploads must not replace or inflate these totals.
					status.Diff.Added += event.result.Diff.Added
					status.Diff.AddedBytes += event.result.Diff.AddedBytes
					status.Diff.Updated += event.result.Diff.Updated
					status.Diff.UpdatedBytes += event.result.Diff.UpdatedBytes
					status.Diff.Deleted += event.result.Diff.Deleted
					status.Diff.DeletedBytes += event.result.Diff.DeletedBytes
					if jsonOutput {
						if err := emitPublished(event.result); err != nil {
							return err
						}
					} else if _, err := fmt.Fprintln(out, "Published local changes."); err != nil {
						return err
					}
				}
				if err := redraw(); err != nil {
					return err
				}
			case "stats":
				statsBusy = false
				if event.err != nil {
					statsPace.reset()
					statsPoll.Reset(timing.Stats)
					var httpErr pubStatsHTTPError
					if errors.As(event.err, &httpErr) && httpErr.status < 500 && httpErr.status != http.StatusTooManyRequests {
						status.StatsError = event.err.Error()
						if err := reportError(event.err); err != nil {
							return err
						}
						return event.err
					}
					status.StatsError = "Stats connection interrupted; reconnecting"
					if err := reportError(event.err); err != nil {
						return err
					}
					continue
				}
				status.StatsError = ""
				lastStats, lastRoundTrip = &event.stats, event.roundTrip
				statsPoll.Reset(statsPace.next(event.stats))
				if jsonOutput {
					if err := emit(pubWatchEvent{Type: "stats", Stats: lastStats}); err != nil {
						return err
					}
				} else if err := display.render(*lastStats, lastRoundTrip); err != nil {
					return err
				}
			}
		}
	}
}
