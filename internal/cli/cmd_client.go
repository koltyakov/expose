package cli

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/koltyakov/expose/internal/access"
	"github.com/koltyakov/expose/internal/client"
	"github.com/koltyakov/expose/internal/client/settings"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/debughttp"
	ilog "github.com/koltyakov/expose/internal/log"
	"github.com/koltyakov/expose/internal/selfupdate"
	"github.com/koltyakov/expose/internal/versionutil"
)

const defaultClientPingInterval = 30 * time.Second

func runHTTP(ctx context.Context, args []string) int {
	args = config.NormalizeProtectFlagArgs(args)
	// Accept both `http 3000 --domain=myapp` and flags before the port.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), args[0])
	}

	fs := flag.NewFlagSet("http", flag.ContinueOnError)
	profile := ""
	fs.StringVar(&profile, "profile", "", "Saved login profile (default when omitted)")
	serverURL := envOr("EXPOSE_DOMAIN", "")
	apiKey := envOr("EXPOSE_API_KEY", "")
	transport := strings.TrimSpace(envOr("EXPOSE_TRANSPORT", ""))
	name := ""
	protectMode := ""
	port := parseIntEnv("EXPOSE_PORT", 0)
	fs.IntVar(&port, "port", port, "Local HTTP port on 127.0.0.1")
	fs.StringVar(&name, "domain", name, "Requested public subdomain (e.g. myapp)")
	fs.StringVar(&protectMode, "protect", protectMode, "Protect this tunnel; modes: form (default), basic or upstream-basic")
	fs.StringVar(&serverURL, "server", serverURL, "Server URL (e.g. https://example.com)")
	config.SecretVar(fs, &apiKey, "api-key", "API key")
	fs.StringVar(&transport, "transport", transport, "Tunnel transport: ws|quic")
	output := registerClientOutputFlags(fs)
	if err := fs.Parse(args); err != nil {
		return flagParseExitCode(err, "http command error:")
	}
	if output.envErr != nil {
		fmt.Fprintln(os.Stderr, "http command error:", output.envErr)
		return 2
	}

	rest := fs.Args()
	if len(rest) > 1 {
		fmt.Fprintln(os.Stderr, "http command error: expected a single port, e.g. `expose http 3000`")
		return 2
	}
	if len(rest) == 1 {
		p, err := strconv.Atoi(strings.TrimSpace(rest[0]))
		if err != nil {
			fmt.Fprintln(os.Stderr, "http command error: invalid port:", rest[0])
			return 2
		}
		port = p
	}
	if port <= 0 || port > 65535 {
		fmt.Fprintln(os.Stderr, "http command error: missing or invalid port (1..65535)")
		return 2
	}

	clientArgs := []string{"--port", strconv.Itoa(port)}
	if profile != "" {
		clientArgs = append(clientArgs, "--profile", profile)
	}
	clientArgs = appendFlagIfNotEmpty(clientArgs, "--domain", name)
	// Do not turn environment credentials into explicit overrides of a profile.
	if profile == "" || cliFlagPassed(args, "server") {
		clientArgs = appendFlagIfNotEmpty(clientArgs, "--server", serverURL)
	}
	if profile == "" || cliFlagPassed(args, "api-key") {
		clientArgs = appendFlagIfNotEmpty(clientArgs, "--api-key", apiKey)
	}
	clientArgs = appendFlagIfNotEmpty(clientArgs, "--transport", transport)
	if strings.TrimSpace(protectMode) != "" {
		// One argument: a bare --protect is rewritten to --protect=form, which
		// would leave the mode as a positional and end flag parsing there.
		clientArgs = append(clientArgs, "--protect="+protectMode)
	}
	clientArgs = append(clientArgs, output.args()...)
	return runClient(ctx, clientArgs)
}

func runStatic(ctx context.Context, args []string) int {
	args = config.NormalizeProtectFlagArgs(args)
	// Accept both `static ./dist --domain=myapp` and flags before the directory.
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		args = append(append([]string{}, args[1:]...), args[0])
	}
	preEnvServer, preEnvAPIKey := capturePreDotEnv()
	dotEnvKeys := loadClientEnvFromDotEnv(".env")

	fs := flag.NewFlagSet("static", flag.ContinueOnError)
	profile := ""
	fs.StringVar(&profile, "profile", "", "Saved login profile (default when omitted)")
	serverURL := envOr("EXPOSE_DOMAIN", "")
	apiKey := envOr("EXPOSE_API_KEY", "")
	transport := strings.TrimSpace(envOr("EXPOSE_TRANSPORT", ""))
	name := ""
	protectMode := ""
	folders := false
	spa := false
	root := "."
	var allowPatterns stringListFlag
	fs.StringVar(&root, "dir", root, "Local directory to serve")
	fs.StringVar(&name, "domain", name, "Requested public subdomain (e.g. myapp)")
	fs.StringVar(&protectMode, "protect", protectMode, "Protect this tunnel; modes: form (default) or basic")
	fs.BoolVar(&folders, "folders", folders, "Allow directory listings when no index.html is present")
	fs.BoolVar(&spa, "spa", spa, "Fallback unresolved GET/HEAD routes to /index.html")
	fs.StringVar(&serverURL, "server", serverURL, "Server URL (e.g. https://example.com)")
	config.SecretVar(fs, &apiKey, "api-key", "API key")
	fs.StringVar(&transport, "transport", transport, "Tunnel transport: ws|quic")
	fs.Var(&allowPatterns, "allow", "Allow blocked static paths matching a glob pattern (repeatable, e.g. .well-known/**)")
	output := registerClientOutputFlags(fs)
	if err := fs.Parse(args); err != nil {
		return flagParseExitCode(err, "static command error:")
	}
	if output.envErr != nil {
		fmt.Fprintln(os.Stderr, "static command error:", output.envErr)
		return 2
	}

	rest := fs.Args()
	if len(rest) > 1 {
		fmt.Fprintln(os.Stderr, "static command error: expected at most one directory, e.g. `expose static ./public`")
		return 2
	}
	if len(rest) == 1 {
		root = rest[0]
	}
	absRoot, err := resolveStaticRoot(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static command error:", err)
		return 2
	}

	cfg := newStaticClientConfig(serverURL, apiKey, transport, name, protectMode)
	cfg.Profile = profile
	output.apply(&cfg)
	cfg.WAFIgnorePaths = commaSeparatedValues(envOr("EXPOSE_WAF_IGNORE_PATHS", ""))
	cfg.Name = config.NormalizeTunnelSubdomain(cfg.Name)
	cfg.User = strings.TrimSpace(cfg.User)
	if cfg.User == "" {
		cfg.User = "admin"
	}
	cfg.Transport = strings.ToLower(strings.TrimSpace(cfg.Transport))
	if cfg.Transport == "" {
		cfg.Transport = "ws"
	}
	switch cfg.Transport {
	case "ws", "quic":
	default:
		fmt.Fprintln(os.Stderr, "static command error: transport must be one of: ws, quic")
		return 2
	}
	if cfg.Name == "" {
		hostname, _ := os.Hostname()
		cfg.Name = defaultStaticSubdomain(client.ResolveMachineID(hostname), absRoot)
	}
	if err := config.ValidateTunnelSubdomain(cfg.Name); err != nil {
		fmt.Fprintln(os.Stderr, "static command error:", err)
		return 2
	}
	cfg.Password = strings.TrimSpace(cfg.Password)
	mode, err := access.NormalizeMode(cfg.ProtectMode)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static command error:", err)
		return 2
	}
	if mode == access.ModeUpstreamBasic {
		fmt.Fprintln(os.Stderr, "static command error: upstream-basic requires an upstream application with Basic Auth")
		return 2
	}
	cfg.ProtectMode = mode
	if cfg.Password != "" && cfg.ProtectMode == "" {
		cfg.ProtectMode = access.ModeForm
	}
	cfg.Protect = cfg.ProtectMode != ""
	if len(cfg.Password) > 256 {
		fmt.Fprintln(os.Stderr, "static command error: password must be at most 256 characters")
		return 2
	}

	src := captureClientCredSources(args, dotEnvKeys, preEnvServer, preEnvAPIKey)
	if err := resolveClientCredentials(ctx, &cfg, src); err != nil {
		fmt.Fprintln(os.Stderr, "client config error:", err)
		return 2
	}
	if err := promptClientPasswordIfNeeded(ctx, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "client config error:", err)
		return 2
	}

	staticSrv, port, err := startStaticFileServer(ctx, absRoot, staticServerOptions{
		AllowPatterns: allowPatterns.values(),
		AllowFolders:  folders,
		SPA:           spa,
		Unprotected:   !cfg.Protect,
	}, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "static command error:", err)
		return 2
	}
	defer func() { _ = staticSrv.Close() }()

	cfg.LocalPort = port
	cfg.DisplayLocalAddr = "static:" + absRoot
	return runConfiguredClient(ctx, cfg)
}

func newStaticClientConfig(serverURL, apiKey, transport, name, protectMode string) config.ClientConfig {
	return config.ClientConfig{
		ServerURL:             serverURL,
		APIKey:                apiKey,
		Transport:             transport,
		User:                  envOr("EXPOSE_USER", "admin"),
		Password:              envOr("EXPOSE_PASSWORD", ""),
		Protect:               strings.TrimSpace(protectMode) != "",
		ProtectMode:           protectMode,
		Name:                  name,
		Timeout:               30 * time.Second,
		PingInterval:          defaultClientPingInterval,
		MaxConcurrentForwards: parseIntEnv("EXPOSE_MAX_CONCURRENT_FORWARDS", 128),
		PprofListen:           strings.TrimSpace(envOr("EXPOSE_PPROF_LISTEN", "")),
	}
}

func runTunnel(ctx context.Context, args []string) int {
	return runClient(ctx, args)
}

func runClientLogin(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("client-login", flag.ContinueOnError)
	profile := ""
	fs.StringVar(&profile, "profile", "", "Saved login profile (default when omitted)")
	serverURL := envOr("EXPOSE_DOMAIN", "")
	apiKey := envOr("EXPOSE_API_KEY", "")
	fs.StringVar(&serverURL, "server", serverURL, "Server URL (e.g. https://example.com)")
	config.SecretVar(fs, &apiKey, "api-key", "API key")
	if err := fs.Parse(args); err != nil {
		return flagParseExitCode(err, "")
	}
	path, err := settings.ProfilePath(profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "client login error:", err)
		return 2
	}
	serverURL = strings.TrimSpace(serverURL)
	apiKey = strings.TrimSpace(apiKey)
	canPrompt := isInteractiveInput()
	reader := bufio.NewReader(os.Stdin)
	var missing bool
	serverURL, missing, err = resolveRequiredValueContext(ctx, reader, serverURL, canPrompt, "Server host or URL: ")
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "client login canceled")
			return 130
		}
		fmt.Fprintln(os.Stderr, "client login error:", err)
		return 1
	}
	if missing {
		fmt.Fprintln(os.Stderr, "client login error: missing --server (or EXPOSE_DOMAIN)")
		return 2
	}

	apiKey, missing, err = resolveRequiredValueContext(ctx, reader, apiKey, canPrompt, "API key: ")
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "client login canceled")
			return 130
		}
		fmt.Fprintln(os.Stderr, "client login error:", err)
		return 1
	}
	if missing {
		fmt.Fprintln(os.Stderr, "client login error: missing --api-key (or EXPOSE_API_KEY)")
		return 2
	}

	if serverURL == "" || apiKey == "" {
		fmt.Fprintln(os.Stderr, "client login error: server and api key are required")
		return 2
	}
	normalizedServerURL, err := normalizeServerURL(serverURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "client login error:", err)
		return 2
	}
	if err := settings.SaveProfile(profile, settings.Credentials{
		ServerURL: normalizedServerURL,
		APIKey:    apiKey,
	}); err != nil {
		fmt.Fprintln(os.Stderr, "client login error:", err)
		return 1
	}
	fmt.Println("saved:", path)
	return 0
}

func runClient(ctx context.Context, args []string) int {
	preEnvServer, preEnvAPIKey := capturePreDotEnv()
	dotEnvKeys := loadClientEnvFromDotEnv(".env")

	cfg, err := config.ParseClientFlags(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "client config error:", err)
		return 2
	}
	src := captureClientCredSources(args, dotEnvKeys, preEnvServer, preEnvAPIKey)
	if err := resolveClientCredentials(ctx, &cfg, src); err != nil {
		fmt.Fprintln(os.Stderr, "client config error:", err)
		return 2
	}
	if err := promptClientPasswordIfNeeded(ctx, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, "client config error:", err)
		return 2
	}
	return runConfiguredClient(ctx, cfg)
}

func runConfiguredClient(ctx context.Context, cfg config.ClientConfig) int {
	var logger *slog.Logger
	var display *client.Display
	displayCleanup := func() {}
	c := client.New(cfg, nil) // logger set below
	c.SetVersion(Version)

	if isInteractiveOutput() && ilog.NormalizeFormat(cfg.LogFormat) != ilog.FormatJSON {
		// NO_COLOR (https://no-color.org) disables styling; the live dashboard
		// still redraws in place.
		display = client.NewDisplay(os.Getenv("NO_COLOR") == "")
		cleaned := false
		displayCleanup = func() {
			if cleaned || display == nil {
				return
			}
			cleaned = true
			display.Cleanup()
		}
		defer displayCleanup()
		c.SetDisplay(display)
		c.SetTrafficSink(display)
		logger = ilog.NewStderr("warn")
	} else {
		logger = ilog.NewFormat(cfg.LogLevel, cfg.LogFormat)
	}
	c.SetLogger(logger)
	if err := debughttp.StartPprofServer(ctx, cfg.PprofListen, logger, "client"); err != nil {
		fmt.Fprintln(os.Stderr, "client config error: pprof:", err)
		return 2
	}

	// Auto-update when EXPOSE_AUTOUPDATE=true. The client checks in the
	// background while it connects; an applied update ends Run with
	// client.ErrAutoUpdated.
	if autoUpdateActive(logger) {
		selfupdate.SweepStaleUpdates() // work left by an interrupted update; quick
		c.SetAutoUpdate(true)
		c.SetSkipStartupUpdateCheck(autoUpdateStartedByUpdate())
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	hotkeyCleanup := func() {}
	hotkeyCh := (<-chan byte)(nil)
	if display != nil && isInteractiveInput() {
		ch, cleanup, err := startClientHotkeyListener()
		if err != nil {
			logger.Debug("client hotkeys disabled", "err", err)
		} else {
			hotkeyCh = ch
			hotkeyCleanup = cleanup
			defer hotkeyCleanup()
		}
	}

	runDone := make(chan error, 1)
	go func() {
		runDone <- c.Run(runCtx)
	}()

	type manualUpdateResult struct {
		result *selfupdate.Result
		err    error
	}
	manualUpdateDone := make(chan manualUpdateResult, 1)
	updateBusy := false
	restartAfterClientExit := false

	for {
		select {
		case err := <-runDone:
			if restartAfterClientExit {
				hotkeyCleanup()
				displayCleanup()
				return restartProcess(logger)
			}
			if errors.Is(err, client.ErrAutoUpdated) {
				hotkeyCleanup()
				displayCleanup()
				return restartProcess(logger)
			}
			if err != nil {
				if display == nil && ilog.NormalizeFormat(cfg.LogFormat) == ilog.FormatJSON {
					// Also record the fatal error in the NDJSON stream scripts
					// and agents already parse for "tunnel ready".
					logger.Error("client stopped", "err", err.Error())
				}
				fmt.Fprintln(os.Stderr, "client error:", err)
				return 1
			}
			return 0
		case key := <-hotkeyCh:
			if key == clientHotkeyToggleSessionDetailsByte {
				display.ToggleSessionDetails()
				continue
			}
			if updateBusy {
				if display != nil {
					display.ShowInfo("Update already in progress...")
				}
				continue
			}
			updateBusy = true
			if display != nil {
				display.ShowInfo("Checking for updates...")
			}
			go func() {
				checkCtx, cancel := context.WithTimeout(runCtx, 2*time.Minute)
				defer cancel()
				result, err := selfupdate.CheckAndApply(checkCtx, Version)
				manualUpdateDone <- manualUpdateResult{result: result, err: err}
			}()
		case res := <-manualUpdateDone:
			updateBusy = false
			if res.err != nil {
				msg := "Update failed: " + res.err.Error()
				if display != nil {
					display.ShowWarning(msg)
				}
				logger.Warn("manual update failed", "err", res.err)
				continue
			}
			if res.result == nil || !res.result.Updated {
				if display != nil {
					display.ShowInfo("Already up to date.")
				}
				continue
			}
			latest := versionutil.EnsureVPrefix(res.result.LatestVersion)
			if display != nil {
				display.ShowInfo("Update applied (" + latest + "); restarting...")
			}
			restartAfterClientExit = true
			cancelRun()
		}
	}
}

type stringListFlag struct {
	items []string
}

func (f *stringListFlag) String() string {
	if f == nil || len(f.items) == 0 {
		return ""
	}
	return strings.Join(f.items, ",")
}

func (f *stringListFlag) Set(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return errors.New("value cannot be empty")
	}
	f.items = append(f.items, value)
	return nil
}

func (f *stringListFlag) values() []string {
	if f == nil || len(f.items) == 0 {
		return nil
	}
	out := make([]string, len(f.items))
	copy(out, f.items)
	return out
}

func commaSeparatedValues(value string) []string {
	var out []string
	for part := range strings.SplitSeq(value, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// mergeClientSettingsWithSources fills missing credentials from the saved
// settings file and reports where each one came from. Callers must not use
// it directly: go through resolveClientCredentials so the provenance is
// always trust-checked before the API key is sent anywhere.
func mergeClientSettingsWithSources(cfg *config.ClientConfig, src clientCredSources) (clientCredSources, error) {
	hasInlineCreds := hasNonEmpty(cfg.ServerURL) && hasNonEmpty(cfg.APIKey)
	if !hasInlineCreds || cfg.Profile != "" {
		if err := loadStoredClientSettings(cfg, &src); err != nil {
			return src, err
		}
	}
	normalized, err := normalizeServerURL(cfg.ServerURL)
	if err != nil {
		return src, err
	}
	cfg.ServerURL = normalized
	return src, nil
}

func hasNonEmpty(v string) bool {
	return strings.TrimSpace(v) != ""
}

func missingClientCredentialsError(cause error) error {
	const message = "missing client credentials. run `expose login`, or set EXPOSE_DOMAIN and EXPOSE_API_KEY"
	if cause == nil {
		return errors.New(message)
	}
	return fmt.Errorf("%s: %w", message, cause)
}

func normalizeServerURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("missing server URL")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Scheme != "https" {
		return "", errors.New("server URL must use https")
	}
	if strings.TrimSpace(u.Host) == "" {
		return "", errors.New("server URL must include host")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u.String(), nil
}

// clientOutputFlags are the log options shared by `http` and `static`. Their
// defaults come from EXPOSE_LOG_LEVEL, EXPOSE_LOG_REQUESTS and
// EXPOSE_LOG_FORMAT, so flags only override the environment.
type clientOutputFlags struct {
	level        string
	requests     bool
	json         bool
	readyTimeout time.Duration
	envErr       error // invalid EXPOSE_* default, reported after parsing
}

func registerClientOutputFlags(fs *flag.FlagSet) *clientOutputFlags {
	o := &clientOutputFlags{
		level:    envOr("EXPOSE_LOG_LEVEL", "info"),
		requests: envRequestLogs(),
		json:     ilog.NormalizeFormat(envOr("EXPOSE_LOG_FORMAT", "")) == ilog.FormatJSON,
	}
	fs.StringVar(&o.level, "log-level", o.level, "Log level when output is not a terminal: debug|info|warn|error")
	fs.BoolVar(&o.requests, "log-requests", o.requests, "Log each forwarded request when output is not a terminal")
	fs.BoolVar(&o.json, "json", o.json, "Print JSON log lines instead of the terminal dashboard")
	o.readyTimeout, o.envErr = parseDurationEnv("EXPOSE_READY_TIMEOUT", 0)
	fs.DurationVar(&o.readyTimeout, "ready-timeout", o.readyTimeout, "Exit with an error if no tunnel is ready within this duration (0 retries forever)")
	return o
}

func (o *clientOutputFlags) args() []string {
	return []string{"--log-level", o.level, "--log-requests=" + strconv.FormatBool(o.requests), "--json=" + strconv.FormatBool(o.json), "--ready-timeout=" + o.readyTimeout.String()}
}

func (o *clientOutputFlags) apply(cfg *config.ClientConfig) {
	cfg.LogLevel = strings.ToLower(strings.TrimSpace(o.level))
	cfg.OmitRequestLogs = !o.requests
	cfg.ReadyTimeout = o.readyTimeout
	cfg.LogFormat = ilog.FormatText
	if o.json {
		cfg.LogFormat = ilog.FormatJSON
	}
}
