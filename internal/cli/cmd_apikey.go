package cli

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/koltyakov/expose/internal/auth"
	"github.com/koltyakov/expose/internal/config"
	"github.com/koltyakov/expose/internal/store/sqlite"
)

// defaultTunnelLimit caps how many tunnels one API key may hold active at
// once so a single leaked or junk key cannot register unbounded subdomains
// (each of which may trigger an ACME certificate issuance against the base
// domain's weekly quota). -1 remains available as an explicit opt-out.
const defaultTunnelLimit = 50

func runAPIKeyAdmin(ctx context.Context, args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: expose apikey <create|list|revoke|set-limit|set-admin> [flags]")
		return 2
	}
	switch args[0] {
	case "create":
		return runAPIKeyCreate(ctx, args[1:])
	case "list":
		return runAPIKeyList(ctx, args[1:])
	case "revoke":
		return runAPIKeyRevoke(ctx, args[1:])
	case "set-limit":
		return runAPIKeySetLimit(ctx, args[1:])
	case "set-admin":
		return runAPIKeySetAdmin(ctx, args[1:])
	default:
		fmt.Fprintln(os.Stderr, "unknown apikey command:", args[0])
		return 2
	}
}

func parseAPIKeyFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		err := fmt.Errorf("%s: unexpected argument %q", fs.Name(), fs.Arg(0))
		_, _ = fmt.Fprintln(fs.Output(), err)
		return err
	}
	return nil
}

func runAPIKeyCreate(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apikey-create", flag.ContinueOnError)
	var dbPath, name string
	pepper := envOr("EXPOSE_API_KEY_PEPPER", "")
	var tunnelLimit int
	var admin bool
	fs.StringVar(&dbPath, "db", defaultDBPath(), "sqlite db path")
	fs.StringVar(&name, "name", "default", "key label")
	config.SecretVar(fs, &pepper, "api-key-pepper", "hash pepper override")
	fs.IntVar(&tunnelLimit, "tunnel-limit", defaultTunnelLimit, "max active tunnels for this key (-1 = unlimited)")
	fs.BoolVar(&admin, "admin", false, "service admin key: may publish the root site and sites without expiry")
	if err := parseAPIKeyFlags(fs, args); err != nil {
		return flagParseExitCode(err, "")
	}
	if tunnelLimit < -1 {
		fmt.Fprintln(os.Stderr, "--tunnel-limit must be -1 or greater")
		return 2
	}

	store, code := openSQLiteStoreOrExit(dbPath)
	if code != 0 {
		return code
	}
	defer func() { _ = store.Close() }()

	resolvedPepper, err := resolveServerPepper(ctx, store, pepper)
	if err != nil {
		fmt.Fprintln(os.Stderr, "apikey create error:", err)
		return 1
	}

	plain, err := auth.GenerateAPIKey()
	if err != nil {
		fmt.Fprintln(os.Stderr, "generate key:", err)
		return 1
	}
	hash := auth.HashAPIKey(plain, resolvedPepper)
	rec, err := store.CreateAPIKeyWithLimit(ctx, name, hash, tunnelLimit)
	if err != nil {
		fmt.Fprintln(os.Stderr, "create key:", err)
		return 1
	}
	if admin {
		if err := store.SetAPIKeyAdmin(ctx, rec.ID, true); err != nil {
			// The key exists but is not an admin; revoke it rather than hand
			// out a key with a role the operator did not ask for.
			_ = store.RevokeAPIKey(ctx, rec.ID)
			fmt.Fprintln(os.Stderr, "create key: grant admin:", err)
			return 1
		}
	}
	fmt.Println("id:", rec.ID)
	fmt.Println("name:", rec.Name)
	fmt.Println("api_key:", plain)
	fmt.Println("tunnel_limit:", formatTunnelLimit(rec.TunnelLimit))
	if admin {
		fmt.Println("admin: true")
	}
	return 0
}

func runAPIKeyList(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apikey-list", flag.ContinueOnError)
	var dbPath string
	fs.StringVar(&dbPath, "db", defaultDBPath(), "sqlite db path")
	if err := parseAPIKeyFlags(fs, args); err != nil {
		return flagParseExitCode(err, "")
	}

	store, code := openSQLiteStoreOrExit(dbPath)
	if code != 0 {
		return code
	}
	defer func() { _ = store.Close() }()

	keys, err := store.ListAPIKeys(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "list keys:", err)
		return 1
	}
	for _, k := range keys {
		revoked := "false"
		if k.RevokedAt != nil {
			revoked = "true"
		}
		fmt.Printf("%s\t%s\trevoked=%s\ttunnel_limit=%s\tadmin=%t\tcreated=%s\n", k.ID, k.Name, revoked, formatTunnelLimit(k.TunnelLimit), k.Admin, k.CreatedAt.Format("2006-01-02T15:04:05Z"))
	}
	return 0
}

func runAPIKeyRevoke(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apikey-revoke", flag.ContinueOnError)
	var dbPath, id string
	fs.StringVar(&dbPath, "db", defaultDBPath(), "sqlite db path")
	fs.StringVar(&id, "id", "", "key id")
	if err := parseAPIKeyFlags(fs, args); err != nil {
		return flagParseExitCode(err, "")
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "missing --id")
		return 2
	}

	store, code := openSQLiteStoreOrExit(dbPath)
	if code != 0 {
		return code
	}
	defer func() { _ = store.Close() }()

	if err := store.RevokeAPIKey(ctx, id); err != nil {
		fmt.Fprintln(os.Stderr, "revoke key:", err)
		return 1
	}
	fmt.Println("revoked:", id)
	return 0
}

func defaultDBPath() string {
	return envOr("EXPOSE_DB_PATH", "./expose.db")
}

func openSQLiteStoreOrExit(dbPath string) (*sqlite.Store, int) {
	store, err := sqlite.OpenWithOptions(dbPath, sqlite.OpenOptions{
		MaxOpenConns: parseIntEnv("EXPOSE_DB_MAX_OPEN_CONNS", 10),
		MaxIdleConns: parseIntEnv("EXPOSE_DB_MAX_IDLE_CONNS", 10),
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "db error:", err)
		return nil, 1
	}
	return store, 0
}

func runAPIKeySetLimit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apikey-set-limit", flag.ContinueOnError)
	var dbPath, id string
	var tunnelLimit int
	fs.StringVar(&dbPath, "db", defaultDBPath(), "sqlite db path")
	fs.StringVar(&id, "id", "", "key id")
	fs.IntVar(&tunnelLimit, "tunnel-limit", 0, "required max active tunnels for this key (-1 = unlimited)")
	if err := parseAPIKeyFlags(fs, args); err != nil {
		return flagParseExitCode(err, "")
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "missing --id")
		return 2
	}
	var limitSet bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "tunnel-limit" {
			limitSet = true
		}
	})
	if !limitSet {
		fmt.Fprintln(os.Stderr, "missing --tunnel-limit")
		return 2
	}
	if tunnelLimit < -1 {
		fmt.Fprintln(os.Stderr, "--tunnel-limit must be -1 or greater")
		return 2
	}

	store, code := openSQLiteStoreOrExit(dbPath)
	if code != 0 {
		return code
	}
	defer func() { _ = store.Close() }()

	if err := store.SetAPIKeyTunnelLimit(ctx, id, tunnelLimit); err != nil {
		fmt.Fprintln(os.Stderr, "set tunnel limit:", err)
		return 1
	}
	fmt.Printf("updated key %s: tunnel_limit=%s\n", id, formatTunnelLimit(tunnelLimit))
	return 0
}

func runAPIKeySetAdmin(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("apikey-set-admin", flag.ContinueOnError)
	var dbPath, id string
	var admin bool
	fs.StringVar(&dbPath, "db", defaultDBPath(), "sqlite db path")
	fs.StringVar(&id, "id", "", "key id")
	fs.BoolVar(&admin, "admin", true, "grant (true) or remove (false) the service admin role")
	if err := parseAPIKeyFlags(fs, args); err != nil {
		return flagParseExitCode(err, "")
	}
	if id == "" {
		fmt.Fprintln(os.Stderr, "missing --id")
		return 2
	}

	store, code := openSQLiteStoreOrExit(dbPath)
	if code != 0 {
		return code
	}
	defer func() { _ = store.Close() }()

	if err := store.SetAPIKeyAdmin(ctx, id, admin); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			fmt.Fprintln(os.Stderr, "set admin: no active key with id", id)
			return 1
		}
		fmt.Fprintln(os.Stderr, "set admin:", err)
		return 1
	}
	fmt.Printf("updated key %s: admin=%t\n", id, admin)
	return 0
}

func formatTunnelLimit(limit int) string {
	if limit < 0 {
		return "unlimited"
	}
	return fmt.Sprintf("%d", limit)
}
