package cli

import (
	"path/filepath"
	"testing"

	"github.com/koltyakov/expose/internal/store/sqlite"
)

func TestAPIKeyRejectsInvalidArgumentsWithoutChangingKeys(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "keys.db")
	store, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key, err := store.CreateAPIKeyWithLimit(ctx, "example", "fixture-hash", 5)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		args []string
	}{
		{"omitted limit", []string{"set-limit", "--id", key.ID}},
		{"invalid limit", []string{"set-limit", "--id", key.ID, "--tunnel-limit=-2"}},
		{"invalid initial limit", []string{"create", "--tunnel-limit", "-2"}},
		{"extra create argument", []string{"create", "extra", "--tunnel-limit", "3"}},
		{"extra list argument", []string{"list", "extra"}},
		{"extra revoke argument", []string{"revoke", "--id", key.ID, "extra"}},
		{"extra set-limit argument", []string{"set-limit", "--id", key.ID, "--tunnel-limit", "3", "extra"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{tc.args[0], "--db", path}, tc.args[1:]...)
			if code := runAPIKeyAdmin(ctx, args); code != 2 {
				t.Errorf("exit code = %d, want 2", code)
			}
			keys, err := store.ListAPIKeys(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if len(keys) != 1 || keys[0].ID != key.ID || keys[0].RevokedAt != nil || keys[0].TunnelLimit != 5 {
				t.Fatalf("invalid command changed keys: %+v", keys)
			}
		})
	}
}

func TestAPIKeySetLimitExplicitValues(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "keys.db")
	store, err := sqlite.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	key, err := store.CreateAPIKeyWithLimit(ctx, "example", "fixture-hash", 5)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--tunnel-limit=0"}, 0},
		{[]string{"--tunnel-limit", "-1"}, -1},
		{[]string{"--tunnel-limit", "7"}, 7},
	} {
		args := append([]string{"set-limit", "--db", path, "--id", key.ID}, tc.args...)
		if code := runAPIKeyAdmin(ctx, args); code != 0 {
			t.Fatalf("%v: exit code %d", tc.args, code)
		}
		got, err := store.GetAPIKeyTunnelLimit(ctx, key.ID)
		if err != nil || got != tc.want {
			t.Fatalf("%v: limit = %d, err = %v, want %d", tc.args, got, err, tc.want)
		}
	}
}
