package sqlite

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

func TestAPIKeyAdminRole(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	key, err := st.CreateAPIKey(ctx, "ops", "hash-ops")
	if err != nil {
		t.Fatal(err)
	}
	if admin, err := st.IsAPIKeyAdmin(ctx, key.ID); err != nil || admin {
		t.Fatalf("new key admin = %v, %v; want false", admin, err)
	}
	if err := st.SetAPIKeyAdmin(ctx, key.ID, true); err != nil {
		t.Fatal(err)
	}
	if admin, err := st.IsAPIKeyAdmin(ctx, key.ID); err != nil || !admin {
		t.Fatalf("granted key admin = %v, %v; want true", admin, err)
	}
	keys, err := st.ListAPIKeys(ctx)
	if err != nil || len(keys) != 1 || !keys[0].Admin {
		t.Fatalf("list = %+v, %v", keys, err)
	}
	if err := st.SetAPIKeyAdmin(ctx, "k_missing", true); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("missing key: %v", err)
	}
	// Revoked keys lose the role and cannot be changed.
	if err := st.RevokeAPIKey(ctx, key.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.IsAPIKeyAdmin(ctx, key.ID); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked key: %v", err)
	}
	if err := st.SetAPIKeyAdmin(ctx, key.ID, false); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("revoked key update: %v", err)
	}
}
