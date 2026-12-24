package apps

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pressly/goose/v3"
	"github.com/stretchr/testify/require"
)

func TestNativeRedirectValidation(t *testing.T) {
	for _, raw := range []string{"myapp://auth/callback", "com.example.app:/oauth2redirect", "app+v1.test:/path?x=1", "https://example.com/cb", "http://[::1]/cb"} {
		t.Run(raw, func(t *testing.T) { require.NoError(t, ValidateRedirectURI(raw)) })
	}
	for _, raw := range []string{"MyApp://auth/cb", "app:opaque", "app:////path", "app:/path#", "app:/path?state=x", "app:/path?x=%zz", "app:/path\x00", "app:/" + string([]byte{0xff}), "app:/" + strings.Repeat("x", 2048), "/relative", "https:///path", "app://user@host/cb", "javascript://host/cb", "data://host/cb", "vbscript://host/cb", "blob://host/cb", "file:///path", "about://host/cb", "ftp://host/cb", "ws://host/cb", "wss://host/cb", "mailto://host/cb", "tel://host/cb"} {
		t.Run(raw, func(t *testing.T) { require.ErrorIs(t, ValidateRedirectURI(raw), ErrInvalid) })
	}
}

func TestMatchRedirectURI(t *testing.T) {
	cases := []struct {
		registered, candidate string
		match                 bool
	}{
		{"com.example:/cb", "com.example:/cb", true},
		{"com.example:/cb", "com.example:/other", false},
		{"https://localhost/cb", "https://localhost:123/cb", false},
		{"http://example.com/cb", "http://example.com:123/cb", false},
		{"http://localhost/cb?x=%2F", "http://localhost:1/cb?x=%2F", true},
		{"http://localhost/cb", "http://localhost:65535/cb", true},
		{"http://127.0.0.1/cb", "http://127.0.0.1:8000/cb", true},
		{"http://[::1]/cb", "http://[::1]:8000/cb", true},
		{"http://localhost/cb", "http://127.0.0.1:8000/cb", false},
		{"http://localhost/cb", "http://localhost:0/cb", false},
		{"http://localhost/cb", "http://localhost:65536/cb", false},
		{"http://localhost/cb", "http://localhost:/cb", false},
		{"http://localhost:/cb", "http://localhost:123/cb", false},
		{"http://localhost:80/cb", "http://localhost:123/cb", false},
		{"http://localhost/cb", "http://localhost:123/other", false},
		{"http://localhost/%63b", "http://localhost:123/cb", false},
		{"http://localhost/cb?x=1", "http://localhost:123/cb?x=2", false},
		{"http://localhost/cb", "http://localhost:123/cb?code=x", false},
	}
	for _, tc := range cases {
		t.Run(tc.registered+" -> "+tc.candidate, func(t *testing.T) {
			require.Equal(t, tc.match, MatchRedirectURI([]string{tc.registered}, tc.candidate))
		})
	}
}

func TestAuthMethodsMigrationAndConsoleReconciliation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "apps.sqlite")
	db, err := sql.Open("sqlite", path)
	require.NoError(t, err)
	migrations, err := goose.NewProvider(goose.DialectSQLite3, db, os.DirFS("migrations"), goose.WithDisableGlobalRegistry(true))
	require.NoError(t, err)
	_, err = migrations.UpTo(t.Context(), 4)
	require.NoError(t, err)
	for _, row := range []struct {
		id, owner string
		system    int
	}{{"product", "owner", 0}, {"console", "console", 1}} {
		_, err = db.ExecContext(t.Context(), `INSERT INTO apps (id, owner_id, system, name, enabled, redirect_uris, providers, created_at, updated_at) VALUES (?, ?, ?, ?, 1, '["https://example.com/cb"]', '["google"]', 1, 1)`, row.id, row.owner, row.system, row.id)
		require.NoError(t, err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO platform_state (id, initial_admin_email, console_app_id) VALUES (1, 'admin@example.com', 'console')`)
	require.NoError(t, err)
	_, err = migrations.Up(t.Context())
	require.NoError(t, err)
	store := &Store{db: db}
	for _, id := range []string{"product", "console"} {
		app, err := store.Get(t.Context(), id)
		require.NoError(t, err)
		require.Equal(t, []string{AuthMethodSecret}, app.AuthMethods)
	}
	_, err = db.ExecContext(t.Context(), `UPDATE apps SET auth_methods = '["pkce"]' WHERE id = 'console'`)
	require.NoError(t, err)
	console, err := store.ProvisionConsole(t.Context(), "https://example.com/cb", []string{"google"})
	require.NoError(t, err)
	require.Equal(t, []string{AuthMethodSecret}, console.App.AuthMethods)
	_, err = migrations.Down(t.Context())
	require.NoError(t, err)
	var name string
	require.NoError(t, db.QueryRowContext(t.Context(), `SELECT name FROM apps WHERE id = 'product'`).Scan(&name))
	require.Equal(t, "product", name)
	require.NoError(t, db.Close())
}
