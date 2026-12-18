package auth

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

type brokerRefreshExecutor struct {
	issue6819OuterOnlyRefreshExecutor
	calls atomic.Int32
	now   time.Time
}

func (*brokerRefreshExecutor) Identifier() string { return "codex" }

func (e *brokerRefreshExecutor) Refresh(ctx context.Context, a *Auth) (*Auth, error) {
	if !IsSIWCBrokerRefresh(ctx) {
		return nil, errors.New("missing broker context")
	}
	e.calls.Add(1)
	before := a.Clone()
	a = a.Clone()
	siwc := a.Metadata["siwc"].(map[string]any)
	siwc["access_token"] = "replacement-access"
	siwc["refresh_token"] = "replacement-refresh"
	siwc["expires_at"] = e.now.Add(time.Hour).Format(time.RFC3339)
	a.CodexRefreshPatch = codex.NewCredentialRefreshPatch(before.Metadata, a.Metadata, false, true)
	return a, nil
}

func brokerFixture(now time.Time) (*Auth, config.ProviderTokenConnection) {
	return &Auth{
		ID: "broker.json", FileName: "broker.json", Provider: "codex", Status: StatusActive,
		Attributes: map[string]string{AttributeSourceBackend: AuthSourceFile},
		Metadata: map[string]any{
			"type": "codex", "account_id": "account-1", "use_siwc": true,
			"access_token": "outer-access", "refresh_token": "outer-refresh",
			"siwc": map[string]any{"client_id": "client-1", "access_token": "initial-access", "refresh_token": "initial-refresh", "expires_at": now.Add(time.Hour).Format(time.RFC3339)},
		},
	}, config.ProviderTokenConnection{AuthID: "broker.json", ClientID: "client-1", AccountID: "account-1"}
}

func TestProviderTokenConcurrentRenewalAndRestart(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	a, binding := brokerFixture(now)
	a.Metadata["siwc"].(map[string]any)["expires_at"] = now.Add(time.Minute).Format(time.RFC3339)
	var durable *Auth
	store := &callbackAuthStore{save: func(saved *Auth) error { durable = saved.Clone(); return nil }}
	m := NewManager(store, nil, nil)
	e := &brokerRefreshExecutor{now: now}
	m.RegisterExecutor(e)
	if _, err := m.Register(WithSkipPersist(context.Background()), a); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			access, err := m.exportSIWCAccess(context.Background(), binding, func() time.Time { return now })
			if err != nil {
				t.Error(err)
				return
			}
			if access.AccessToken != "replacement-access" || !access.ExpiresAt.Equal(now.Add(time.Hour)) || !access.RefreshAfter.Equal(now.Add(time.Hour-CodexSIWCRefreshLead)) {
				t.Errorf("unexpected access metadata: expiry=%v", access.ExpiresAt)
			}
		})
	}
	wg.Wait()
	if e.calls.Load() != 1 {
		t.Fatalf("refresh calls=%d, want 1", e.calls.Load())
	}
	if durable == nil || authSIWCTokenField(durable, "refresh_token") != "replacement-refresh" || durable.Metadata["access_token"] != "outer-access" {
		t.Fatal("replacement not durable or outer partition changed")
	}
	// Reconstruct the manager from its saved credential, as on server restart.
	restarted := NewManager(store, nil, nil)
	restarted.RegisterExecutor(e)
	if _, err := restarted.Register(WithSkipPersist(context.Background()), durable); err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.exportSIWCAccess(context.Background(), binding, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	if e.calls.Load() != 1 {
		t.Fatal("restart rotated a still-valid token")
	}
}

func TestProviderTokenRefusesUnsafeExports(t *testing.T) {
	now := time.Now().UTC()
	for _, tc := range []struct {
		name, code   string
		mutate       func(*Auth)
		persistError bool
	}{
		{"wrong account", "connection_unavailable", func(a *Auth) { a.Metadata["account_id"] = "other" }, false},
		{"wrong client", "connection_unavailable", func(a *Auth) { a.Metadata["siwc"].(map[string]any)["client_id"] = "other" }, false},
		{"disabled", "connection_unavailable", func(a *Auth) { a.Disabled = true }, false},
		{"remote store", "connection_unavailable", func(a *Auth) { a.Attributes[AttributeSourceBackend] = "objectstore" }, false},
		{"runtime only", "connection_unavailable", func(a *Auth) { a.Attributes["runtime_only"] = "true" }, false},
		{"save failed", "persistence_failed", func(*Auth) {}, true},
		{"refresh deferred", "refresh_deferred", func(a *Auth) {
			a.Metadata["siwc"].(map[string]any)["expires_at"] = now.Add(time.Minute).Format(time.RFC3339)
			a.RefreshFailures = 1
			a.NextRefreshAfter = now.Add(time.Minute)
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, binding := brokerFixture(now)
			tc.mutate(a)
			store := &callbackAuthStore{save: func(*Auth) error {
				if tc.persistError {
					return errors.New("secret-upstream-detail")
				}
				return nil
			}}
			m := NewManager(store, nil, nil)
			m.RegisterExecutor(&brokerRefreshExecutor{now: now})
			if _, err := m.Register(WithSkipPersist(context.Background()), a); err != nil {
				t.Fatal(err)
			}
			access, err := m.exportSIWCAccess(context.Background(), binding, func() time.Time { return now })
			var safe *ProviderTokenError
			if access != nil || !errors.As(err, &safe) || safe.Code != tc.code {
				t.Fatalf("access present=%v err=%v want=%s", access != nil, err, tc.code)
			}
		})
	}
}
