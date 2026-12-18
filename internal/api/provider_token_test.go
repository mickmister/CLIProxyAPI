package api

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/access"
	"github.com/router-for-me/CLIProxyAPI/v8/sdk/api/handlers"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

type brokerTestProvider struct {
	panicValue bool
	calls      int
	revoke     bool
}

func (*brokerTestProvider) Identifier() string { return "test-key" }
func (p *brokerTestProvider) Authenticate(_ context.Context, r *http.Request) (*access.Result, *access.AuthError) {
	if p.panicValue {
		panic("secret-provider-panic")
	}
	p.calls++
	if r.Header.Get("Authorization") != "Bearer internal-test-key" || (p.revoke && p.calls > 1) {
		return nil, access.NewInvalidCredentialError()
	}
	return &access.Result{Provider: "test-key", Principal: "internal-test-key"}, nil
}

type brokerTestStore struct{ save func(*coreauth.Auth) }

func (*brokerTestStore) List(context.Context) ([]*coreauth.Auth, error) { return nil, nil }
func (*brokerTestStore) Delete(context.Context, string) error           { return nil }
func (s *brokerTestStore) Save(_ context.Context, a *coreauth.Auth) (string, error) {
	if s.save != nil {
		s.save(a)
	}
	return "test.json", nil
}

func TestProviderTokenHTTPContract(t *testing.T) {
	for _, tc := range []struct {
		name, body, query, header string
		status                    int
		edit                      func(*Server, *brokerTestProvider)
	}{
		{"success", `{"connection":"worker"}`, "", "Bearer internal-test-key", 200, nil},
		{"no key", `{"connection":"worker"}`, "", "", 401, nil},
		{"wrong key", `{"connection":"worker"}`, "", "Bearer other", 401, nil},
		{"query key", `{"connection":"worker"}`, "?api_key=internal-test-key", "Bearer internal-test-key", 401, nil},
		{"unknown connection", `{"connection":"other"}`, "", "Bearer internal-test-key", 403, nil},
		{"extra selection", `{"connection":"worker","provider":"codex"}`, "", "Bearer internal-test-key", 400, nil},
		{"oversize", strings.Repeat("x", 4097), "", "Bearer internal-test-key", 400, nil},
		{"disabled", `{}`, "", "Bearer internal-test-key", 404, func(s *Server, _ *brokerTestProvider) { s.cfg.TokenBroker.Enabled = false }},
		{"home", `{}`, "", "Bearer internal-test-key", 503, func(s *Server, _ *brokerTestProvider) { s.cfg.Home.Enabled = true }},
		{"open inference", `{}`, "", "Bearer internal-test-key", 401, func(s *Server, _ *brokerTestProvider) { s.accessManager.SetProviders(nil) }},
		{"revoked during acquire", `{"connection":"worker"}`, "", "Bearer internal-test-key", 401, func(_ *Server, p *brokerTestProvider) { p.revoke = true }},
		{"panic", `{}`, "", "Bearer internal-test-key", 500, func(_ *Server, p *brokerTestProvider) { p.panicValue = true }},
		{"grant removed during save", `{"connection":"worker"}`, "", "Bearer internal-test-key", 403, func(s *Server, _ *brokerTestProvider) {
			s.handlers.AuthManager.SetStore(&brokerTestStore{save: func(*coreauth.Auth) { s.cfg.TokenBroker.Grants = nil }})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{TokenBroker: config.TokenBrokerConfig{Enabled: true, Connections: map[string]config.ProviderTokenConnection{"worker": {AuthID: "test.json", ClientID: "client", AccountID: "account"}}, Grants: []config.ProviderTokenGrant{{AccessProvider: "test-key", KeySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("internal-test-key"))), Connections: []string{"worker"}}}}}
			manager := coreauth.NewManager(&brokerTestStore{}, nil, nil)
			manager.RegisterExecutor(executor.NewCodexExecutor(cfg))
			_, err := manager.Register(coreauth.WithSkipPersist(context.Background()), &coreauth.Auth{ID: "test.json", FileName: "test.json", Provider: "codex", Status: coreauth.StatusActive, Attributes: map[string]string{coreauth.AttributeSourceBackend: coreauth.AuthSourceFile}, Metadata: map[string]any{"type": "codex", "account_id": "account", "use_siwc": true, "access_token": "outer-secret", "refresh_token": "outer-refresh-secret", "siwc": map[string]any{"client_id": "client", "access_token": "access-secret", "refresh_token": "refresh-secret", "id_token": "id-secret", "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}}})
			if err != nil {
				t.Fatal(err)
			}
			p := &brokerTestProvider{}
			am := access.NewManager()
			am.SetProviders([]access.Provider{p})
			s := &Server{cfg: cfg, accessManager: am, handlers: handlers.NewBaseAPIHandlers(&cfg.SDKConfig, manager), engine: gin.New()}
			if tc.edit != nil {
				tc.edit(s, p)
			}
			s.engine.POST("/v1/provider-token", s.providerToken)
			r := httptest.NewRequest(http.MethodPost, "/v1/provider-token"+tc.query, strings.NewReader(tc.body))
			if tc.header != "" {
				r.Header.Set("Authorization", tc.header)
			}
			w := httptest.NewRecorder()
			s.engine.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("status=%d want=%d: %s", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store")
			}
			for _, secret := range []string{"refresh-secret", "outer-secret", "outer-refresh-secret", "id-secret", "secret-provider-panic"} {
				if strings.Contains(w.Body.String(), secret) {
					t.Fatalf("secret leaked: %s", secret)
				}
			}
			if w.Code == 200 {
				doc := ojson.ParseBytes(w.Body.Bytes())
				if doc.Get("access_token").String() != "access-secret" || doc.Get("api").String() != "openai-responses" || doc.Get("refresh_after").String() == "" {
					t.Fatal("invalid successful response")
				}
			}
		})
	}
}
