package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	coreauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

func brokerGrant(cfg *config.Config, provider, key, connection string) (config.ProviderTokenConnection, bool) {
	if cfg == nil || !cfg.TokenBroker.Enabled || cfg.Home.Enabled || cfg.TokenBroker.Validate() != nil {
		return config.ProviderTokenConnection{}, false
	}
	sum := sha256.Sum256([]byte(key))
	hash := hex.EncodeToString(sum[:])
	for _, grant := range cfg.TokenBroker.Grants {
		if grant.AccessProvider == provider && grant.KeySHA256 == hash && slices.Contains(grant.Connections, connection) {
			binding, ok := cfg.TokenBroker.Connections[connection]
			return binding, ok
		}
	}
	return config.ProviderTokenConnection{}, false
}

func (s *Server) providerToken(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	// Recover locally before Gin's global recovery can dump request headers or
	// an executor panic value containing provider credentials.
	defer func() {
		if recovered := recover(); recovered != nil {
			if recovered == http.ErrAbortHandler {
				panic(recovered)
			}
			c.AbortWithStatus(http.StatusInternalServerError)
		}
	}()
	fail := func(status int, code string) { c.JSON(status, gin.H{"error": gin.H{"code": code}}) }
	cfg := s.getConfig()
	if cfg == nil || !cfg.TokenBroker.Enabled {
		fail(404, "token_broker_disabled")
		return
	}
	if cfg.Home.Enabled {
		fail(503, "unsupported_deployment")
		return
	}
	// Reject all query parameters to avoid alternate key sources, URL logging,
	// or caller-controlled endpoint/credential selection.
	header := c.GetHeader("Authorization")
	parts := strings.Fields(header)
	if s.accessManager == nil || len(c.Request.Header.Values("Authorization")) != 1 || len(parts) != 2 ||
		!strings.EqualFold(parts[0], "Bearer") || c.Request.URL.RawQuery != "" ||
		c.GetHeader("X-API-Key") != "" || c.GetHeader("X-Goog-Api-Key") != "" {
		fail(401, "invalid_broker_credentials")
		return
	}
	identity, authErr := s.accessManager.Authenticate(c.Request.Context(), c.Request)
	if authErr != nil || identity == nil || identity.Principal != parts[1] {
		fail(401, "invalid_broker_credentials")
		return
	}
	body, errRead := io.ReadAll(io.LimitReader(c.Request.Body, 4097))
	if errRead != nil || len(body) > 4096 || !ojson.ValidBytes(body) {
		fail(400, "invalid_request")
		return
	}
	request := ojson.ParseBytes(body)
	if !request.IsObject() || len(request.Map()) != 1 || request.Get("connection").Type != ojson.String {
		fail(400, "invalid_request")
		return
	}
	connection := request.Get("connection").String()
	binding, allowed := brokerGrant(cfg, identity.Provider, identity.Principal, connection)
	if !allowed {
		fail(403, "connection_not_granted")
		return
	}
	if s.handlers == nil || s.handlers.AuthManager == nil {
		fail(503, "connection_unavailable")
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 45*time.Second)
	defer cancel()
	access, errAcquire := s.handlers.AuthManager.ExportSIWCAccess(ctx, binding)
	if errAcquire != nil {
		code := "acquisition_failed"
		var safe *coreauth.ProviderTokenError
		if errors.As(errAcquire, &safe) {
			code = safe.Code
			if !safe.RetryAt.IsZero() {
				c.Header("Retry-After", strconv.Itoa(max(1, int(math.Ceil(time.Until(safe.RetryAt).Seconds())))))
			}
		}
		fail(503, code)
		return
	}
	// Recheck hot-reloaded grants after network acquisition. A request admitted
	// under an old connection must not export after that grant was removed.
	latest, stillAllowed := brokerGrant(s.getConfig(), identity.Provider, identity.Principal, connection)
	if !stillAllowed || latest != binding {
		fail(403, "connection_not_granted")
		return
	}
	currentIdentity, currentAuthErr := s.accessManager.Authenticate(c.Request.Context(), c.Request)
	if currentAuthErr != nil || currentIdentity == nil || currentIdentity.Provider != identity.Provider || currentIdentity.Principal != identity.Principal {
		fail(401, "invalid_broker_credentials")
		return
	}
	if ctx.Err() != nil {
		fail(503, "acquisition_canceled")
		return
	}
	doc := ojson.NewDocString(`{}`)
	for key, value := range map[string]string{
		"connection": connection, "access_token": access.AccessToken, "token_type": "Bearer",
		"expires_at":      access.ExpiresAt.UTC().Format(time.RFC3339Nano),
		"refresh_after":   access.RefreshAfter.UTC().Format(time.RFC3339Nano),
		"credential_kind": "siwc", "api": "openai-responses", "api_base": "https://api.openai.com/v1",
	} {
		if errSet := doc.Set(key, value); errSet != nil {
			fail(500, "response_failed")
			return
		}
	}
	c.Data(http.StatusOK, "application/json", doc.Bytes())
}
