package auth

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
)

// ProviderTokenError deliberately contains no upstream diagnostic or credential.
type ProviderTokenError struct {
	Code    string
	RetryAt time.Time
}

func (e *ProviderTokenError) Error() string { return e.Code }

// ProviderAccess is not serializable as an Auth or as a generic diagnostic.
type ProviderAccess struct {
	AccessToken  string    `json:"-"`
	ExpiresAt    time.Time `json:"-"`
	RefreshAfter time.Time `json:"-"`
}

type siwcBrokerKey struct{}
type siwcBrokerRequest struct {
	binding config.ProviderTokenConnection
	now     func() time.Time
}

// IsSIWCBrokerRefresh confines a broker acquisition to the SIWC partition. It
// must not rotate an unrelated outer Codex grant just because it is also due.
func IsSIWCBrokerRefresh(ctx context.Context) bool {
	return ctx != nil && ctx.Value(siwcBrokerKey{}) != nil
}

// ValidateSIWCBrokerBinding rechecks identity after an executor reloads disk
// credentials and before it submits a rotating provider refresh grant.
func ValidateSIWCBrokerBinding(ctx context.Context, a *Auth) error {
	if ctx != nil {
		if request, ok := ctx.Value(siwcBrokerKey{}).(siwcBrokerRequest); ok {
			return checkSIWCBrokerBinding(a, request.binding)
		}
	}
	return nil
}

func checkSIWCBrokerBinding(a *Auth, binding config.ProviderTokenConnection) error {
	if a == nil || a.ID != binding.AuthID || a.Provider != "codex" || a.AuthKind() != AuthKindOAuth ||
		a.AuthSourceKind() != AuthSourceFile || a.Disabled || a.Status == StatusDisabled || !IsCodexUseSIWC(a) ||
		binding.ClientID == "" || binding.AccountID == "" || authSIWCTokenField(a, "client_id") != binding.ClientID ||
		a.Metadata["account_id"] != binding.AccountID || strings.EqualFold(strings.TrimSpace(a.Attributes["runtime_only"]), "true") {
		return &ProviderTokenError{Code: "connection_unavailable"}
	}
	return nil
}

// prepareSIWCBrokerRefresh runs INSIDE the existing refresh lock. Concurrent
// acquisitions therefore reuse the first caller's replacement instead of
// sequentially rotating the same grant again.
func prepareSIWCBrokerRefresh(ctx context.Context, a *Auth) (bool, error) {
	r, ok := ctx.Value(siwcBrokerKey{}).(siwcBrokerRequest)
	if !ok {
		return false, nil
	}
	if err := checkSIWCBrokerBinding(a, r.binding); err != nil {
		return false, err
	}
	now := r.now()
	expiry, known := a.SIWCRealExpirationTime()
	if known && a.CodexSIWCStatus(now) == SIWCStatusValid && expiry.After(now.Add(CodexSIWCRefreshLead)) {
		return true, nil
	}
	if a.RejectedSIWCRefreshToken != "" && a.RejectedSIWCRefreshToken == authSIWCTokenField(a, "refresh_token") {
		return false, &ProviderTokenError{Code: "reconnect_required"}
	}
	if a.RefreshError != nil && a.RefreshError.Code == "refresh_outcome_unknown" {
		return false, &ProviderTokenError{Code: "refresh_recovery_required"}
	}
	if authSIWCTokenField(a, "refresh_token") == "" {
		return false, &ProviderTokenError{Code: "reconnect_required"}
	}
	if earliest, ok := a.SIWCEarliestRefreshTime(); ok && earliest.After(now) {
		return false, &ProviderTokenError{Code: "refresh_deferred", RetryAt: earliest}
	}
	if a.RefreshFailures > 0 && a.NextRefreshAfter.After(now) {
		return false, &ProviderTokenError{Code: "refresh_deferred", RetryAt: a.NextRefreshAfter}
	}
	return false, nil
}

// ExportSIWCAccess acquires or renews access without exposing refresh/ID tokens.
// Only standalone, file-backed connections are supported. Call this same
// operation again near RefreshAfter; callers never refresh the provider grant.
func (m *Manager) ExportSIWCAccess(ctx context.Context, binding config.ProviderTokenConnection) (*ProviderAccess, error) {
	return m.exportSIWCAccess(ctx, binding, time.Now)
}

func (m *Manager) exportSIWCAccess(ctx context.Context, binding config.ProviderTokenConnection, now func() time.Time) (*ProviderAccess, error) {
	if m == nil || m.HomeEnabled() || shouldSkipPersist(ctx) {
		return nil, &ProviderTokenError{Code: "connection_unavailable"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	ctx = context.WithValue(ctx, siwcBrokerKey{}, siwcBrokerRequest{binding: binding, now: now})
	a, err := m.refreshAuthForRequestAtVersion(ctx, binding.AuthID, "", 0, 0)
	if err != nil {
		var safe *ProviderTokenError
		if errors.As(err, &safe) {
			return nil, safe
		}
		return nil, &ProviderTokenError{Code: "refresh_failed"}
	}
	if err = ctx.Err(); err != nil {
		return nil, &ProviderTokenError{Code: "acquisition_canceled"}
	}
	// Freeze a current snapshot against deletion/rebinding and save the latest
	// replacement before exporting. Ordinary refresh permits non-fatal store
	// failures; broker success must not make that durability claim.
	release, err := m.lockAuthMutationContext(ctx, binding.AuthID)
	if err != nil {
		return nil, &ProviderTokenError{Code: "acquisition_canceled"}
	}
	defer release()
	m.mu.Lock()
	defer m.mu.Unlock()
	current := m.auths[binding.AuthID]
	if current == nil || a == nil || current.RegistrationEpoch != a.RegistrationEpoch {
		return nil, &ProviderTokenError{Code: "connection_changed"}
	}
	if err = checkSIWCBrokerBinding(current, binding); err != nil {
		return nil, err
	}
	expiry, known := current.SIWCRealExpirationTime()
	if !known || current.CodexSIWCStatus(now()) != SIWCStatusValid || !expiry.After(now().Add(CodexSIWCRefreshLead)) {
		return nil, &ProviderTokenError{Code: "insufficient_validity"}
	}
	if m.store == nil {
		return nil, &ProviderTokenError{Code: "persistence_unavailable"}
	}
	if err = m.persistLocked(ctx, current); err != nil {
		return nil, &ProviderTokenError{Code: "persistence_failed"}
	}
	// A store can merge disk credentials while saving: validate the resulting
	// snapshot again rather than returning the pre-save token.
	if err = checkSIWCBrokerBinding(current, binding); err != nil {
		return nil, err
	}
	expiry, known = current.SIWCRealExpirationTime()
	if !known || current.CodexSIWCStatus(now()) != SIWCStatusValid || !expiry.After(now().Add(CodexSIWCRefreshLead)) {
		return nil, &ProviderTokenError{Code: "insufficient_validity"}
	}
	return &ProviderAccess{AccessToken: authSIWCTokenField(current, "access_token"), ExpiresAt: expiry, RefreshAfter: expiry.Add(-CodexSIWCRefreshLead)}, nil
}
