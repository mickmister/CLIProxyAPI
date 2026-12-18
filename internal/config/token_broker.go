package config

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// TokenBrokerConfig is disabled unless explicitly enabled. Key hashes identify
// grants; the access manager still authenticates the actual internal key.
type TokenBrokerConfig struct {
	Enabled     bool                               `yaml:"enabled" json:"enabled"`
	Connections map[string]ProviderTokenConnection `yaml:"connections" json:"connections"`
	Grants      []ProviderTokenGrant               `yaml:"grants" json:"grants"`
}

// ProviderTokenConnection pins both the file-backed credential and its SIWC registration.
type ProviderTokenConnection struct {
	AuthID    string `yaml:"auth-id" json:"auth-id"`
	ClientID  string `yaml:"client-id" json:"client-id"`
	AccountID string `yaml:"account-id" json:"account-id"`
}

type ProviderTokenGrant struct {
	AccessProvider string   `yaml:"access-provider" json:"access-provider"`
	KeySHA256      string   `yaml:"key-sha256" json:"key-sha256"`
	Connections    []string `yaml:"connections" json:"connections"`
}

func (cfg TokenBrokerConfig) Validate() error {
	if cfg.Enabled && (len(cfg.Connections) == 0 || len(cfg.Grants) == 0) {
		return fmt.Errorf("token broker requires connections and explicit grants")
	}
	for name, binding := range cfg.Connections {
		if name == "" || len(name) > 100 || strings.TrimSpace(name) != name || strings.ContainsAny(name, "/\\\r\n\t ") ||
			strings.TrimSpace(binding.AuthID) == "" || strings.TrimSpace(binding.ClientID) == "" || strings.TrimSpace(binding.AccountID) == "" {
			return fmt.Errorf("invalid token broker connection")
		}
	}
	for _, grant := range cfg.Grants {
		hash, errDecode := hex.DecodeString(grant.KeySHA256)
		if errDecode != nil || len(hash) != 32 || strings.ToLower(grant.KeySHA256) != grant.KeySHA256 ||
			strings.TrimSpace(grant.AccessProvider) == "" || len(grant.Connections) == 0 {
			return fmt.Errorf("invalid token broker grant")
		}
		for _, name := range grant.Connections {
			if _, ok := cfg.Connections[name]; !ok {
				return fmt.Errorf("token broker grant references unknown connection")
			}
		}
	}
	return nil
}
