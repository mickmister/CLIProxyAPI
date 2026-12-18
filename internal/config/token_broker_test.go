package config

import (
	"strings"
	"testing"
)

func TestProviderTokenConfigValidation(t *testing.T) {
	valid := func() TokenBrokerConfig {
		return TokenBrokerConfig{
			Enabled:     true,
			Connections: map[string]ProviderTokenConnection{"worker": {AuthID: "auth.json", ClientID: "client", AccountID: "account"}},
			Grants:      []ProviderTokenGrant{{AccessProvider: "config-api-key", KeySHA256: strings.Repeat("a", 64), Connections: []string{"worker"}}},
		}
	}
	for _, tc := range []struct {
		name  string
		edit  func(*TokenBrokerConfig)
		valid bool
	}{
		{"valid", func(*TokenBrokerConfig) {}, true},
		{"missing grants", func(c *TokenBrokerConfig) { c.Grants = nil }, false},
		{"missing binding", func(c *TokenBrokerConfig) { c.Connections["worker"] = ProviderTokenConnection{AuthID: "auth.json"} }, false},
		{"unknown connection", func(c *TokenBrokerConfig) { c.Grants[0].Connections = []string{"other"} }, false},
		{"raw key", func(c *TokenBrokerConfig) { c.Grants[0].KeySHA256 = "raw-key" }, false},
		{"missing provider", func(c *TokenBrokerConfig) { c.Grants[0].AccessProvider = "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := valid()
			tc.edit(&c)
			if err := c.Validate(); (err == nil) != tc.valid {
				t.Fatalf("Validate()=%v", err)
			}
		})
	}
	if err := (TokenBrokerConfig{}).Validate(); err != nil {
		t.Fatal(err)
	}
}
