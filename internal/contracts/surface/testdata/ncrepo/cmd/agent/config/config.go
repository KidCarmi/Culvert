// Package config is the agent's TOML configuration.
package config

import "culvert-maint/tomlstub"

// Config is the agent's config.toml.
type Config struct {
	AllowPeers            []string `toml:"allow_peers"`
	InterruptedSettle     string   `toml:"interrupted_settle"`
	ResumeInterruptedGate *bool    `toml:"resume_interrupted_gate"`
	RuntimeRecovery       string   `toml:"runtime_recovery"`
	LogRetentionDays      int      `toml:"log_retention_days"`
}

// Load decodes the agent configuration.
func Load(text string) (*Config, error) {
	var c Config
	if err := tomlstub.Decode(text, &c); err != nil {
		return nil, err
	}
	return &c, nil
}
