package main

import (
	"os"

	"example.com/culvert/yamlstub"
)

// FileConfig is the proxy's startup YAML.
type FileConfig struct {
	LogLevel string `yaml:"log_level"`
	Cluster  struct {
		LeaseTTL int `yaml:"lease_ttl_seconds"`
	} `yaml:"cluster"`
}

func loadConfig(path string) (FileConfig, error) {
	var cfg FileConfig
	b, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	return cfg, yamlstub.Unmarshal(b, &cfg)
}
