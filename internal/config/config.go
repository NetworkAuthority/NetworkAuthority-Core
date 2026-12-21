package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

type Config struct {
	Listen          string   `json:"listen"`
	Upstream        string   `json:"upstream"`
	UpstreamNetwork string   `json:"upstream_network"`
	HealthListen    string   `json:"health_listen"`
	TimeoutSeconds  int      `json:"timeout_seconds"`
	BlockedDomains  []string `json:"blocked_domains"`
	AllowedDomains  []string `json:"allowed_domains"`
}

func Defaults() Config {
	return Config{
		Listen:          "127.0.0.1:5353",
		Upstream:        "9.9.9.9:53",
		UpstreamNetwork: "udp",
		HealthListen:    "127.0.0.1:8080",
		TimeoutSeconds:  4,
	}
}

func Load(path string) (Config, error) {
	cfg := Defaults()
	if strings.TrimSpace(path) == "" {
		return cfg, cfg.Validate()
	}

	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open config: %w", err)
	}
	defer file.Close()

	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode config: %w", err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("config must contain exactly one JSON value")
		}
		return Config{}, fmt.Errorf("read config trailer: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func (c Config) Validate() error {
	if strings.TrimSpace(c.Listen) == "" {
		return errors.New("listen address is required")
	}
	if strings.TrimSpace(c.Upstream) == "" {
		return errors.New("upstream address is required")
	}
	if c.UpstreamNetwork != "udp" && c.UpstreamNetwork != "tcp" {
		return errors.New("upstream_network must be either udp or tcp")
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 60 {
		return errors.New("timeout_seconds must be between 1 and 60")
	}
	return nil
}
