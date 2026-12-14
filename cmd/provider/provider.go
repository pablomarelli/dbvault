package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

type Database struct {
	Name        string
	Environment string
}

type Credentials struct {
	Username string
	Password string
	URL      string
}

type Provider interface {
	ListDatabases() ([]Database, error)
	GetCredentials(db string) (Credentials, error)
}

type Config struct {
	Environments map[string]EnvConfig `json:"environments"`
}

type EnvConfig struct {
	Provider  string                       `json:"provider"`
	BWItem    string                       `json:"bw_item,omitempty"`
	Profile   string                       `json:"profile,omitempty"`
	Region    string                       `json:"region,omitempty"`
	Databases map[string]AWSDatabaseConfig `json:"databases,omitempty"`
}

type AWSDatabaseConfig struct {
	Secret      string `json:"secret"`
	PasswordKey string `json:"password_key,omitempty"`
	UsernameKey string `json:"username_key,omitempty"`
	URLKey      string `json:"url_key,omitempty"`
	URLTemplate string `json:"url_template,omitempty"`
}

func DefaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".config", "dbvault", "config.json"), nil
}

func DefaultConfig() Config {
	return Config{
		Environments: map[string]EnvConfig{
			"prod": {Provider: "vault", BWItem: "vault-prod"},
		},
	}
}

func LoadConfig(path string) (Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return DefaultConfig(), nil
		}
		return Config{}, fmt.Errorf("reading config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("parsing config %s: %w", path, err)
	}
	if len(cfg.Environments) == 0 {
		return Config{}, fmt.Errorf("config %s defines no environments", path)
	}
	return cfg, nil
}

func (c Config) EnvironmentNames() []string {
	names := make([]string, 0, len(c.Environments))
	for name := range c.Environments {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}
