package aws

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"vault/cmd/provider"
)

type Provider struct {
	cfg   Config
	fetch func(secretID string) (string, error)
}

func NewProvider(cfg Config) *Provider {
	return &Provider{
		cfg: cfg,
		fetch: func(secretID string) (string, error) {
			return fetchSecretCLI(cfg.Profile, cfg.Region, secretID)
		},
	}
}

func (p *Provider) ListDatabases() ([]provider.Database, error) {
	if len(p.cfg.Databases) == 0 {
		return nil, fmt.Errorf("no databases configured for AWS environment %q", p.cfg.Environment)
	}
	names := make([]string, 0, len(p.cfg.Databases))
	for name := range p.cfg.Databases {
		names = append(names, name)
	}
	sort.Strings(names)

	dbs := make([]provider.Database, 0, len(names))
	for _, name := range names {
		dbs = append(dbs, provider.Database{Name: name, Environment: p.cfg.Environment})
	}
	return dbs, nil
}

func (p *Provider) GetCredentials(db string) (provider.Credentials, error) {
	entry, ok := p.cfg.Databases[db]
	if !ok {
		return provider.Credentials{}, fmt.Errorf("database %q not configured in environment %q", db, p.cfg.Environment)
	}
	if entry.Secret == "" {
		return provider.Credentials{}, fmt.Errorf("database %q has empty secret id", db)
	}

	raw, err := p.fetch(entry.Secret)
	if err != nil {
		return provider.Credentials{}, err
	}
	return parseSecret(raw, db, entry)
}

func parseSecret(raw, db string, entry provider.AWSDatabaseConfig) (provider.Credentials, error) {
	var fields map[string]any
	if err := json.Unmarshal([]byte(raw), &fields); err != nil {
		if entry.URLKey == "" && entry.PasswordKey == "" {
			return provider.Credentials{Password: strings.TrimSpace(raw)}, nil
		}
		return provider.Credentials{}, fmt.Errorf("secret %q is not valid JSON: %w", entry.Secret, err)
	}

	if entry.URLKey != "" {
		rawURL, ok := stringField(fields, entry.URLKey)
		if !ok || rawURL == "" {
			return provider.Credentials{}, fmt.Errorf("key %q not found in secret %q", entry.URLKey, entry.Secret)
		}
		parsed, err := url.Parse(rawURL)
		if err != nil {
			return provider.Credentials{}, fmt.Errorf("invalid URL in key %q: %w", entry.URLKey, err)
		}
		var user, pass string
		if parsed.User != nil {
			user = parsed.User.Username()
			pass, _ = parsed.User.Password()
		}
		if pass == "" {
			return provider.Credentials{}, fmt.Errorf("no password in URL key %q", entry.URLKey)
		}
		return provider.Credentials{
			Username: user,
			Password: pass,
			URL:      rawURL,
		}, nil
	}

	passKey := entry.PasswordKey
	if passKey == "" {
		passKey = "password"
	}
	password, ok := stringField(fields, passKey)
	if !ok || password == "" {
		return provider.Credentials{}, fmt.Errorf("key %q not found in secret %q", passKey, entry.Secret)
	}

	userKey := entry.UsernameKey
	if userKey == "" {
		userKey = "username"
	}
	username, _ := stringField(fields, userKey)

	var fullURL string
	if entry.URLTemplate != "" {
		replacer := strings.NewReplacer(
			"{{username}}", url.QueryEscape(username),
			"{{password}}", url.QueryEscape(password),
			"{{database}}", db,
		)
		fullURL = replacer.Replace(entry.URLTemplate)
	}

	return provider.Credentials{
		Username: username,
		Password: password,
		URL:      fullURL,
	}, nil
}

func stringField(fields map[string]any, key string) (string, bool) {
	v, ok := fields[key]
	if !ok || v == nil {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}
