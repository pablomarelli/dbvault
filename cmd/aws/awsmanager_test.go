package aws

import (
	"errors"
	"testing"

	"vault/cmd/provider"
)

func TestAWSProviderGetCredentials(t *testing.T) {
	secrets := map[string]string{
		"env-secrets": `{"RDS_USERNAME":"postgres","RDS_PASSWORD":"p@ss/word","MONGO_URL":"mongodb+srv://alice:s%40cret@cluster.example.net/app"}`,
		"rds-std":     `{"username":"admin","password":"rds-password"}`,
		"sqlalchemy":  `{"DATABASE_URL":"mysql+asyncmy://appuser:m%23pass@db.internal:3306/app"}`,
		"plain":       "raw-secret-value\n",
	}

	p := &Provider{
		cfg: Config{
			Environment: "sqa",
			Databases: map[string]provider.AWSDatabaseConfig{
				"rds": {
					Secret:      "env-secrets",
					UsernameKey: "RDS_USERNAME",
					PasswordKey: "RDS_PASSWORD",
					URLTemplate: "postgresql://{{username}}:{{password}}@sqa.internal:5432/{{database}}",
				},
				"mongo": {
					Secret: "env-secrets",
					URLKey: "MONGO_URL",
				},
				"std": {
					Secret: "rds-std",
				},
				"mysql": {
					Secret: "sqlalchemy",
					URLKey: "DATABASE_URL",
				},
				"plain": {
					Secret: "plain",
				},
			},
		},
		fetch: func(secretID string) (string, error) {
			v, ok := secrets[secretID]
			if !ok {
				return "", errors.New("not found")
			}
			return v, nil
		},
	}

	dbs, err := p.ListDatabases()
	if err != nil {
		t.Fatalf("ListDatabases failed: %v", err)
	}
	if len(dbs) != 5 || dbs[0].Name != "mongo" || dbs[4].Name != "std" {
		t.Fatalf("unexpected sorted databases: %+v", dbs)
	}

	creds, err := p.GetCredentials("rds")
	if err != nil {
		t.Fatalf("rds failed: %v", err)
	}
	if creds.Username != "postgres" || creds.Password != "p@ss/word" {
		t.Fatalf("unexpected rds creds: %+v", creds)
	}
	if creds.URL != "postgresql://postgres:p%40ss%2Fword@sqa.internal:5432/rds" {
		t.Fatalf("unexpected rds URL: %s", creds.URL)
	}

	mongoCreds, err := p.GetCredentials("mongo")
	if err != nil {
		t.Fatalf("mongo failed: %v", err)
	}
	if mongoCreds.Username != "alice" || mongoCreds.Password != "s@cret" {
		t.Fatalf("unexpected mongo creds: %+v", mongoCreds)
	}

	mysqlCreds, err := p.GetCredentials("mysql")
	if err != nil {
		t.Fatalf("mysql failed: %v", err)
	}
	if mysqlCreds.Username != "appuser" || mysqlCreds.Password != "m#pass" {
		t.Fatalf("unexpected mysql creds: %+v", mysqlCreds)
	}

	stdCreds, err := p.GetCredentials("std")
	if err != nil {
		t.Fatalf("std failed: %v", err)
	}
	if stdCreds.Username != "admin" || stdCreds.Password != "rds-password" {
		t.Fatalf("unexpected std creds: %+v", stdCreds)
	}

	plainCreds, err := p.GetCredentials("plain")
	if err != nil {
		t.Fatalf("plain failed: %v", err)
	}
	if plainCreds.Password != "raw-secret-value" {
		t.Fatalf("unexpected plain creds: %+v", plainCreds)
	}

	if _, err := p.GetCredentials("missing"); err == nil {
		t.Fatal("expected error for unknown db")
	}
}
