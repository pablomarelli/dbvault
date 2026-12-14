package main

import (
	"fmt"
	"os"
	"path/filepath"

	awsprovider "vault/cmd/aws"
	"vault/cmd/provider"
	vaultprovider "vault/cmd/vault"

	"github.com/atotto/clipboard"
	"github.com/ktr0731/go-fuzzyfinder"
	"github.com/spf13/cobra"
)

var (
	version = "dev"
	commit  = "none"
	date    = "unknown"
)

var (
	envFlag       string
	dbFlag        string
	stdoutFlag    bool
	urlFlag       bool
	setNvimDBFlag bool
)

func selectEnvironment(environments []string) (string, error) {
	index, err := fuzzyfinder.Find(environments, func(i int) string {
		return environments[i]
	})
	if err != nil {
		return "", err
	}
	return environments[index], nil
}

func selectDatabase(databases []provider.Database) (provider.Database, error) {
	index, err := fuzzyfinder.Find(
		databases,
		func(i int) string {
			return fmt.Sprintf("%s (%s)", databases[i].Name, databases[i].Environment)
		},
		fuzzyfinder.WithPreviewWindow(func(i, w, h int) string {
			if i == -1 {
				return ""
			}
			return fmt.Sprintf("Database: %s\nEnvironment: %s\n", databases[i].Name, databases[i].Environment)
		}),
	)
	if err != nil {
		return provider.Database{}, err
	}
	return databases[index], nil
}

func newProvider(env string, cfg provider.EnvConfig, nonInteractive bool) (provider.Provider, error) {
	switch cfg.Provider {
	case "", "vault":
		return vaultprovider.NewProvider(env, cfg.BWItem, nonInteractive), nil
	case "aws":
		return awsprovider.NewProvider(awsprovider.Config{
			Environment: env,
			Profile:     cfg.Profile,
			Region:      cfg.Region,
			Databases:   cfg.Databases,
		}), nil
	default:
		return nil, fmt.Errorf("unknown provider %q for environment %q", cfg.Provider, env)
	}
}

func getNvimDBPath() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, ".config", "dbqueries", "connections.json"), nil
}

var credentialsCmd = &cobra.Command{
	Use:           "dbvault",
	Short:         "Retrieve database credentials from Vault or AWS Secrets Manager",
	Version:       version,
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE:          root,
}

func init() {
	credentialsCmd.Flags().StringVarP(&envFlag, "env", "e", "", "Environment name")
	credentialsCmd.Flags().StringVarP(&dbFlag, "db", "d", "", "Database name (skips picker)")
	credentialsCmd.Flags().BoolVarP(&stdoutFlag, "stdout", "s", false, "Print raw credential to stdout (non-interactive, for password_command)")
	credentialsCmd.Flags().BoolVarP(&urlFlag, "url", "u", false, "Return full connection URL instead of password")
	credentialsCmd.Flags().BoolVarP(&setNvimDBFlag, "setNvimDB", "n", false, "Update Neovim dadbod connections.json")
}

func root(cmd *cobra.Command, args []string) error {
	configPath, err := provider.DefaultConfigPath()
	if err != nil {
		return err
	}
	cfg, err := provider.LoadConfig(configPath)
	if err != nil {
		return err
	}

	selectedEnv := envFlag
	if selectedEnv == "" {
		if stdoutFlag {
			return fmt.Errorf("--env is required with --stdout")
		}
		fmt.Fprintln(os.Stderr, "Credentials Retriever")
		selectedEnv, err = selectEnvironment(cfg.EnvironmentNames())
		if err != nil {
			return fmt.Errorf("selection cancelled: %w", err)
		}
	}

	envCfg, ok := cfg.Environments[selectedEnv]
	if !ok {
		return fmt.Errorf("unknown environment %q (configured: %v)", selectedEnv, cfg.EnvironmentNames())
	}

	p, err := newProvider(selectedEnv, envCfg, stdoutFlag)
	if err != nil {
		return err
	}

	selectedDB := dbFlag
	if selectedDB == "" {
		if stdoutFlag {
			return fmt.Errorf("--db is required with --stdout")
		}
		databases, err := p.ListDatabases()
		if err != nil {
			return fmt.Errorf("getting database list: %w", err)
		}
		picked, err := selectDatabase(databases)
		if err != nil {
			return fmt.Errorf("selection cancelled: %w", err)
		}
		selectedDB = picked.Name
	}

	creds, err := p.GetCredentials(selectedDB)
	if err != nil {
		return err
	}

	value := creds.Password
	if urlFlag {
		if creds.URL == "" {
			return fmt.Errorf("no connection URL available for %s/%s", selectedEnv, selectedDB)
		}
		value = creds.URL
	}

	if stdoutFlag {
		fmt.Print(value)
	} else {
		if err := clipboard.WriteAll(value); err != nil {
			return fmt.Errorf("copying to clipboard: %w", err)
		}
		if urlFlag {
			fmt.Fprintln(os.Stderr, "✓ Full database URL copied to clipboard")
		} else {
			fmt.Fprintln(os.Stderr, "✓ Password copied to clipboard")
		}
	}

	if setNvimDBFlag {
		nvimDbPath, err := getNvimDBPath()
		if err != nil {
			return err
		}
		if err := vaultprovider.UpdateNvimDB(nvimDbPath, selectedEnv, selectedDB, creds.URL); err != nil {
			return fmt.Errorf("updating nvim DB: %w", err)
		}
	}

	return nil
}

func main() {
	if err := credentialsCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
