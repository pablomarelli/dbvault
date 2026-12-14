package aws

import (
	"fmt"
	"os/exec"
	"strings"

	"vault/cmd/provider"
	"vault/cmd/utils"
)

type Config struct {
	Environment string
	Profile     string
	Region      string
	Databases   map[string]provider.AWSDatabaseConfig
}

func fetchSecretCLI(profile, region, secretID string) (string, error) {
	awsBin, err := utils.FindBinary("aws")
	if err != nil {
		return "", err
	}
	args := []string{
		"secretsmanager", "get-secret-value",
		"--secret-id", secretID,
		"--query", "SecretString",
		"--output", "text",
	}
	if profile != "" {
		args = append(args, "--profile", profile)
	}
	if region != "" {
		args = append(args, "--region", region)
	}

	out, err := exec.Command(awsBin, args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("aws secretsmanager failed for %s: %s", secretID, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}
