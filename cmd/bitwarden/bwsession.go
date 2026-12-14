package bitwarden

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"vault/cmd/utils"
)

func getCacheDir() (string, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(homeDir, ".cache"), nil
}

func writeBWSession(token string) error {
	cacheDir, err := getCacheDir()
	if err != nil {
		return err
	}

	if err := os.MkdirAll(cacheDir, 0700); err != nil {
		return err
	}

	sessionFile := filepath.Join(cacheDir, ".bw_session")

	content := fmt.Sprintf("BW_SESSION=%s\n", token)
	return os.WriteFile(sessionFile, []byte(content), 0600)
}

func readBWSession() (string, error) {
	cacheDir, err := getCacheDir()
	if err != nil {
		return "", err
	}

	sessionFile := filepath.Join(cacheDir, ".bw_session")
	data, err := os.ReadFile(sessionFile)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", err
	}

	content := strings.TrimSpace(string(data))
	prefix := "BW_SESSION="
	if strings.HasPrefix(content, prefix) {
		return strings.TrimSpace(strings.TrimPrefix(content, prefix)), nil
	}

	return content, nil
}

func unlockRaw(bwBin string) (string, error) {
	unlockCmd := exec.Command(bwBin, "unlock", "--raw")
	unlockCmd.Stdin = os.Stdin
	unlockCmd.Stderr = os.Stderr
	sessionToken, err := unlockCmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(sessionToken)), nil
}

func GetSessionOrLogin() (string, error) {
	return GetSession(false)
}

func GetSession(nonInteractive bool) (string, error) {
	bwBin, err := utils.FindBinary("bw")
	if err != nil {
		return "", err
	}

	cachedToken, _ := readBWSession()

	statusCmd := exec.Command(bwBin, "status")
	if cachedToken != "" {
		statusCmd.Env = append(os.Environ(), "BW_SESSION="+cachedToken)
	}

	output, err := statusCmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("bw status failed: %s", strings.TrimSpace(string(output)))
	}

	var data map[string]any
	if err := json.Unmarshal(output, &data); err != nil {
		return "", fmt.Errorf("error unmarshalling bw status JSON: %w", err)
	}

	status, ok := data["status"].(string)
	if !ok {
		return "", fmt.Errorf("unexpected bw status output")
	}

	if !nonInteractive {
		fmt.Fprintln(os.Stderr, "Status:", status)
	}

	switch status {
	case "unauthenticated":
		if nonInteractive {
			return "", fmt.Errorf("bitwarden is not logged in; run 'bw login' or 'dbvault' in a terminal first")
		}
		loginCmd := exec.Command(bwBin, "login")
		loginCmd.Stdin = os.Stdin
		loginCmd.Stdout = os.Stderr
		loginCmd.Stderr = os.Stderr
		if err := loginCmd.Run(); err != nil {
			return "", err
		}
		sessionToken, err := unlockRaw(bwBin)
		if err != nil {
			return "", fmt.Errorf("unlock after login failed: %w", err)
		}
		if err := writeBWSession(sessionToken); err != nil {
			return "", fmt.Errorf("failed to cache session: %w", err)
		}
		return sessionToken, nil
	case "locked":
		if nonInteractive {
			return "", fmt.Errorf("bitwarden is locked; run 'dbvault' or 'bw unlock' in a terminal first")
		}
		fmt.Fprintln(os.Stderr, "Bitwarden locked, unlocking...")
		sessionToken, err := unlockRaw(bwBin)
		if err != nil {
			return "", fmt.Errorf("unlock failed: %w", err)
		}
		if err := writeBWSession(sessionToken); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to cache session: %v\n", err)
		}
		return sessionToken, nil
	case "unlocked":
		if cachedToken != "" {
			return cachedToken, nil
		}
		if envToken := strings.TrimSpace(os.Getenv("BW_SESSION")); envToken != "" {
			return envToken, nil
		}
		return "", fmt.Errorf("bitwarden is unlocked but no session token found in ~/.cache/.bw_session or BW_SESSION")
	default:
		return "", fmt.Errorf("unknown bitwarden status: %s", status)
	}
}
