package bitwarden

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"golang.org/x/term"
	"vault/cmd/utils"
)

type BitwardenItem struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Type   int     `json:"type"`
	Login  Login   `json:"login"`
	Fields []Field `json:"fields"`
}

type Login struct {
	Username             string  `json:"username"`
	Password             string  `json:"password"`
	PasswordRevisionDate *string `json:"passwordRevisionDate"`
	TOTP                 *string `json:"totp"`
	URIs                 []URI   `json:"uris"`
}

type URI struct {
	Match *string `json:"match"`
	URI   string  `json:"uri"`
}

type Field struct {
	Name     string  `json:"name"`
	Value    string  `json:"value"`
	Type     int     `json:"type"`
	LinkedID *string `json:"linkedId"`
}

func GetOrCreateBWItem(bwItem, bwSession string, nonInteractive bool) (*BitwardenItem, error) {
	bwBin, err := utils.FindBinary("bw")
	if err != nil {
		return nil, err
	}

	if !nonInteractive {
		fmt.Fprintln(os.Stderr, "Retrieving BW item")
	}

	getBWItemCmd := exec.Command(bwBin, "get", "item", bwItem, "--session", bwSession)
	out, cmdErr := getBWItemCmd.CombinedOutput()

	if strings.TrimSpace(string(out)) == "Not found." {
		if nonInteractive {
			return nil, fmt.Errorf("bitwarden item %q not found", bwItem)
		}
		newBWItem, err := CreateBWItem(bwBin, bwItem, bwSession)
		if err != nil {
			return nil, fmt.Errorf("error while creating the new bw item: %w", err)
		}
		return newBWItem, nil
	}
	if cmdErr != nil {
		return nil, fmt.Errorf("bw get item %q failed: %s", bwItem, strings.TrimSpace(string(out)))
	}

	var item BitwardenItem
	if err := json.Unmarshal(out, &item); err != nil {
		return nil, fmt.Errorf("error unmarshalling JSON: %w", err)
	}
	return &item, nil
}

func GetBWTemplateItem(bwBin, bwSession string) (*BitwardenItem, error) {
	getBWItemCmd := exec.Command(bwBin, "get", "template", "item", "--session", bwSession)
	out, err := getBWItemCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("error while running the get bw item command: %w", err)
	}

	var item BitwardenItem
	if err := json.Unmarshal(out, &item); err != nil {
		return nil, fmt.Errorf("error unmarshalling JSON: %w", err)
	}
	return &item, nil
}

func CreateBWItem(bwBin, bwItem, bwSession string) (*BitwardenItem, error) {
	fmt.Fprintln(os.Stderr, "Creating BW item.")
	fmt.Fprintln(os.Stderr, "Enter Vault username: ")
	var username string
	fmt.Scan(&username)

	fmt.Fprintln(os.Stderr, "Enter Vault password: ")
	bytePassword, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(os.Stderr)
	if err != nil {
		return nil, fmt.Errorf("failed to read password: %w", err)
	}

	templateItem, err := GetBWTemplateItem(bwBin, bwSession)
	if err != nil {
		return nil, fmt.Errorf("failed to get template item: %w", err)
	}
	templateItem.Name = bwItem
	templateItem.Login.Username = username
	templateItem.Login.Password = string(bytePassword)

	encodeCmd := exec.Command(bwBin, "encode", "--session", bwSession)
	modifiedJSON, err := json.Marshal(templateItem)
	if err != nil {
		return nil, fmt.Errorf("error marshalling template item: %w", err)
	}

	encodeCmd.Stdin = bytes.NewReader(modifiedJSON)
	encodedData, err := encodeCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("failed to encode: %w (%s)", err, strings.TrimSpace(string(encodedData)))
	}

	createCmd := exec.Command(bwBin, "create", "item", "--session", bwSession)
	createCmd.Stdin = bytes.NewReader(encodedData)
	result, err := createCmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("failed to create: %w (%s)", err, strings.TrimSpace(string(result)))
	}

	return templateItem, nil
}
