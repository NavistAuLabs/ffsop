//go:build test

package main

import (
	"fmt"
	"os"
	"slices"
)

func init() {
	// Register test commands
	testCommands = map[string]func() error{
		"test-store-creds":      cmdTestStoreCredentials,
		"test-delete-creds":     cmdTestDeleteCredentials,
		"test-delete-all-creds": func() error { return DeleteAllCredentials() },
	}
}

// cmdTestStoreCredentials signs a test account in.
// This is only available in test builds.
func cmdTestStoreCredentials() error {
	accountUUID := os.Getenv("OPCLI_TEST_ACCOUNT_UUID")
	password := os.Getenv("OPCLI_TEST_PASSWORD")
	email := os.Getenv("OPCLI_TEST_EMAIL")
	shorthand := os.Getenv("OPCLI_TEST_SHORTHAND")
	url := os.Getenv("OPCLI_TEST_URL")

	if accountUUID == "" || password == "" {
		return fmt.Errorf("OPCLI_TEST_ACCOUNT_UUID, OPCLI_TEST_PASSWORD required")
	}
	if email == "" {
		email = "test@example.com"
	}
	if shorthand == "" {
		shorthand = "test"
	}
	if url == "" {
		url = "https://test.1password.com"
	}

	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	account, err := getAccount(db, accountUUID)
	if err != nil {
		return err
	}
	secretKey, err := getSecretKeyFromDB(db, accountUUID)
	if err != nil {
		return err
	}
	accounts, err := getAccounts(db)
	if err != nil {
		return err
	}
	var accountType string
	for _, a := range accounts {
		if a.AccountUUID == accountUUID {
			accountType = a.AccountType
		}
	}
	vk, err := newAccountKeychain(db, password, secretKey, account.UserEmail, accountUUID, accountType)
	if err != nil {
		return err
	}
	keys, err := vk.allVaultKeys()
	if err != nil {
		return err
	}
	if only := os.Getenv("OPCLI_TEST_VAULT"); only != "" {
		keys = slices.DeleteFunc(keys, func(k vaultKey) bool { return k.name != only })
	}
	return StoreVaults(accountUUID, shorthand, email, url, keys)
}

// cmdTestDeleteCredentials signs a test account out.
func cmdTestDeleteCredentials() error {
	accountUUID := os.Getenv("OPCLI_TEST_ACCOUNT_UUID")
	if accountUUID == "" {
		return fmt.Errorf("OPCLI_TEST_ACCOUNT_UUID required")
	}
	return DeleteCredentials(accountUUID)
}
