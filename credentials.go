package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// What ffsop keeps in its data directory (~/.ffsop), each file 0600. No account password and
// no account-wide key is ever among them: sign-in uses both and forgets them.
const (
	credentialsFile = "credentials.json" // the signed-in accounts, without secrets
	vaultsFile      = "vaults.json"      // the vaults ffsop was given, each one's key sealed by itself
	itemIDsFile     = "item-ids.json"    // item titles ffsop has read, and their UUIDs: see itemids.go
)

// CredentialStore is credentials.json: which accounts are signed in.
type CredentialStore struct {
	Accounts map[string]*StoredAccount `json:"accounts"` // keyed by account UUID
	Default  string                    `json:"default"`  // UUID of default account
}

// StoredAccount describes a signed-in account. Its vault keys are in vaultsFile.
type StoredAccount struct {
	Shorthand string `json:"shorthand"`
	Email     string `json:"email"`
	URL       string `json:"url"` // sign-in URL
}

// sealedVault is a vault ffsop was given. The names are for finding it; what Inkan's window
// shows, and releases, is what is sealed in Blob.
type sealedVault struct {
	Name string  `json:"name"`           // as 1Password shows it
	Raw  string  `json:"raw"`            // as stored, if different
	Blob string  `json:"blob,omitempty"` // the vault's key, sealed by Inkan
	SE   *seSeal `json:"se,omitempty"`   // or, signed in without Inkan, by ffsop: see fallback.go
}

// vaultKey is a vault's key in the clear, between sign-in deriving it and it being sealed.
type vaultKey struct {
	uuid, name, raw string
	key             []byte
}

// vaultIndex is vaultsFile: account UUID -> vault UUID -> vault.
type vaultIndex map[string]map[string]sealedVault

// homeDir is the user's home by the user database, not HOME: whoever runs ffsop sets its
// environment, and must not choose which database it reads or which Inkan it trusts.
func homeDir() (string, error) {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

// testDataDir can be set by test builds to override the data directory.
var testDataDir string

func getDataDir() (string, error) {
	var dir string
	if testDataDir != "" {
		dir = testDataDir
	} else {
		home, err := homeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".ffsop")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	return dir, nil
}

func dataFile(name string) (string, error) {
	dir, err := getDataDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, name), nil
}

// writeDataFile writes then renames, so that a concurrent reader never sees half a file.
func writeDataFile(name string, data []byte) error {
	path, err := dataFile(name)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readDataFile(name string) ([]byte, error) {
	path, err := dataFile(name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func loadVaults() (vaultIndex, error) {
	data, err := readDataFile(vaultsFile)
	if os.IsNotExist(err) {
		return vaultIndex{}, nil
	} else if err != nil {
		return nil, err
	}
	var ix vaultIndex
	if err := json.Unmarshal(data, &ix); err != nil {
		return nil, fmt.Errorf("failed to parse %s: %w", vaultsFile, err)
	}
	return ix, nil
}

func saveVaults(ix vaultIndex) error {
	data, err := json.Marshal(ix)
	if err != nil {
		return err
	}
	return writeDataFile(vaultsFile, data)
}

// find is the vault a ref names, by UUID or name ("" if none). displayOnly leaves out raw names.
func (ix vaultIndex) find(account, name string, displayOnly bool) string {
	vaults := ix[account]
	if _, ok := vaults[name]; ok {
		return name
	}
	for _, uuid := range slices.Sorted(maps.Keys(vaults)) {
		if v := vaults[uuid]; v.Name == name || !displayOnly && v.Raw == name {
			return uuid
		}
	}
	return ""
}

// cachedCredentialStore caches the credential store for the lifetime of the process
var cachedCredentialStore *CredentialStore

// loadCredentialStore loads credentials.json.
// Returns an empty store if no credentials exist yet.
// Results are cached for the lifetime of the process.
func loadCredentialStore() (*CredentialStore, error) {
	if cachedCredentialStore != nil {
		return cachedCredentialStore, nil
	}

	data, err := readDataFile(credentialsFile)
	if os.IsNotExist(err) {
		cachedCredentialStore = &CredentialStore{Accounts: make(map[string]*StoredAccount)}
		return cachedCredentialStore, nil
	} else if err != nil {
		return nil, err
	}

	var store CredentialStore
	if err := json.Unmarshal(data, &store); err != nil {
		return nil, fmt.Errorf("failed to parse credential store: %w", err)
	}

	if store.Accounts == nil {
		store.Accounts = make(map[string]*StoredAccount)
	}
	cachedCredentialStore = &store
	return cachedCredentialStore, nil
}

// saveCredentialStore saves credentials.json.
func saveCredentialStore(store *CredentialStore) error {
	data, err := json.Marshal(store)
	if err != nil {
		return fmt.Errorf("failed to marshal credentials: %w", err)
	}
	if err := writeDataFile(credentialsFile, data); err != nil {
		return err
	}
	cachedCredentialStore = store // update cache
	return nil
}

// StoreVaults signs an account in: it seals each vault's key, for that vault alone, and
// keeps nothing else. It never prompts. Sets this account as default if it is the first.
func StoreVaults(accountUUID, shorthand, email, signInURL string, keys []vaultKey) error {
	helper, err := inkanPath()
	if err != nil && !errors.Is(err, errNoInkan) {
		return err
	}
	store, err := loadCredentialStore()
	if err != nil {
		return err
	}
	ix, err := loadVaults()
	if err != nil {
		return err
	}
	vaults := map[string]sealedVault{}
	if helper == "" {
		fmt.Fprintln(os.Stderr, "Inkan is not installed: ffsop will ask for Touch ID in the system's prompt.")
		seals := make([]seSeal, len(keys))
		for i, k := range keys {
			seals[i] = seSeal{Place: sePlace(shorthand, k.name), Blob: k.key}
		}
		if seals, err = seSealAll(seals); err != nil {
			return err
		}
		for i, k := range keys {
			vaults[k.uuid] = sealedVault{Name: k.name, Raw: k.raw, SE: &seals[i]}
		}
	} else {
		for _, k := range keys {
			blob, err := inkanSeal(helper, shorthand, k.name, k.key)
			if err != nil {
				return err
			}
			vaults[k.uuid] = sealedVault{Name: k.name, Raw: k.raw, Blob: strings.TrimSpace(string(blob))}
		}
	}
	ix[accountUUID] = vaults
	if err := saveVaults(ix); err != nil {
		return err
	}
	store.Accounts[accountUUID] = &StoredAccount{Shorthand: shorthand, Email: email, URL: signInURL}
	if store.Default == "" || len(store.Accounts) == 1 {
		store.Default = accountUUID
	}
	return saveCredentialStore(store)
}

// GetStoredAccounts returns all stored accounts.
func GetStoredAccounts() (*CredentialStore, error) {
	return loadCredentialStore()
}

// ResolveAccount finds an account by shorthand, UUID, email, or URL.
func ResolveAccount(identifier string) (*StoredAccount, string, error) {
	store, err := loadCredentialStore()
	if err != nil {
		return nil, "", err
	}
	return resolveAccountFromStore(store, identifier)
}

// resolveAccountFromStore finds an account in a pre-loaded credential store.
func resolveAccountFromStore(store *CredentialStore, identifier string) (*StoredAccount, string, error) {
	// Check exact UUID match
	if acct, ok := store.Accounts[identifier]; ok {
		return acct, identifier, nil
	}

	// Check shorthand, email, or URL
	for uuid, acct := range store.Accounts {
		if acct.Shorthand == identifier ||
			acct.Email == identifier ||
			strings.Contains(acct.URL, identifier) {
			return acct, uuid, nil
		}
	}

	return nil, "", fmt.Errorf("account not found: %s", identifier)
}

// GetDefaultAccount returns the default account UUID.
func GetDefaultAccount() (string, error) {
	store, err := loadCredentialStore()
	if err != nil {
		return "", err
	}

	if store.Default == "" {
		return "", fmt.Errorf("no default account configured")
	}

	if _, ok := store.Accounts[store.Default]; !ok {
		return "", fmt.Errorf("default account not found")
	}

	return store.Default, nil
}

// SetDefaultAccount sets the default account.
func SetDefaultAccount(accountUUID string) error {
	store, err := loadCredentialStore()
	if err != nil {
		return err
	}

	if _, ok := store.Accounts[accountUUID]; !ok {
		return fmt.Errorf("account not found: %s", accountUUID)
	}

	store.Default = accountUUID
	return saveCredentialStore(store)
}

// ErrAuthRefused means nobody approved: the user denied it or failed, or the
// prompt couldn't be shown at all (for example while the screen is locked). ffsop exits with exitAuthRefused for it, so callers can
// tell "nobody approved" from ffsop being broken. git's signing wrapper
// (_git-sign in Jeremy's dev env) commits unsigned on it.
var ErrAuthRefused = errors.New("authentication failed or cancelled")

// forFlag is --for: the program the secrets are for, as the caller says.
var forFlag string

// HasStoredCredentials checks if credentials exist for the account.
func HasStoredCredentials(accountUUID string) bool {
	store, err := loadCredentialStore()
	if err != nil {
		return false
	}
	_, ok := store.Accounts[accountUUID]
	return ok
}

// DeleteCredentials removes an account and its vault keys. It never prompts.
func DeleteCredentials(accountUUID string) error {
	store, err := loadCredentialStore()
	if err != nil {
		return err
	}
	if _, ok := store.Accounts[accountUUID]; !ok {
		return nil
	}
	if len(store.Accounts) == 1 {
		return DeleteAllCredentials()
	}
	ix, err := loadVaults()
	if err != nil {
		return err
	}
	delete(ix, accountUUID)
	if err := saveVaults(ix); err != nil {
		return err
	}
	delete(store.Accounts, accountUUID)
	if store.Default == accountUUID {
		store.Default = ""
		for uuid := range store.Accounts {
			store.Default = uuid
			break
		}
	}
	return saveCredentialStore(store)
}

// DeleteAllCredentials removes everything ffsop stored.
func DeleteAllCredentials() error {
	for _, name := range []string{vaultsFile, credentialsFile, itemIDsFile} {
		path, err := dataFile(name)
		if err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	cachedCredentialStore, itemIDs = nil, nil
	return nil
}

// ExtractShorthand extracts the shorthand from a sign-in URL.
// e.g., "https://my.1password.com" -> "my"
func ExtractShorthand(signInURL string) string {
	u, err := url.Parse(signInURL)
	if err != nil {
		return ""
	}
	host := u.Host
	// Remove port if present
	if idx := strings.Index(host, ":"); idx != -1 {
		host = host[:idx]
	}
	// Get subdomain (first part before .1password.com or similar)
	parts := strings.Split(host, ".")
	if len(parts) > 0 {
		return parts[0]
	}
	return ""
}
