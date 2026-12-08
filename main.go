package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"golang.org/x/term"

	"ffsop/migrations"
)

// Timing instrumentation (enabled via OPCLI_TIMING=1)
var timingEnabled = os.Getenv("OPCLI_TIMING") != ""

type timer struct {
	start  time.Time
	last   time.Time
	events []timerEvent
}

type timerEvent struct {
	name      string
	elapsed   time.Duration
	sinceLast time.Duration
}

func newTimer() *timer {
	now := time.Now()
	return &timer{start: now, last: now}
}

func (t *timer) mark(name string) {
	if !timingEnabled {
		return
	}
	now := time.Now()
	t.events = append(t.events, timerEvent{
		name:      name,
		elapsed:   now.Sub(t.start),
		sinceLast: now.Sub(t.last),
	})
	t.last = now
}

func (t *timer) print() {
	if !timingEnabled || len(t.events) == 0 {
		return
	}
	fmt.Fprintln(os.Stderr, "\n[Timing breakdown]")
	for _, e := range t.events {
		fmt.Fprintf(os.Stderr, "  %6.1fms (+%5.1fms)  %s\n",
			float64(e.elapsed.Microseconds())/1000,
			float64(e.sinceLast.Microseconds())/1000,
			e.name)
	}
	fmt.Fprintf(os.Stderr, "  %6.1fms total\n", float64(t.events[len(t.events)-1].elapsed.Microseconds())/1000)
}

// testCommands is populated by test_helpers.go in test builds
var testCommands map[string]func() error

// Version is set at build time via -ldflags
var Version = "dev"

// exitAuthRefused is the exit status when Touch ID didn't authenticate
// (ErrAuthRefused). Every other error exits 1.
const exitAuthRefused = 3

// fatal prints err and exits. If the DB was migrated in memory from a
// pre-v60 schema, it says so: those migrations are best-effort and may be the cause.
func fatal(err error) {
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	if migratedFromVersion != 0 {
		fmt.Fprintf(os.Stderr, "Note: this 1Password database is at schema v%d and was migrated to v%d in memory. Support for old schemas is best-effort, so this error may come from an incomplete migration.\n", migratedFromVersion, len(migrations.All)-1)
	}
	if errors.Is(err, ErrAuthRefused) {
		os.Exit(exitAuthRefused)
	}
	os.Exit(1)
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	// Parse --account flag (can appear anywhere)
	var accountFlag string
	args := make([]string, 0, len(os.Args))
	for i := 0; i < len(os.Args); i++ {
		arg := os.Args[i]
		if arg == "--account" && i+1 < len(os.Args) {
			accountFlag = os.Args[i+1]
			i++ // skip next arg
		} else if strings.HasPrefix(arg, "--account=") {
			accountFlag = strings.TrimPrefix(arg, "--account=")
		} else if arg == "--for" && i+1 < len(os.Args) {
			forFlag = os.Args[i+1]
			i++
		} else if strings.HasPrefix(arg, "--for=") {
			forFlag = strings.TrimPrefix(arg, "--for=")
		} else {
			args = append(args, arg)
		}
	}

	if len(args) < 2 {
		printUsage()
		os.Exit(1)
	}

	cmd := args[1]

	// Check for test commands (only available in test builds)
	if testCommands != nil {
		if fn, ok := testCommands[cmd]; ok {
			if err := fn(); err != nil {
				fatal(err)
			}
			return
		}
	}

	switch cmd {
	case "account":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: ffsop account <list|forget>")
			os.Exit(1)
		}
		switch args[2] {
		case "list":
			if err := cmdAccountList(); err != nil {
				fatal(err)
			}
		case "forget":
			acct := accountFlag
			if acct == "" && len(args) > 3 {
				acct = args[3]
			}
			if err := cmdAccountForget(acct); err != nil {
				fatal(err)
			}
		default:
			fmt.Fprintf(os.Stderr, "Unknown account subcommand: %s\n", args[2])
			os.Exit(1)
		}
	case "read":
		if len(args) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: ffsop read <op://vault/item/field>")
			os.Exit(1)
		}
		if err := cmdRead(args[2], accountFlag); err != nil {
			fatal(err)
		}
	case "list":
		if err := cmdList(accountFlag); err != nil {
			fatal(err)
		}
	case "get":
		var uris []string
		var reveal, bad bool
		for _, arg := range args[2:] {
			if arg == "--reveal" {
				reveal = true
			} else if !strings.HasPrefix(arg, "-") {
				uris = append(uris, arg)
			} else {
				bad = true
			}
		}
		if bad || len(uris) == 0 {
			fmt.Fprintln(os.Stderr, "Usage: ffsop get [--reveal] <op://vault/item>...")
			os.Exit(1)
		}
		if err := cmdGet(uris, reveal, accountFlag); err != nil {
			fatal(err)
		}
	case "signin":
		if err := cmdSignin(accountFlag); err != nil {
			fatal(err)
		}
	case "signout":
		if err := cmdSignout(accountFlag); err != nil {
			fatal(err)
		}
	case "versioned-backup-poll":
		if err := cmdVersionedBackupPoll(); err != nil {
			fatal(err)
		}
	case "version", "--version", "-v":
		fmt.Printf("ffsop %s\n", Version)
	default:
		printUsage()
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Println("ffsop - Fast 1Password CLI")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Println("  ffsop signin [--account <acct>]      - Seal chosen vault keys for fast local reads")
	fmt.Println("  ffsop signout [--account <acct>]     - Remove stored vault keys")
	fmt.Println("  ffsop read <op://vault/item/field>   - Read a field from an item")
	fmt.Println("  ffsop read <op://vault/item/section/field>")
	fmt.Println("  ffsop list [--account <acct>]        - List all vaults")
	fmt.Println("  ffsop get [--reveal] <op://vault/item>...")
	fmt.Println("                                       - Dump item as JSON; passwords and other")
	fmt.Println("                                         concealed values only with --reveal")
	fmt.Println("  ffsop account list                   - List all accounts")
	fmt.Println("  ffsop account forget [<acct>]        - Remove an account")
	fmt.Println()
	fmt.Println("Account Selection:")
	fmt.Println("  --account <shorthand|email|uuid>     - Select account (default: most recent)")
	fmt.Println("  OP_ACCOUNT env var                   - Alternative to --account flag")
	fmt.Println()
	fmt.Println("Touch ID:")
	fmt.Println("  read and get ask for Touch ID once, for the vaults they read.")
	fmt.Println("  --for <program>                      - Name the program they are for in the prompt")
	fmt.Println("  FFSOP_FOR env var                      - Alternative to --for flag")
	fmt.Println("  FFSOP_REASON env var                   - Why the caller asks, shown in Inkan as its word")
}

// errNotSignedIn: ffsop keeps no vault keys for the account. One message, whichever way it was found out.
var errNotSignedIn = errors.New("ffsop is not signed in to 1Password: run 'ffsop signin'")

// resolveAccountUUID resolves an account identifier to a UUID.
// If accountFlag is empty, uses OP_ACCOUNT env var or default account.
func resolveAccountUUID(accountFlag string) (string, error) {
	// Check --account flag
	if accountFlag != "" {
		_, uuid, err := ResolveAccount(accountFlag)
		if err != nil {
			return "", fmt.Errorf("account %s: %w", accountFlag, errNotSignedIn)
		}
		return uuid, nil
	}

	// Check OP_ACCOUNT env var
	if envAcct := os.Getenv("OP_ACCOUNT"); envAcct != "" {
		_, uuid, err := ResolveAccount(envAcct)
		if err != nil {
			return "", fmt.Errorf("account %s: %w", envAcct, errNotSignedIn)
		}
		return uuid, nil
	}

	// Use the default account
	uuid, err := GetDefaultAccount()
	if err != nil {
		return "", errNotSignedIn
	}
	return uuid, nil
}

// selectDBAccount finds an account in the database matching the given criteria.
// If accountFlag is empty, returns the first account that has stored credentials.
func selectDBAccount(db *sql.DB, accountFlag string) (*AccountInfo, error) {
	accounts, err := getAccounts(db)
	if err != nil {
		return nil, err
	}

	if len(accounts) == 0 {
		return nil, fmt.Errorf("no accounts found in 1Password database")
	}

	// If no account specified, try to find one with stored credentials
	if accountFlag == "" {
		// First try the default account
		if defaultUUID, err := GetDefaultAccount(); err == nil {
			for i := range accounts {
				if accounts[i].AccountUUID == defaultUUID {
					return &accounts[i], nil
				}
			}
		}
		// Otherwise return first account
		return &accounts[0], nil
	}

	// Match by UUID, email, or URL
	for i := range accounts {
		a := &accounts[i]
		if a.AccountUUID == accountFlag ||
			a.Email == accountFlag ||
			strings.Contains(a.URL, accountFlag) {
			return a, nil
		}
		// Also check shorthand from stored credentials
		if stored, _, err := ResolveAccount(accountFlag); err == nil {
			if stored.Email == a.Email {
				return a, nil
			}
		}
	}

	return nil, fmt.Errorf("account not found: %s", accountFlag)
}

func cmdVersionedBackupPoll() error {
	os.Setenv(autoBackupDB, required)
	db, err := openDB()
	if err == nil {
		db.Close()
	}
	return err
}

func cmdAccountList() error {
	// List accounts from database
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()

	dbAccounts, err := getAccounts(db)
	if err != nil {
		return err
	}

	// Get stored credentials
	store, _ := GetStoredAccounts()

	fmt.Println("Accounts in 1Password database:")
	for _, a := range dbAccounts {
		shorthand := ExtractShorthand(a.URL)
		status := "(not signed in)"
		if store != nil {
			if stored, ok := store.Accounts[a.AccountUUID]; ok {
				status = "(signed in)"
				if stored.Shorthand != "" {
					shorthand = stored.Shorthand
				}
			}
			if store.Default == a.AccountUUID {
				status = "(signed in, default)"
			}
		}
		fmt.Printf("  %s: %s %s\n", shorthand, a.Email, status)
	}

	return nil
}

func cmdAccountForget(accountFlag string) error {
	if accountFlag == "" {
		return fmt.Errorf("specify an account to forget")
	}

	_, uuid, err := ResolveAccount(accountFlag)
	if err != nil {
		return err
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return err
	}

	acct, ok := store.Accounts[uuid]
	if !ok {
		return fmt.Errorf("account not found: %s", accountFlag)
	}

	if err := DeleteCredentials(uuid); err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Forgot account: %s (%s)\n", acct.Shorthand, acct.Email)
	return nil
}

// chooseVaults asks which vaults ffsop may read.
func chooseVaults(all []vaultKey, in io.Reader, out io.Writer) ([]vaultKey, error) {
	fmt.Fprintln(out, "Vaults:")
	for i, k := range all {
		fmt.Fprintf(out, "  %d  %s\n", i+1, k.name)
	}
	lines := bufio.NewReader(in)
ask:
	for {
		fmt.Fprint(out, "Which may ffsop read? Numbers, or Enter for all: ")
		line, err := lines.ReadString('\n')
		if err != nil {
			return nil, errors.New("no vaults chosen")
		}
		fields := strings.FieldsFunc(line, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
		if len(all) < 10 { // each digit is a vault: "234" is 2, 3 and 4
			fields = strings.Split(strings.Join(fields, ""), "")
		}
		if len(fields) == 0 {
			return all, nil
		}
		var chosen []vaultKey
		for _, f := range fields {
			n, err := strconv.Atoi(f)
			if err != nil || n < 1 || n > len(all) {
				fmt.Fprintf(out, "Not a vault number: %q\n", f)
				continue ask
			}
			chosen = append(chosen, all[n-1])
		}
		return chosen, nil
	}
}

// signedIn is the account's vaults ffsop keeps a usable key of, by name, and the name they are sealed
// under. A key sealed without Inkan is of no use with it, nor one sealed with Inkan without it.
func signedIn(accountUUID string, inkan bool) (string, []sealedVault, error) {
	store, err := loadCredentialStore()
	if err != nil {
		return "", nil, err
	}
	ix, err := loadVaults()
	if err != nil {
		return "", nil, err
	}
	acct := store.Accounts[accountUUID]
	if acct == nil {
		return "", nil, nil
	}
	var vaults []sealedVault
	for _, v := range ix[accountUUID] {
		if inkan != (v.Blob != "") {
			return acct.Shorthand, nil, nil
		}
		vaults = append(vaults, v)
	}
	slices.SortFunc(vaults, func(a, b sealedVault) int { return strings.Compare(a.Name, b.Name) })
	return acct.Shorthand, vaults, nil
}

// cmdSignin is the one way to authorise ffsop for 1Password (docs/auth.md). If ffsop keeps no vault keys
// it can use, it seals them, which takes the account password. Then one Inkan touch opens them, as the
// check that reads work, and has serve sign in to 1Password for writes: 1Password's own dialog follows,
// as the window says. Run again it asks no password, and 1Password asks only if it has locked.
func cmdSignin(accountFlag string) error {
	// before the password is asked for: without it there is nowhere to keep what it opens
	helper, err := inkanPath()
	if err != nil && !errors.Is(err, errNoInkan) {
		return err
	}
	db, err := openDB()
	if err != nil {
		return err
	}
	defer db.Close()
	dbAccount, err := selectDBAccount(db, accountFlag)
	if err != nil {
		return err
	}
	account, vaults, err := signedIn(dbAccount.AccountUUID, helper != "")
	if err != nil {
		return err
	}
	seal := func() error {
		if err := sealVaults(db, dbAccount); err != nil {
			return err
		}
		account, vaults, err = signedIn(dbAccount.AccountUUID, helper != "")
		return err
	}
	if len(vaults) == 0 {
		if err := seal(); err != nil {
			return err
		}
	}
	reads := func() { // said last: sealing again may change the vaults
		var names []string
		for _, v := range vaults {
			names = append(names, v.Name)
		}
		fmt.Fprintf(os.Stderr, "ffsop reads %s (%s) until 'ffsop signout'; each read asks for Touch ID.\n", strings.Join(names, ", "), account)
	}
	reads()
	if helper == "" {
		fmt.Fprintln(os.Stderr, "Tip: install Inkan.app (https://github.com/NavistAu/inkan) for agent-aware Touch ID prompts.")
	}
	return nil
}

// sealVaults derives the account's vault keys from the account password, asks which ffsop may read, and
// seals each for itself. The password and the account's own keys are used and forgotten.
func sealVaults(db *sql.DB, dbAccount *AccountInfo) error {
	account, err := getAccount(db, dbAccount.AccountUUID)
	if err != nil {
		return err
	}

	shorthand := ExtractShorthand(account.SignInURL)
	fmt.Fprintf(os.Stderr, "Signing in to: %s (%s)\n", account.UserEmail, shorthand)

	// Get secret key from database
	secretKey, err := getSecretKeyFromDB(db, dbAccount.AccountUUID)
	if err != nil {
		return fmt.Errorf("failed to read secret key from database: %w", err)
	}

	password := testVar("OPCLI_TEST_PASSWORD") // test builds only
	if password == "" {
		fmt.Fprint(os.Stderr, "Enter account password: ")
		pwBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		if err != nil {
			return fmt.Errorf("ffsop signin needs your account password, typed at a terminal: %w", err)
		}
		fmt.Fprintln(os.Stderr)
		password = string(pwBytes)
	}

	// Verify credentials work before storing
	fmt.Fprintln(os.Stderr, "Verifying credentials...")
	vk, err := newAccountKeychain(db, password, secretKey, account.UserEmail, dbAccount.AccountUUID, dbAccount.AccountType)
	if err != nil {
		return fmt.Errorf("invalid credentials: %w", err)
	}
	keys, err := vk.allVaultKeys()
	if err != nil {
		return err
	}
	if keys, err = chooseVaults(keys, os.Stdin, os.Stderr); err != nil {
		return err
	}

	if err := StoreVaults(dbAccount.AccountUUID, shorthand, account.UserEmail, account.SignInURL, keys); err != nil {
		return fmt.Errorf("failed to store vault keys: %w", err)
	}
	fmt.Fprintln(os.Stderr, "Each vault's key is sealed to this Mac's Secure Enclave. Your account password was not kept.")
	return nil
}

func cmdSignout(accountFlag string) error {
	accountUUID, err := resolveAccountUUID(accountFlag)
	if err != nil {
		return err
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return err
	}

	acct, ok := store.Accounts[accountUUID]
	if !ok {
		return fmt.Errorf("account not found")
	}

	if err := DeleteCredentials(accountUUID); err != nil {
		return fmt.Errorf("failed to delete credentials: %w", err)
	}

	fmt.Fprintf(os.Stderr, "Signed out of %s\n", acct.Email)
	return nil
}

// AccountKeychains manages the account keychains a command uses, sharing a single DB connection.
type AccountKeychains struct {
	getDB          func() (*sql.DB, error)     // lazy DB open (started in background by openKeychains)
	defaultAccount string                      // UUID of the default/flag-specified account
	accounts       map[string]*AccountKeychain // keyed by account UUID: those authorize opened vaults of
	store          *CredentialStore
	vaults         vaultIndex
}

// vaultRef is a ref's vault, found in the index, and the rest of the ref.
type vaultRef struct {
	account, vault string   // UUIDs
	path           []string // item[/section]/field
}

// parse splits an op://[account:]vault/item[/[section/]field] URI and finds its vault.
func (aks *AccountKeychains) parse(uri string, minParts, maxParts int) (vaultRef, error) {
	path, ok := strings.CutPrefix(uri, "op://")
	if !ok {
		return vaultRef{}, fmt.Errorf("invalid URI: must start with op://")
	}
	parts := strings.Split(path, "/")
	if len(parts) < minParts || len(parts) > maxParts {
		if maxParts == 4 {
			return vaultRef{}, fmt.Errorf("invalid URI: expected op://[account:]vault/item/[section/]field")
		}
		return vaultRef{}, fmt.Errorf("invalid URI: must be op://vault/item")
	}
	account, name := aks.defaultAccount, parts[0]
	auto := os.Getenv("OPCLI_AUTO_ACCOUNT") != ""
	if prefix, rest, ok := strings.Cut(parts[0], ":"); ok {
		_, uuid, err := resolveAccountFromStore(aks.store, prefix)
		if err != nil {
			return vaultRef{}, err
		}
		account, name, auto = uuid, rest, false
	}
	vault := aks.vaults.find(account, name, auto)
	if vault == "" && auto {
		// Not in the default account: try the others (display name only).
		for uuid := range aks.store.Accounts {
			v := aks.vaults.find(uuid, name, true)
			if v == "" || uuid == aks.defaultAccount {
				continue
			}
			if vault != "" {
				return vaultRef{}, fmt.Errorf("vault %q found in multiple accounts; specify account with op://account:%s/...", name, name)
			}
			account, vault = uuid, v
		}
	}
	if vault == "" {
		return vaultRef{}, fmt.Errorf("vault not found: %s", name)
	}
	return vaultRef{account, vault, parts[1:]}, nil
}

// authorize opens the keys of the vaults that refs read, and no others, with one Touch ID
// that says what is read. Nothing else can be read: a keychain has only those keys.
func (aks *AccountKeychains) authorize(refs []vaultRef) error {
	type place struct{ account, vault string }
	var places []place
	var blobs, vaults []string
	var seals []seSeal
	var items []inkanItem
	for _, r := range refs {
		v := aks.vaults[r.account][r.vault]
		it := inkanItem{Account: aks.store.Accounts[r.account].Shorthand, Vault: v.Name, Item: r.path[0]}
		if len(r.path) > 1 {
			it.Field = r.path[len(r.path)-1] // after any section
		}
		items = append(items, it)
		if p := (place{r.account, r.vault}); !slices.Contains(places, p) {
			places, vaults = append(places, p), append(vaults, v.Name)
			if v.SE != nil {
				seals = append(seals, seSeal{Place: sePlace(it.Account, v.Name), Key: v.SE.Key, Blob: v.SE.Blob})
			} else {
				blobs = append(blobs, v.Blob)
			}
		}
	}
	var keys [][]byte
	if len(seals) > 0 {
		if len(blobs) > 0 {
			return errors.New("some accounts were signed in with Inkan and some without: run 'ffsop signin' for each")
		}
		opened, err := seOpenAll(seals, sePrompt(vaults))
		if err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
		for _, s := range opened {
			keys = append(keys, s.Blob)
		}
	} else {
		helper, err := inkanPath()
		if err != nil {
			return fmt.Errorf("%w, or run 'ffsop signin' to do without it", err)
		}
		if keys, err = inkanOpen(helper, blobs, items); err != nil {
			return fmt.Errorf("authentication failed: %w", err)
		}
	}
	db, err := aks.getDB()
	if err != nil {
		return err
	}
	for i, p := range places {
		ak := aks.accounts[p.account]
		if ak == nil {
			ak = &AccountKeychain{db: db, accountUUID: p.account, vaultKeys: make(map[string][]byte)}
			aks.accounts[p.account] = ak
		}
		ak.vaultKeys[p.vault] = keys[i]
	}
	return nil
}

func openKeychains(accountFlag string, t *timer) (*AccountKeychains, error) {
	// Start DB open in background
	dbCh := make(chan struct {
		*sql.DB
		error
	}, 1)
	go func() {
		db, err := openDB()
		dbCh <- struct {
			*sql.DB
			error
		}{db, err}
	}()

	// Meanwhile, read the stored accounts
	accountUUID, err := resolveAccountUUID(accountFlag)
	if err != nil {
		return nil, err
	}
	if t != nil {
		t.mark("resolve account")
	}

	store, err := GetStoredAccounts()
	if err != nil {
		return nil, err
	}
	if _, ok := store.Accounts[accountUUID]; !ok {
		return nil, errNotSignedIn
	}
	if t != nil {
		t.mark("get stored accounts")
	}

	vaults, err := loadVaults()
	if err != nil {
		return nil, err
	}
	if vaults[accountUUID] == nil {
		return nil, errNotSignedIn
	}

	return &AccountKeychains{
		vaults: vaults,
		getDB: sync.OnceValues(func() (*sql.DB, error) {
			res := <-dbCh
			if t != nil {
				t.mark("open DB (parallel)")
			}
			return res.DB, res.error
		}),
		defaultAccount: accountUUID,
		accounts:       make(map[string]*AccountKeychain),
		store:          store,
	}, nil
}

func (aks *AccountKeychains) Close() {
	if db, err := aks.getDB(); err == nil {
		db.Close()
	}
}

// AccountKeychain holds decrypted keys for accessing a single account's vault items. Only
// sign-in's has the account's own keys; a command's has the keys of the vaults it reads.
type AccountKeychain struct {
	db              *sql.DB
	accountUUID     string                     // 1Password account UUID
	accountType     string                     // I=Individual, F=Family, T=Teams, B=Business
	primaryKeysetID string                     // UUID of the primary keyset
	primarySymKey   []byte                     // Decrypted primary symmetric key
	keysetRSAKeys   map[string]*rsa.PrivateKey // keyset UUID -> RSA private key
	keysetSymKeys   map[string][]byte          // keyset UUID -> symmetric key
	keysetMu        sync.RWMutex               // protects keysetRSAKeys and keysetSymKeys
	vaultKeys       map[string][]byte          // vault UUID -> symmetric key
	vaultKeysMu     sync.RWMutex               // protects vaultKeys for concurrent access
}

func newAccountKeychain(db *sql.DB, password, secretKey, email, accountUUID, accountType string) (*AccountKeychain, error) {
	vk := &AccountKeychain{
		db:            db,
		accountUUID:   accountUUID,
		accountType:   accountType,
		keysetRSAKeys: make(map[string]*rsa.PrivateKey),
		keysetSymKeys: make(map[string][]byte),
		vaultKeys:     make(map[string][]byte),
	}

	// Get primary keyset
	keyset, err := getPrimaryKeyset(db, accountUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get primary keyset: %w", err)
	}
	vk.primaryKeysetID = keyset.KeysetUUID

	// Decrypt the symmetric key using 2SKD (PBKDF2 - expensive)
	decryptedSymKeyJSON, err := decryptPBES2(&keyset.EncSymKey, secretKey, password, email)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt symmetric key: %w", err)
	}
	vk.primarySymKey, err = extractSymmetricKey(decryptedSymKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to extract symmetric key: %w", err)
	}
	vk.keysetSymKeys[keyset.KeysetUUID] = vk.primarySymKey

	// Decrypt the RSA private key
	decryptedPriKeyJSON, err := decryptEncryptedData(&keyset.EncPriKey, vk.primarySymKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt private key: %w", err)
	}

	primaryRSA, err := parseRSAPrivateKey(decryptedPriKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to parse RSA private key: %w", err)
	}
	vk.keysetRSAKeys[keyset.KeysetUUID] = primaryRSA

	return vk, nil
}

// getKeysetRSAKey returns the RSA private key for a keyset, decrypting it if needed
func (vk *AccountKeychain) getKeysetRSAKey(keysetUUID string) (*rsa.PrivateKey, error) {
	// Check cache with read lock
	vk.keysetMu.RLock()
	if rsaKey, ok := vk.keysetRSAKeys[keysetUUID]; ok {
		vk.keysetMu.RUnlock()
		return rsaKey, nil
	}
	// Get parent RSA key while holding read lock (primary is always available)
	parentRSA := vk.keysetRSAKeys[vk.primaryKeysetID]
	vk.keysetMu.RUnlock()

	// Get the keyset (no lock needed for DB read)
	keyset, err := getKeyset(vk.db, vk.accountUUID, keysetUUID)
	if err != nil {
		return nil, fmt.Errorf("failed to get keyset %s: %w", keysetUUID, err)
	}

	// Non-primary keysets need their parent's RSA key
	if keyset.EncryptedBy != vk.primaryKeysetID {
		vk.keysetMu.RLock()
		var ok bool
		parentRSA, ok = vk.keysetRSAKeys[keyset.EncryptedBy]
		vk.keysetMu.RUnlock()
		if !ok {
			return nil, fmt.Errorf("cannot decrypt keyset %s: parent keyset %s unavailable",
				keysetUUID, keyset.EncryptedBy)
		}
	}

	// Decrypt sym key using primary RSA (no lock needed for decryption)
	symKeyData, err := base64URLDecode(keyset.EncSymKey.Data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode keyset sym key: %w", err)
	}

	decryptedSymKeyJSON, err := rsaDecryptOAEP(parentRSA, symKeyData)
	if err != nil {
		return nil, fmt.Errorf("failed to RSA decrypt keyset sym key: %w", err)
	}

	symKey, err := extractSymmetricKey(decryptedSymKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to extract keyset sym key: %w", err)
	}

	// Decrypt the RSA private key
	decryptedPriKeyJSON, err := decryptEncryptedData(&keyset.EncPriKey, symKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt keyset private key: %w", err)
	}

	rsaKey, err := parseRSAPrivateKey(decryptedPriKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to parse keyset RSA key: %w", err)
	}

	// Cache result (write lock)
	vk.keysetMu.Lock()
	vk.keysetSymKeys[keysetUUID] = symKey
	vk.keysetRSAKeys[keysetUUID] = rsaKey
	vk.keysetMu.Unlock()

	return rsaKey, nil
}

// getVaultKey retrieves or decrypts the vault key for the given vault UUID
func (vk *AccountKeychain) getVaultKey(vaultUUID string) ([]byte, error) {
	// Check cache first (read lock)
	vk.vaultKeysMu.RLock()
	if key, ok := vk.vaultKeys[vaultUUID]; ok {
		vk.vaultKeysMu.RUnlock()
		return key, nil
	}
	vk.vaultKeysMu.RUnlock()
	if vk.keysetRSAKeys == nil {
		return nil, fmt.Errorf("vault %s was not opened by this command", vaultUUID)
	}

	// Get vault data
	vault, err := getVaultByUUID(vk.db, vk.accountUUID, vaultUUID)
	if err != nil {
		return nil, err
	}

	// Get the RSA key for the keyset that encrypted this vault key
	rsaKey, err := vk.getKeysetRSAKey(vault.EncVaultKey.Kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get keyset RSA key: %w", err)
	}

	// Decrypt vault key using RSA-OAEP
	keyData, err := base64URLDecode(vault.EncVaultKey.Data)
	if err != nil {
		return nil, fmt.Errorf("failed to decode vault key data: %w", err)
	}

	decryptedKeyJSON, err := rsaDecryptOAEP(rsaKey, keyData)
	if err != nil {
		return nil, fmt.Errorf("failed to RSA decrypt vault key: %w", err)
	}

	// Extract the symmetric key from JWK
	key, err := extractSymmetricKey(decryptedKeyJSON)
	if err != nil {
		return nil, fmt.Errorf("failed to extract vault symmetric key: %w", err)
	}

	// Cache the key (write lock)
	vk.vaultKeysMu.Lock()
	vk.vaultKeys[vaultUUID] = key
	vk.vaultKeysMu.Unlock()

	return key, nil
}

// decryptOverview decrypts an item overview using the vault key
func (vk *AccountKeychain) decryptOverview(vaultUUID string, encOverview *EncryptedData) (*DecryptedOverview, error) {
	key, err := vk.getVaultKey(vaultUUID)
	if err != nil {
		return nil, err
	}

	decrypted, err := decryptEncryptedData(encOverview, key)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt overview: %w", err)
	}

	var overview DecryptedOverview
	if err := json.Unmarshal(decrypted, &overview); err != nil {
		return nil, fmt.Errorf("failed to parse decrypted overview: %w", err)
	}

	return &overview, nil
}

// decryptDetail decrypts item details using the vault key
func (vk *AccountKeychain) decryptDetail(vaultUUID string, encDetails *EncryptedData) (*DecryptedItem, error) {
	key, err := vk.getVaultKey(vaultUUID)
	if err != nil {
		return nil, err
	}

	decrypted, err := decryptEncryptedData(encDetails, key)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt details: %w", err)
	}

	var item DecryptedItem
	if err := json.Unmarshal(decrypted, &item); err != nil {
		return nil, fmt.Errorf("failed to parse decrypted details: %w", err)
	}

	return &item, nil
}

// decryptVaultName decrypts the vault attributes and returns the display name and raw name.
func (vk *AccountKeychain) decryptVaultName(v *Vault) (displayName, rawName string, err error) {
	key, err := vk.getVaultKey(v.VaultUUID)
	if err != nil {
		return "", "", err
	}

	attrsJSON, err := decryptEncryptedData(&v.EncAttrs, key)
	if err != nil {
		return "", "", fmt.Errorf("failed to decrypt vault attrs: %w", err)
	}

	var attrs struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(attrsJSON, &attrs); err != nil {
		return "", "", fmt.Errorf("failed to parse decrypted attrs: %w", err)
	}

	return vaultDisplayName(v.VaultType, vk.accountType, attrs.Name), attrs.Name, nil
}

// allVaultKeys decrypts the keys and names of the account's vaults, by name.
func (vk *AccountKeychain) allVaultKeys() ([]vaultKey, error) {
	vaults, err := getVaults(vk.db, vk.accountUUID)
	if err != nil {
		return nil, err
	}
	var keys []vaultKey
	for _, v := range vaults {
		if v.VaultType == "S" { // hidden, as op does
			continue
		}
		name, raw, err := vk.decryptVaultName(&v)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Skipping vault %s: %v\n", v.VaultUUID, err)
			continue
		}
		key, err := vk.getVaultKey(v.VaultUUID)
		if err != nil {
			return nil, err
		}
		keys = append(keys, vaultKey{v.VaultUUID, name, raw, key})
	}
	slices.SortFunc(keys, func(a, b vaultKey) int {
		return strings.Compare(strings.ToLower(a.name), strings.ToLower(b.name))
	})
	return keys, nil
}

// findItemByName finds an item in a vault by title or UUID. Finding one by
// title means decrypting every overview, so it tries the item it found for
// that title last time first (see itemids.go), if its title still matches.
func (vk *AccountKeychain) findItemByName(vaultUUID, itemName string, t *timer) (*Item, error) {
	vault := vk.accountUUID + "/" + vaultUUID
	if id := itemID(vault, itemName); id != "" {
		if item, err := getItem(vk.db, vk.accountUUID, vaultUUID, id); err == nil {
			if overview, err := vk.decryptOverview(vaultUUID, &item.EncOverview); err == nil && overview.Title == itemName {
				if t != nil {
					t.mark("    cached item ID")
				}
				return item, nil
			}
		}
	}

	items, err := getItems(vk.db, vk.accountUUID, vaultUUID)
	if err != nil {
		return nil, err
	}
	if t != nil {
		t.mark(fmt.Sprintf("    getItems (%d items)", len(items)))
	}
	for i := range items {
		if items[i].UUID == itemName {
			return &items[i], nil
		}
	}

	var found *Item
	for i := range items {
		overview, err := vk.decryptOverview(vaultUUID, &items[i].EncOverview)
		if err != nil {
			return nil, fmt.Errorf("failed to decrypt overview of item %s: %w", items[i].UUID, err)
		}
		if overview.Title != itemName {
			continue
		}
		if found != nil { // several items have this title: the first, never cached
			setItemID(vault, itemName, "")
			return found, nil
		}
		found = &items[i]
	}
	if t != nil {
		t.mark(fmt.Sprintf("    decrypt %d item overviews", len(items)))
	}
	if found == nil {
		setItemID(vault, itemName, "")
		return nil, fmt.Errorf("item not found: %s", itemName)
	}
	setItemID(vault, itemName, found.UUID)
	return found, nil
}

func cmdRead(uri string, accountFlag string) error {
	t := newTimer()

	aks, err := openKeychains(accountFlag, t)
	if err != nil {
		return err
	}
	defer aks.Close()

	ref, err := aks.parse(uri, 3, 4)
	if err != nil {
		return err
	}
	if err := aks.authorize([]vaultRef{ref}); err != nil {
		return err
	}
	t.mark("authorize")

	value, err := resolveRef(aks, ref, t)
	if err != nil {
		return err
	}

	fmt.Println(value)
	t.print()
	return nil
}

// resolveRef resolves a ref whose vault is open to a secret value.
func resolveRef(aks *AccountKeychains, ref vaultRef, t *timer) (string, error) {
	ak := aks.accounts[ref.account]
	item, err := ak.findItemByName(ref.vault, ref.path[0], t)
	if err != nil {
		return "", err
	}
	decryptedItem, err := ak.decryptDetail(ref.vault, &item.EncDetails)
	if err != nil {
		return "", err
	}
	section := ""
	if len(ref.path) == 3 {
		section = ref.path[1]
	}
	return findField(decryptedItem, section, ref.path[len(ref.path)-1])
}

// vaultDisplayName returns the display name for a vault.
// The personal vault (type P) has special display names based on account type:
// - Individual (I): "Personal"
// - Family (F): "Private"
// - Teams/Business (T/B): "Employee"
func vaultDisplayName(vaultType, accountType, storedName string) string {
	if vaultType == "P" {
		switch accountType {
		case "I":
			return "Personal"
		case "F":
			return "Private"
		case "T", "B":
			return "Employee"
		}
	}
	return storedName
}

// fieldMatches checks if a field matches the given name (exact match).
func fieldMatches(f *Field, name string) bool {
	return f.FieldLabel() == name ||
		f.FieldID() == name ||
		f.Designation == name ||
		f.Name == name ||
		f.ID == name
}

// sectionMatches checks if a section matches the given name (exact match).
func sectionMatches(s *Section, name string) bool {
	return s.Name == name || s.Title == name
}

// findField searches for a field in the decrypted item.
// If sectionName is specified, only searches that section.
// If sectionName is empty, searches everywhere but requires unambiguous match.
func findField(item *DecryptedItem, sectionName, fieldName string) (string, error) {
	type match struct {
		value   string
		section string // empty for top-level
	}
	var matches []match

	// If section specified, only search that section
	if sectionName != "" {
		for i := range item.Sections {
			s := &item.Sections[i]
			if !sectionMatches(s, sectionName) {
				continue
			}
			for j := range s.Fields {
				f := &s.Fields[j]
				if fieldMatches(f, fieldName) {
					return f.FieldValue(), nil
				}
			}
			return "", fmt.Errorf("field not found in section %q: %s", sectionName, fieldName)
		}
		return "", fmt.Errorf("section not found: %s", sectionName)
	}

	// No section specified - search everywhere
	// Check top-level fields first
	for i := range item.Fields {
		f := &item.Fields[i]
		if fieldMatches(f, fieldName) {
			matches = append(matches, match{value: f.FieldValue(), section: ""})
		}
	}

	// Check sections
	for i := range item.Sections {
		s := &item.Sections[i]
		sectionLabel := s.Title
		if sectionLabel == "" {
			sectionLabel = s.Name
		}
		for j := range s.Fields {
			f := &s.Fields[j]
			if fieldMatches(f, fieldName) {
				matches = append(matches, match{value: f.FieldValue(), section: sectionLabel})
			}
		}
	}

	// Fallback to extras (top-level keys) only when there's no fields array.
	// This handles Password items created without a username field, where
	// 1Password stores the password as a top-level JSON key instead.
	if len(matches) == 0 && len(item.Fields) == 0 {
		if v, ok := item.Extras[fieldName]; ok {
			matches = append(matches, match{value: v, section: ""})
		}
	}

	if len(matches) == 0 {
		return "", fmt.Errorf("field not found: %s", fieldName)
	}

	if len(matches) == 1 {
		return matches[0].value, nil
	}

	// Multiple matches - check if they all have the same value
	allSame := true
	for _, m := range matches[1:] {
		if m.value != matches[0].value {
			allSame = false
			break
		}
	}
	if allSame {
		return matches[0].value, nil
	}

	// Ambiguous - list where the field was found
	var locations []string
	for _, m := range matches {
		if m.section == "" {
			locations = append(locations, "(top-level)")
		} else {
			locations = append(locations, fmt.Sprintf("section %q", m.section))
		}
	}
	return "", fmt.Errorf("field %q is ambiguous, found in: %s", fieldName, strings.Join(locations, ", "))
}

// cmdList lists the vaults ffsop was given. It asks for nothing: their names are not secret here.
func cmdList(accountFlag string) error {
	accountUUID, err := resolveAccountUUID(accountFlag)
	if err != nil {
		return err
	}
	ix, err := loadVaults()
	if err != nil {
		return err
	}
	vaults := ix[accountUUID]
	uuids := slices.SortedFunc(maps.Keys(vaults), func(a, b string) int {
		return strings.Compare(strings.ToLower(vaults[a].Name), strings.ToLower(vaults[b].Name))
	})
	fmt.Println("Vaults:")
	for _, uuid := range uuids {
		fmt.Printf("  %s (%s)\n", vaults[uuid].Name, uuid)
	}
	return nil
}

// concealed stands in for a concealed value in the output of `ffsop get`.
const concealed = "<concealed>"

// cmdGet dumps items as JSON, one after another in the order asked, under one
// Touch ID prompt. Unless reveal is set, the values 1Password
// conceals (passwords, one-time password secrets, private keys) are replaced
// with a placeholder: the structure of an item is usually what's wanted, and
// its secrets shouldn't land in a terminal or an agent's context on the way.
func cmdGet(uris []string, reveal bool, accountFlag string) error {
	aks, err := openKeychains(accountFlag, nil)
	if err != nil {
		return err
	}
	defer aks.Close()

	var refs []vaultRef
	for _, uri := range uris {
		ref, err := aks.parse(uri, 2, math.MaxInt)
		if err != nil {
			return err
		}
		ref.path = ref.path[:1] // the whole item, whatever field the ref goes on to name
		refs = append(refs, ref)
	}
	if err := aks.authorize(refs); err != nil {
		return err
	}
	// every item is found before any is printed: a missing one prints nothing
	var all []any
	for _, r := range refs {
		details, err := aks.accounts[r.account].itemDetails(r.vault, r.path[0])
		if err != nil {
			return err
		}
		all = append(all, details)
	}

	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	for _, details := range all {
		if !reveal {
			concealAll(details)
		}
		if err := encoder.Encode(details); err != nil {
			return err
		}
	}
	return nil
}

// itemDetails decrypts an item's details, as 1Password's own JSON.
func (ak *AccountKeychain) itemDetails(vaultUUID, itemName string) (any, error) {
	item, err := ak.findItemByName(vaultUUID, itemName, nil)
	if err != nil {
		return nil, err
	}
	key, err := ak.getVaultKey(vaultUUID)
	if err != nil {
		return nil, err
	}
	decrypted, err := decryptEncryptedData(&item.EncDetails, key)
	if err != nil {
		return nil, err
	}
	var details any
	decoder := json.NewDecoder(bytes.NewReader(decrypted))
	decoder.UseNumber()
	if err := decoder.Decode(&details); err != nil {
		return nil, fmt.Errorf("item details are not JSON: %w", err)
	}
	return details, nil
}

// concealAll replaces the values 1Password conceals with a placeholder, and
// says on stderr how many it replaced.
func concealAll(details any) {
	masked := 0
	// conceal masks value if it is a secret. Empty values are left alone:
	// that a field is blank is worth seeing, and gives nothing away.
	conceal := func(value any) any {
		if value == nil || value == "" {
			return value
		}
		masked++
		return concealed
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, child := range v {
				walk(child)
			}
		case map[string]any:
			for key, child := range v {
				switch {
				// A field of a section: {"k": kind, "t": label, "v": value}.
				case key == "v" && (v["k"] == "concealed" || v["k"] == "sshKey"),
					// A top-level field: {"type": "P" for passwords, "name", "value"}.
					key == "value" && (v["type"] == "P" || v["type"] == "concealed" || v["type"] == "sshKey"),
					// The typed value of a field in 1Password's newer format:
					// {"value": {"concealed": "..."}}, likewise "totp".
					key == "concealed", key == "totp",
					// SSH key items, which keep the key in more than one place.
					key == "privateKey":
					v[key] = conceal(child)
				default:
					walk(child)
				}
			}
		}
	}
	walk(details)
	if item, ok := details.(map[string]any); ok {
		// Password items keep the password outside the fields.
		if _, ok := item["password"]; ok {
			item["password"] = conceal(item["password"])
		}
		if history, ok := item["passwordHistory"].([]any); ok {
			for _, entry := range history {
				if entry, ok := entry.(map[string]any); ok {
					entry["value"] = conceal(entry["value"])
				}
			}
		}
	}
	if masked > 0 {
		fmt.Fprintf(os.Stderr, "ffsop: %d concealed value(s) shown as %s. Read one with `ffsop read`, or all with `ffsop get --reveal`.\n", masked, concealed)
	}
}

// parseRSAPrivateKey parses a JWK JSON into an RSA private key
func parseRSAPrivateKey(jwkJSON []byte) (*rsa.PrivateKey, error) {
	var jwk JWK
	if err := json.Unmarshal(jwkJSON, &jwk); err != nil {
		return nil, fmt.Errorf("failed to parse JWK: %w", err)
	}

	if jwk.Kty != "RSA" {
		return nil, fmt.Errorf("expected RSA key, got %s", jwk.Kty)
	}

	n, err := base64URLDecode(jwk.N)
	if err != nil {
		return nil, fmt.Errorf("failed to decode N: %w", err)
	}

	e, err := base64URLDecode(jwk.E)
	if err != nil {
		return nil, fmt.Errorf("failed to decode E: %w", err)
	}

	d, err := base64URLDecode(jwk.D)
	if err != nil {
		return nil, fmt.Errorf("failed to decode D: %w", err)
	}

	p, err := base64URLDecode(jwk.P)
	if err != nil {
		return nil, fmt.Errorf("failed to decode P: %w", err)
	}

	q, err := base64URLDecode(jwk.Q)
	if err != nil {
		return nil, fmt.Errorf("failed to decode Q: %w", err)
	}

	key := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: new(big.Int).SetBytes(n),
			E: int(new(big.Int).SetBytes(e).Int64()),
		},
		D: new(big.Int).SetBytes(d),
		Primes: []*big.Int{
			new(big.Int).SetBytes(p),
			new(big.Int).SetBytes(q),
		},
	}

	// Precompute values
	key.Precompute()

	return key, nil
}

// rsaDecryptOAEP decrypts data using RSA-OAEP with SHA1 (standard default)
func rsaDecryptOAEP(key *rsa.PrivateKey, ciphertext []byte) ([]byte, error) {
	return rsa.DecryptOAEP(sha1.New(), rand.Reader, key, ciphertext, nil)
}
