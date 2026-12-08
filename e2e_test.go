package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"gopkg.in/yaml.v3"
)

var (
	buildOnce   sync.Once
	buildErr    error
	testBinPath string
)

func buildTestBinary() (string, error) {
	buildOnce.Do(func() {
		testBinPath, buildErr = filepath.Abs("./ffsop-test")
		if buildErr != nil {
			return
		}

		cmd := exec.Command("make", "ffsop-test")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			buildErr = fmt.Errorf("failed to build test binary: %v\nstderr: %s", err, stderr.String())
			return
		}
	})
	return testBinPath, buildErr
}

// testEnv holds environment setup for e2e tests
type testEnv struct {
	binPath string
	testDB  *TestDatabase
	tmpDir  string
	dataDir string
}

func setupTestEnv(t testing.TB, fromV1 bool) *testEnv {
	t.Helper()
	if fromV1 {
		t.Skip("legacy v1-to-v63 migration tests are skipped on the public branch (requires v63+ schema)")
	}

	// Build the test binary (cached across test runs)
	binPath, err := buildTestBinary()
	if err != nil {
		t.Fatalf("failed to build test binary: %v", err)
	}

	// Create temp directory for test files
	tmpDir, err := os.MkdirTemp("", "ffsop-e2e-*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}

	// Create test database
	testDB, err := CreateTestDatabase(tmpDir, fromV1)
	if err != nil {
		os.RemoveAll(tmpDir)
		t.Fatalf("failed to create test database: %v", err)
	}

	// Create isolated data directory for sessions
	dataDir := filepath.Join(tmpDir, "data")

	env := &testEnv{
		binPath: binPath,
		testDB:  testDB,
		tmpDir:  tmpDir,
		dataDir: dataDir,
	}

	for _, acct := range testDB.Accounts {
		if stderr, err := env.testCmd(t, "test-store-creds", acct, nil); err != nil {
			env.cleanup(t)
			t.Fatalf("failed to sign in %s: %v\nstderr: %s", acct.Shorthand, err, stderr)
		}
	}

	return env
}

func (e *testEnv) cleanup(t testing.TB) {
	t.Helper()

	cmd := exec.Command(e.binPath, "test-delete-all-creds")
	cmd.Env = append(cleanEnv(),
		"OPCLI_TEST_DATA_DIR="+e.dataDir,
	)
	cmd.Run() // ignore errors

	e.testDB.Cleanup()
	os.RemoveAll(e.tmpDir)
}

// cleanEnv returns os.Environ() with all OPCLI_ vars stripped,
// so tests aren't affected by the user's configuration.
func cleanEnv() []string {
	var env []string
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "OPCLI_") && !strings.HasPrefix(v, "INKAN") && !strings.HasPrefix(v, "FFSOP_") && !strings.HasPrefix(v, "OP_ACCOUNT=") {
			env = append(env, v)
		}
	}
	return env
}

// baseEnv returns the base environment for CLI commands.
func (e *testEnv) baseEnv() []string {
	fake, err := filepath.Abs("testdata/fake-inkan")
	if err != nil {
		panic(err)
	}
	return append(cleanEnv(),
		"OPCLI_DB_PATH="+e.testDB.Path,
		"OPCLI_TEST_DATA_DIR="+e.dataDir,
		"INKAN="+fake,
	)
}

// runCLI runs the CLI with the given args in workDir and returns stdout, stderr, and exit code
func (e *testEnv) runCLI(workDir, stdin string, extraEnv map[string]string, args ...string) (stdout, stderr string, exitCode int) {
	cmd := exec.Command(e.binPath, args...)
	cmd.Env = e.baseEnv()
	for k, v := range extraEnv {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	cmd.Dir = workDir
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	exitCode = 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		}
	}

	return outBuf.String(), errBuf.String(), exitCode
}

type yamlTestCase struct {
	Name      string            `yaml:"name"`
	Args      []string          `yaml:"args"`
	Stdin     string            `yaml:"stdin"`
	Out       string            `yaml:"out"`
	OutPrefix string            `yaml:"outPrefix"`
	Err       string            `yaml:"err"`
	ErrPrefix string            `yaml:"errPrefix"`
	ErrSuffix string            `yaml:"errSuffix"`
	Code      int               `yaml:"code"`
	Files     map[string]string `yaml:"files"`
	Env       map[string]string `yaml:"env"`
	Outputs   map[string]struct {
		Content string      `yaml:"content"`
		Mode    os.FileMode `yaml:"mode"`
	} `yaml:"outputs"`
}

func loadTestCases(t *testing.T) map[string][]yamlTestCase {
	t.Helper()
	data, err := os.ReadFile("testdata/e2e_tests.yaml")
	if err != nil {
		t.Fatalf("failed to read test cases: %v", err)
	}
	var tests map[string][]yamlTestCase
	if err := yaml.Unmarshal(data, &tests); err != nil {
		t.Fatalf("failed to parse test cases: %v", err)
	}
	return tests
}

func TestE2E(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	runTestCases(t, env, loadTestCases(t))
}

func TestE2E_Migrated(t *testing.T) {
	env := setupTestEnv(t, true)
	t.Cleanup(func() { env.cleanup(t) })

	runTestCases(t, env, loadTestCases(t))
}

func TestE2E_UnsupportedDBVersion(t *testing.T) {
	env := setupTestEnv(t, true)
	t.Cleanup(func() { env.cleanup(t) })

	// Downgrade the DB to version 4 (unsupported)
	db, err := sql.Open("sqlite3", env.testDB.Path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec("UPDATE config SET value = 4 WHERE name = 'version'")
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	_, stderr, code := env.runCLI("", "", nil, "read", "op://Private/MyLogin/password")
	if code == 0 {
		t.Error("expected non-zero exit code")
	}
	if !strings.Contains(stderr, "unsupported database version 4") {
		t.Errorf("expected unsupported version error, got: %s", stderr)
	}
}

func runTestCases(t *testing.T, env *testEnv, allTests map[string][]yamlTestCase) {
	t.Helper()
	for command, tests := range allTests {
		t.Run(command, func(t *testing.T) {
			for _, tc := range tests {
				tc := tc // capture for parallel
				t.Run(tc.Name, func(t *testing.T) {
					t.Parallel()
					// Create temp dir for this test case
					workDir, err := os.MkdirTemp("", "ffsop-test-*")
					if err != nil {
						t.Fatalf("failed to create work dir: %v", err)
					}
					defer os.RemoveAll(workDir)

					// Write input files
					for name, content := range tc.Files {
						if err := os.WriteFile(filepath.Join(workDir, name), []byte(content), 0600); err != nil {
							t.Fatalf("failed to write file %s: %v", name, err)
						}
					}

					stdout, stderr, code := env.runCLI(workDir, tc.Stdin, tc.Env, tc.Args...)
					// Errors on a migrated DB carry an extra note; expectations are shared with the unmigrated run.
					stderr = regexp.MustCompile(`(?m)^Note: this 1Password database is at schema.*\n`).ReplaceAllString(stderr, "")

					if code != tc.Code {
						t.Errorf("exit code: got %d, want %d\nstderr: %s", code, tc.Code, stderr)
					}

					if tc.Out != "" && stdout != tc.Out {
						t.Errorf("stdout:\ngot:  %q\nwant: %q", stdout, tc.Out)
					}

					if tc.OutPrefix != "" && !strings.HasPrefix(stdout, tc.OutPrefix) {
						t.Errorf("stdout:\ngot:  %q\nwant prefix: %q", stdout, tc.OutPrefix)
					}

					if tc.Err != "" && stderr != tc.Err {
						t.Errorf("stderr:\ngot:  %q\nwant: %q", stderr, tc.Err)
					}

					if tc.ErrPrefix != "" && !strings.HasPrefix(stderr, tc.ErrPrefix) {
						t.Errorf("stderr:\ngot:  %q\nwant prefix: %q", stderr, tc.ErrPrefix)
					}

					if tc.ErrSuffix != "" && !strings.HasSuffix(stderr, tc.ErrSuffix) {
						t.Errorf("stderr:\ngot:  %q\nwant suffix: %q", stderr, tc.ErrSuffix)
					}

					// Check output files
					for name, expected := range tc.Outputs {
						path := filepath.Join(workDir, name)
						content, err := os.ReadFile(path)
						if err != nil {
							t.Fatalf("failed to read output file %s: %v", name, err)
						}
						if string(content) != expected.Content {
							t.Errorf("file %s content:\ngot:  %q\nwant: %q", name, string(content), expected.Content)
						}
						info, err := os.Stat(path)
						if err != nil {
							t.Fatalf("failed to stat output file %s: %v", name, err)
						}
						if info.Mode().Perm() != expected.Mode {
							t.Errorf("file %s mode: got %o, want %o", name, info.Mode().Perm(), expected.Mode)
						}
					}
				})
			}
		})
	}
}

// With OPCLI_AUTO_ACCOUNT, a ref can resolve in an account other than the default one.
// One prompt covers it, and only that vault's key is opened.
func TestE2E_AutoAccountOnePrompt(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	log := filepath.Join(env.tmpDir, "log")
	_, stderr, code := env.runCLI("", "", map[string]string{
		"OPCLI_AUTO_ACCOUNT": "1",
		"OP_ACCOUNT":         "my",
		"FAKE_INKAN_LOG":     log,
	}, "read", "op://Shared/Work Login/password")
	if code != 0 {
		t.Fatalf("read: exit code %d; stderr: %s", code, stderr)
	}
	if lines := logLines(t, log); len(lines) != 1 || strings.Count(lines[0], "fake:") != 1 {
		t.Errorf("expected one prompt, for one key: %q", lines)
	}
}

// What is stored: files, each 0600, with neither an account password nor the account-wide
// key in any of them, sealed or not. Signing out never asks Inkan anything; signing out
// of the last account removes every file.
func TestE2E_StoredCredentials(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	if len(env.testDB.Accounts) < 2 {
		t.Fatal("this test needs a test database with at least two accounts")
	}
	files := func() map[string][]byte {
		t.Helper()
		got := map[string][]byte{}
		entries, _ := os.ReadDir(env.dataDir)
		for _, e := range entries {
			path := filepath.Join(env.dataDir, e.Name())
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if info, _ := os.Stat(path); info.Mode().Perm() != 0600 {
				t.Errorf("%s: mode %o, want 600", e.Name(), info.Mode().Perm())
			}
			got[e.Name()] = data
		}
		return got
	}
	f := files()
	if len(f) != 2 || f["credentials.json"] == nil || f["vaults.json"] == nil {
		t.Fatalf("expected credentials.json and vaults.json, got %d files", len(f))
	}
	var ix map[string]map[string]struct{ Blob string }
	if err := json.Unmarshal(f["vaults.json"], &ix); err != nil {
		t.Fatal(err)
	}
	// Every sealed blob holds its own vault's key, and nothing else. The fake seals with base64.
	for _, acct := range env.testDB.Accounts {
		sealed := ix[acct.UUID]
		if len(sealed) == 0 {
			t.Fatalf("no vaults for %s", acct.Shorthand)
		}
		for _, v := range acct.Vaults {
			s, ok := sealed[v.UUID]
			if !ok {
				continue // a system vault
			}
			key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s.Blob, "fake:"))
			if err != nil || !bytes.Equal(key, v.key) {
				t.Errorf("%s/%s: the blob should hold just the vault's key", acct.Shorthand, v.Name)
			}
		}
		for name, data := range f {
			for _, secret := range []string{acct.Password, base64.StdEncoding.EncodeToString([]byte(acct.Password))} {
				if bytes.Contains(data, []byte(secret)) {
					t.Errorf("%s holds the password of %s", name, acct.Shorthand)
				}
			}
		}
	}

	log := filepath.Join(env.tmpDir, "log")
	for _, acct := range env.testDB.Accounts {
		_, stderr, code := env.runCLI("", "", map[string]string{"FAKE_INKAN_LOG": log}, "signout", "--account", acct.Shorthand)
		if code != 0 {
			t.Fatalf("signout %s: exit code %d; stderr: %s", acct.Shorthand, code, stderr)
		}
		if bytes.Contains(files()["vaults.json"], []byte(acct.UUID)) {
			t.Errorf("signout %s: its vault keys are still there", acct.Shorthand)
		}
	}
	if lines := logLines(t, log); len(lines) != 0 {
		t.Errorf("signing out asked Inkan: %q", lines)
	}
	if f := files(); len(f) != 0 {
		t.Errorf("after signing out of every account, expected no files, got %d", len(f))
	}
}

// A command opens the keys of the vaults it reads and no others; a vault ffsop was not
// given cannot be read, and is not asked for; list asks for nothing.
func TestE2E_OnlyTheVaultsRead(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	log := filepath.Join(env.tmpDir, "log")
	run := func(args ...string) (string, int, []string) {
		t.Helper()
		os.Remove(log)
		_, stderr, code := env.runCLI("", "", map[string]string{"FAKE_INKAN_LOG": log, "OP_ACCOUNT": "my"}, args...)
		return stderr, code, logLines(t, log)
	}
	if _, code, lines := run("list"); code != 0 || len(lines) != 0 {
		t.Errorf("list: exit %d, asked %q", code, lines)
	}
	_, code, lines := run("read", "op://Private/Test Login/password")
	if code != 0 || len(lines) != 1 || strings.Count(lines[0], "fake:") != 1 || !strings.Contains(lines[0], `"items":[{"account":"my","vault":"Private","item":"Test Login","field":"password"}]`) {
		t.Errorf("read: exit %d, asked %q", code, lines)
	}
	// Inkan compares the vault with the one sealed: it must be the display name, however it was named.
	uuid := env.testDB.Accounts[0].Vaults["Private"].UUID
	if _, code, lines := run("read", "op://"+uuid+"/Test Login/password"); code != 0 || !strings.Contains(strings.Join(lines, ""), `"vault":"Private"`) {
		t.Errorf("read by vault UUID: exit %d, asked %q", code, lines)
	}

	acct := env.testDB.Accounts[0]
	if stderr, err := env.testCmd(t, "test-store-creds", acct, map[string]string{"OPCLI_TEST_VAULT": "work"}); err != nil {
		t.Fatal(stderr)
	}
	if stderr, code, lines := run("read", "op://Private/Test Login/password"); code != 1 || len(lines) != 0 || !strings.Contains(stderr, "vault not found: Private") {
		t.Errorf("a vault not given: exit %d, asked %q, stderr %s", code, lines, stderr)
	}
}

// `get` shows an item's structure without its secrets, unless asked.
func TestE2E_GetConceals(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })

	stdout, stderr, code := env.runCLI("", "", nil, "get", "op://Private/Test Login")
	if code != 0 {
		t.Fatalf("get: exit code %d; stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "testuser") || !strings.Contains(stdout, `"value": "<concealed>"`) || strings.Contains(stdout, "secret123") {
		t.Errorf("get should show the username and conceal the password, got: %s", stdout)
	}
	if !strings.Contains(stderr, "--reveal") {
		t.Errorf("get should say how to see concealed values, got stderr: %s", stderr)
	}

	stdout, stderr, code = env.runCLI("", "", nil, "get", "op://Private/Test SSH Key")
	if code != 0 {
		t.Fatalf("get: exit code %d; stderr: %s", code, stderr)
	}
	if strings.Contains(stdout, "PRIVATE KEY") {
		t.Errorf("get should conceal an SSH private key, got: %s", stdout)
	}

	stdout, stderr, code = env.runCLI("", "", nil, "get", "--reveal", "op://Private/Test Login")
	if code != 0 {
		t.Fatalf("get --reveal: exit code %d; stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "secret123") {
		t.Errorf("get --reveal should show the password, got: %s", stdout)
	}
}

// Nothing stays approved: the same read asks again.
func TestE2E_PromptEachCommand(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	log := filepath.Join(env.tmpDir, "log")
	for i := range 2 {
		_, _, code := env.runCLI("", "", map[string]string{"FAKE_INKAN_LOG": log}, "read", "op://Private/Test Login/password")
		if n := len(logLines(t, log)); code != 0 || n != i+1 {
			t.Errorf("read %d: exit code %d, %d prompts in all", i, code, n)
		}
	}
}

// `get` with several refs reads them all under one Touch ID prompt, printing
// each item's JSON in the order asked. A missing item fails the whole command
// and prints none of them.
func TestE2E_GetSeveralOnePrompt(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	promptLog := filepath.Join(env.tmpDir, "prompts")
	logEnv := map[string]string{"FAKE_INKAN_LOG": promptLog}

	stdout, stderr, code := env.runCLI("", "", logEnv, "get", "--reveal", "op://Private/Test Login", "op://Private/Test Password Item")
	if code != 0 {
		t.Fatalf("get: exit code %d; stderr: %s", code, stderr)
	}
	prompts, _ := os.ReadFile(promptLog)
	if n := strings.Count(string(prompts), "\n"); n != 1 || !strings.Contains(string(prompts), "Test Password Item") {
		t.Errorf("expected 1 Touch ID prompt naming both items, got %d: %s", n, prompts)
	}
	dec := json.NewDecoder(strings.NewReader(stdout))
	var items []map[string]any
	for dec.More() {
		var v map[string]any
		if err := dec.Decode(&v); err != nil {
			t.Fatalf("stdout is not a JSON stream: %v: %s", err, stdout)
		}
		items = append(items, v)
	}
	if len(items) != 2 || !strings.Contains(fmt.Sprint(items[0]), "secret123") {
		t.Errorf("expected Test Login then Test Password Item, got: %s", stdout)
	}

	stdout, _, code = env.runCLI("", "", nil, "get", "--reveal", "op://Private/Test Login", "op://Private/No Such Item")
	if code != 1 || stdout != "" {
		t.Errorf("a missing item: exit code %d (want 1), stdout %q (want none)", code, stdout)
	}
}

// A read records the UUID of the item a title names, and the next read of that
// title tries that item first, if its title still matches. A title several
// items share is never recorded.
func TestE2E_ItemIDCache(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	cacheFile := filepath.Join(env.dataDir, "item-ids.json")
	const title, loginID = "Test Login", "item-Test Login-uuid"

	read := func(ref, want string) {
		t.Helper()
		stdout, stderr, code := env.runCLI("", "", nil, "read", ref)
		if code != 0 || strings.TrimSpace(stdout) != want {
			t.Fatalf("read %s: exit code %d, stdout %q (want %q); stderr: %s", ref, code, stdout, want, stderr)
		}
	}
	// cached is the item ID recorded for title in Private, or "".
	vault := env.testDB.Accounts[0].UUID + "/" + env.testDB.Accounts[0].Vaults["Private"].UUID
	cached := func() string {
		t.Helper()
		var ids map[string]map[string]string
		if data, err := os.ReadFile(cacheFile); err == nil {
			if info, _ := os.Stat(cacheFile); info.Mode().Perm() != 0600 {
				t.Errorf("item-ids.json: mode %o, want 600", info.Mode().Perm())
			}
			if err := json.Unmarshal(data, &ids); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), "secret123") {
				t.Errorf("item-ids.json holds a value: %s", data)
			}
		}
		return ids[vault][title]
	}
	setCached := func(id string) {
		t.Helper()
		data, _ := json.Marshal(map[string]map[string]string{vault: {title: id}})
		if err := os.WriteFile(cacheFile, data, 0600); err != nil {
			t.Fatal(err)
		}
	}

	os.Remove(cacheFile)
	read("op://Private/Test Login/password", "secret123")
	if got := cached(); got != loginID {
		t.Errorf("after a read, cached %q, want %q", got, loginID)
	}

	// stale: the recorded item now has another title, as if renamed
	setCached("item-Test API Key-uuid")
	read("op://Private/Test Login/password", "secret123")
	if got := cached(); got != loginID {
		t.Errorf("after a stale entry, cached %q, want %q", got, loginID)
	}

	// a second "Test Login", with Test API Key's fields: only it has a credential
	db, err := sql.Open("sqlite3", env.testDB.Path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.Exec(`INSERT INTO items SELECT l.account_uuid, l.vault_uuid, 'item-copy-uuid', 0, 0, 0,
			json_set(CAST(l.data AS TEXT), '$.details', json(json_extract(CAST(k.data AS TEXT), '$.details')))
		FROM items l, items k WHERE l.item_uuid = ? AND k.item_uuid = 'item-Test API Key-uuid'`, loginID)
	db.Close()
	if err != nil {
		t.Fatal(err)
	}

	// hit: the recorded item is used, though a scan would find the first one
	setCached("item-copy-uuid")
	read("op://Private/Test Login/credential", "api-key-12345")

	// ambiguous: found by a scan, the first, and not recorded
	os.Remove(cacheFile)
	read("op://Private/Test Login/password", "secret123")
	if got := cached(); got != "" {
		t.Errorf("an ambiguous title was cached as %q", got)
	}
}

// `ffsop signin` seals the chosen vault keys for fast local reads.
func TestE2E_Signin(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	acct := env.testDB.Accounts[0]
	log := filepath.Join(env.tmpDir, "log")
	signin := func(password, inkanExit string) (string, int, []string) {
		t.Helper()
		_ = os.Remove(log)
		vars := map[string]string{"FAKE_INKAN_LOG": log, "FAKE_INKAN_EXIT": inkanExit}
		if password != "" {
			vars["OPCLI_TEST_PASSWORD"] = password
		}
		_, stderr, code := env.runCLI("", "\n", vars, "signin", "--account", acct.Email) // Enter: every vault
		return stderr, code, logLines(t, log)
	}
	signOut := func() {
		t.Helper()
		if stderr, err := env.testCmd(t, "test-delete-all-creds", acct, nil); err != nil {
			t.Fatal(stderr)
		}
	}

	signOut()
	if _, stderr, code := env.runCLI("", "", nil, "read", "op://Private/Test Login/password"); code != 1 || !strings.HasSuffix(stderr, "run 'ffsop signin'\n") {
		t.Fatalf("a read, signed out: exit %d, %s", code, stderr)
	}
	if stderr, code, _ := signin(acct.Password, "0"); code != 0 {
		t.Fatalf("signin: exit %d, %s", code, stderr)
	}
	data, _ := os.ReadFile(filepath.Join(env.dataDir, "vaults.json"))
	var ix map[string]map[string]struct{ Blob string }
	if err := json.Unmarshal(data, &ix); err != nil || len(ix[acct.UUID]) == 0 {
		t.Fatalf("no vault keys stored: %v", err)
	}
	if out, stderr, code := env.runCLI("", "", nil, "read", "op://Private/Test Login/password"); code != 0 || out != "secret123\n" {
		t.Fatalf("a read after signin: exit %d, %s", code, stderr)
	}
	// signed in again: no password needed
	if stderr, code, _ := signin("", "0"); code != 0 {
		t.Fatalf("signin again: exit %d, %s", code, stderr)
	}
}
