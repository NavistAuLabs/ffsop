package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestLookupInkan(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "inkan")
	plain := filepath.Join(dir, "plain")
	os.WriteFile(exe, []byte("#!/bin/sh\n"), 0755)
	os.WriteFile(plain, []byte("x"), 0644)
	home := filepath.Join(dir, "home")
	installed := filepath.Join(home, "Applications", "Inkan.app", "Contents", "MacOS", "inkan")
	os.MkdirAll(filepath.Dir(installed), 0755)
	os.WriteFile(installed, []byte("#!/bin/sh\n"), 0755)

	for _, tc := range []struct {
		name, env, home string
		useDefault      bool
		want            string
		wantErr         bool
	}{
		{"INKAN wins", exe, home, true, exe, false},
		{"INKAN missing is an error, not a fall back", filepath.Join(dir, "nope"), home, true, "", true},
		{"INKAN not executable", plain, home, true, "", true},
		{"INKAN a directory", dir, home, true, "", true},
		{"the default place", "", home, true, installed, false},
		{"the default place is not looked at when not allowed", "", home, false, "", true},
		{"not installed", "", filepath.Join(dir, "empty"), true, "", true},
	} {
		got, err := lookupInkan(tc.env, tc.home, tc.useDefault)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: got %q, %v; want %q, error %v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

func TestInkanUseFor(t *testing.T) {
	forFlag = "keymule"
	defer func() { forFlag = "" }()
	it := inkanItem{Account: "my", Vault: "P", Item: "i", Field: "f"}
	req, _ := json.Marshal(inkanRequest{V: 1, Blobs: []string{"QQ=="}, Use: inkanUseFor([]inkanItem{it, it}), Scope: "command"})
	// the JSON Inkan parses strictly: only its fields, empty ones left out
	if got, want := string(req), `{"v":1,"blobs":["QQ=="],"use":{"verb":"read","service":"1Password","items":[{"account":"my","vault":"P","item":"i","field":"f"}],"for":"keymule"},"scope":"command"}`; got != want {
		t.Errorf("request:\ngot  %s\nwant %s", got, want)
	}
	var many []inkanItem
	for i := 0; i <= inkanMaxItems; i++ {
		many = append(many, inkanItem{Vault: "V", Item: strings.Repeat("x", i+1)})
	}
	if u := inkanUseFor(many); !u.Everything || len(u.Items) != 0 {
		t.Errorf("more items than Inkan takes should say everything: %d items", len(u.Items))
	}
}

func TestChooseVaults(t *testing.T) {
	all := []vaultKey{{name: "Crypto"}, {name: "Infra"}, {name: "Private"}}
	for in, want := range map[string]string{"\n": "Crypto Infra Private", "2\n": "Infra", "3, 2\n": "Private Infra", "23\n": "Infra Private", "4\n": "error", "x\n2\n": "Infra", "0\n\n": "Crypto Infra Private", "": "error"} {
		got, err := chooseVaults(all, strings.NewReader(in), io.Discard)
		var names []string
		for _, k := range got {
			names = append(names, k.name)
		}
		if s := strings.Join(names, " "); err != nil && want != "error" || err == nil && s != want {
			t.Errorf("chooseVaults(%q) = %q, %v; want %q", in, s, err, want)
		}
	}
}

// testCmd runs one of the test build's own commands (test-store-creds ...) for an account.
func (e *testEnv) testCmd(t testing.TB, cmdName string, acct *TestAccount, extra map[string]string) (stderr string, err error) {
	t.Helper()
	cmd := exec.Command(e.binPath, cmdName)
	cmd.Env = append(e.baseEnv(),
		"OPCLI_TEST_ACCOUNT_UUID="+acct.UUID, "OPCLI_TEST_PASSWORD="+acct.Password, "OPCLI_TEST_EMAIL="+acct.Email,
		"OPCLI_TEST_SHORTHAND="+acct.Shorthand, "OPCLI_TEST_URL="+acct.URL)
	for k, v := range extra {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	err = cmd.Run()
	return errBuf.String(), err
}

func (e *testEnv) exists(name string) bool {
	_, err := os.Stat(filepath.Join(e.dataDir, name))
	return err == nil
}

func logLines(t testing.TB, path string) []string {
	t.Helper()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	} else if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

const sharedRef = "op://Shared/Work Login/password"

// Sign-in seals each vault for itself and locks it to ffsop. Inkan's exit 3 is ffsop's exit 3;
// its exit 4 says to sign in again; without Inkan there is an error and nothing else.
func TestE2E_Inkan(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	log := filepath.Join(env.tmpDir, "log")
	acct := env.testDB.Accounts[0]
	stderr, err := env.testCmd(t, "test-store-creds", acct, map[string]string{"FAKE_INKAN_LOG": log})
	if err != nil {
		t.Fatal(stderr)
	}
	lines := logLines(t, log)
	if len(lines) == 0 || !slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(l, "--account my --vault Private --lock") }) {
		t.Errorf("sign-in: %q", lines)
	}
	for _, l := range lines {
		if !strings.HasPrefix(l, "seal ") || !strings.HasSuffix(l, "--lock") {
			t.Errorf("sign-in should only seal, locked: %q", l)
		}
	}

	vars := map[string]string{"OP_ACCOUNT": "my", "OPCLI_AUTO_ACCOUNT": "1"}
	for exit, want := range map[string]struct {
		code int
		text string
	}{"3": {exitAuthRefused, "cancelled"}, "4": {1, "ffsop signin"}, "1": {1, "boom"}} {
		vars["FAKE_INKAN_EXIT"] = exit
		if _, stderr, code := env.runCLI("", "", vars, "read", sharedRef); code != want.code || !strings.Contains(stderr, want.text) {
			t.Errorf("Inkan exit %s: ffsop exit %d; stderr: %s", exit, code, stderr)
		}
	}
	delete(vars, "FAKE_INKAN_EXIT")
	// sealed by Inkan: taking it away gets an error, never the system's prompt
	vars["INKAN"], vars["FAKE_SE_LOG"] = "", log+".se"
	if _, stderr, code := env.runCLI("", "", vars, "read", sharedRef); code != 1 || !strings.Contains(stderr, "Inkan is not installed") {
		t.Errorf("no Inkan: exit %d; stderr: %s", code, stderr)
	}
	if lines := logLines(t, log+".se"); len(lines) > 0 {
		t.Errorf("asked in the system's prompt: %q", lines)
	}
}

// Signed in without Inkan: reads ask once, in the system's prompt, naming only the vaults.
func TestE2E_NoInkan(t *testing.T) {
	env := setupTestEnv(t, false)
	t.Cleanup(func() { env.cleanup(t) })
	acct, log := env.testDB.Accounts[0], filepath.Join(env.tmpDir, "se")
	os.Remove(filepath.Join(env.dataDir, vaultsFile))
	os.Remove(filepath.Join(env.dataDir, credentialsFile))
	if stderr, err := env.testCmd(t, "test-store-creds", acct, map[string]string{"INKAN": ""}); err != nil || !strings.Contains(stderr, "Inkan is not installed") {
		t.Fatal(err, stderr)
	}
	vars := map[string]string{"INKAN": "", "OP_ACCOUNT": "my", "FAKE_SE_LOG": log}
	ref := "op://Private/Test Login/password"
	if out, stderr, code := env.runCLI("", "", vars, "read", ref); code != 0 || out == "" {
		t.Fatalf("exit %d; stderr: %s", code, stderr)
	}
	if lines := logLines(t, log); !slices.Equal(lines, []string{"read from Private"}) {
		t.Errorf("asked: %q", lines)
	}
	vars["FAKE_SE_REFUSE"] = "1"
	if _, stderr, code := env.runCLI("", "", vars, "read", ref); code != exitAuthRefused {
		t.Errorf("refused: exit %d; stderr: %s", code, stderr)
	}
	delete(vars, "FAKE_SE_REFUSE")
	// Inkan installed later: still the system's prompt, until the next sign-in
	delete(vars, "INKAN")
	if _, stderr, code := env.runCLI("", "", vars, "read", ref); code != 0 {
		t.Errorf("Inkan installed since: exit %d; stderr: %s", code, stderr)
	}
	// a vault renamed in the file is not shown under another's name
	path := filepath.Join(env.dataDir, vaultsFile)
	data, _ := os.ReadFile(path)
	os.WriteFile(path, bytes.ReplaceAll(data, []byte(`"Private"`), []byte(`"Decoy"`)), 0600)
	if _, stderr, code := env.runCLI("", "", vars, "read", "op://Decoy/Test Login/password"); code != 1 || !strings.Contains(stderr, "not this vault") {
		t.Errorf("renamed vault: exit %d; stderr: %s", code, stderr)
	}
}
