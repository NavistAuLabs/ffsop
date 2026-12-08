package main

// Inkan, the sealing helper (its own repository): a small app that owns a Secure Enclave
// key, and asks for Touch ID in its own window. ffsop has it seal each vault's key at
// sign-in and, for each command, open the keys of the vaults that command reads. Inkan
// binds a key to its vault and to this build of ffsop: it shows the vault it is really
// for, and refuses any other program.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// inkanPath is the helper, ~/Applications/Inkan.app. Test builds take the INKAN variable.
func inkanPath() (string, error) {
	home, err := homeDir()
	if err != nil {
		return "", err
	}
	return lookupInkan(testVar("INKAN"), home, inkanDefault)
}

var errNoInkan = errors.New("Inkan is not installed (put Inkan.app in ~/Applications)")

// errSealedElsewhere is Inkan's exit 4, before any window: a key was sealed for another build of ffsop,
// or Inkan's own key is gone. `ffsop signin` seals the vault keys again.
var errSealedElsewhere = errors.New("Inkan does not open this for this build of ffsop")

// lookupInkan finds the helper. An INKAN that names nothing is an error.
func lookupInkan(inkanEnv, home string, useDefault bool) (string, error) {
	executable := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && !fi.IsDir() && fi.Mode()&0111 != 0
	}
	if inkanEnv != "" {
		if !executable(inkanEnv) {
			return "", fmt.Errorf("INKAN is set to %q, which is not an executable file", inkanEnv)
		}
		return inkanEnv, nil
	}
	if p := filepath.Join(home, "Applications", "Inkan.app", "Contents", "MacOS", "inkan"); useDefault && executable(p) {
		return p, nil
	}
	return "", errNoInkan
}

// The request on `inkan open`'s stdin. Inkan checks the vaults against the ones sealed
// in the blobs, and who is asking for itself; the items and For are ffsop's word.
type inkanRequest struct {
	V     int      `json:"v"`
	Blobs []string `json:"blobs"`
	Use   inkanUse `json:"use"`
	Scope string   `json:"scope"`
}

type inkanUse struct {
	Verb       string      `json:"verb"`
	Service    string      `json:"service"`
	Items      []inkanItem `json:"items,omitempty"`
	Everything bool        `json:"everything,omitempty"`
	For        string      `json:"for,omitempty"`
	Reason     string      `json:"reason,omitempty"` // the agent's own word for why, as the caller gives it: Inkan shows it as theirs
}

type inkanItem struct {
	Account string `json:"account,omitempty"`
	Vault   string `json:"vault"`
	Item    string `json:"item"`
	Field   string `json:"field,omitempty"`
	Verb    string `json:"verb,omitempty"` // a batch's row: create, write, delete or move, when its rows differ
}

const inkanMaxItems = 200 // Inkan's limit; more than this is said to be everything

// inkanUseFor says what is read.
func inkanUseFor(items []inkanItem) inkanUse {
	use := inkanUse{Verb: "read", Service: "1Password", For: forName(), Reason: os.Getenv("FFSOP_REASON")}
	for _, it := range items {
		if !slices.Contains(use.Items, it) {
			use.Items = append(use.Items, it)
		}
	}
	if len(use.Items) > inkanMaxItems {
		use.Items, use.Everything = nil, true
	}
	return use
}

// forName is the program the secrets are for, as the caller says: --for, else FFSOP_FOR.
func forName() string {
	if forFlag != "" {
		return forFlag
	}
	return os.Getenv("FFSOP_FOR")
}

// inkanRun runs the helper, and turns its exit status into an error: 3 (nobody
// approved) is ErrAuthRefused, so that ffsop exits 3 as well; 4 (the key is gone, or is
// for another build of ffsop) is errSealedElsewhere, and says to sign in.
func inkanRun(helper string, stdin []byte, args ...string) ([]byte, error) {
	cmd := exec.Command(helper, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.Bytes(), nil
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		return nil, fmt.Errorf("running Inkan: %w", err)
	}
	detail := strings.TrimSpace(stderr.String())
	var line struct{ Error, Detail string }
	if json.Unmarshal([]byte(detail), &line) == nil && line.Error != "" {
		detail = line.Error + ": " + line.Detail
	}
	switch exit.ExitCode() {
	case 3:
		return nil, fmt.Errorf("%w (%s)", ErrAuthRefused, detail)
	case 4:
		return nil, fmt.Errorf("%w (%s): run 'ffsop signin'", errSealedElsewhere, detail)
	default:
		return nil, fmt.Errorf("Inkan failed (exit %d): %s", exit.ExitCode(), detail)
	}
}

// inkanOpen opens vault keys, in order, with one Touch ID that says what for.
func inkanOpen(helper string, blobs []string, items []inkanItem) ([][]byte, error) {
	req, err := json.Marshal(inkanRequest{V: 1, Blobs: blobs, Use: inkanUseFor(items), Scope: "command"})
	if err != nil {
		return nil, err
	}
	out, err := inkanRun(helper, req, "open")
	if err != nil {
		return nil, err
	}
	var b64 []string
	if err := json.Unmarshal(out, &b64); err != nil || len(b64) != len(blobs) {
		return nil, errors.New("Inkan's answer is not a list of the keys asked for")
	}
	keys := make([][]byte, len(b64))
	for i := range b64 {
		if keys[i], err = base64.StdEncoding.DecodeString(b64[i]); err != nil {
			return nil, errors.New("Inkan's answer is not base64")
		}
	}
	return keys, nil
}

// inkanSeal seals a vault's key, for that vault and this build of ffsop. It never prompts.
func inkanSeal(helper, account, vault string, key []byte) ([]byte, error) {
	return inkanRun(helper, key, "seal", "--class", "master", "--label", "1Password",
		"--service", "1Password", "--account", account, "--vault", vault, "--lock")
}
