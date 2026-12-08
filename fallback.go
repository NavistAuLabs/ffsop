package main

// Without Inkan, ffsop seals vault keys to a Secure Enclave key itself, and Touch ID is
// asked for in the system's prompt, which can say little. Sign-in chooses: a key Inkan
// sealed is never opened this way, so that taking Inkan away cannot lead to the lesser prompt.

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"unicode"
)

// seSeal is a vault's key on its way into or out of the Secure Enclave's keeping.
type seSeal struct {
	Place []byte `json:"place"` // the account and vault it is bound to
	Key   []byte `json:"key"`   // the Secure Enclave key's handle
	Blob  []byte `json:"blob"`
}

func sePlace(account, vault string) []byte {
	place, _ := json.Marshal([]string{account, vault})
	return place
}

// sePrompt is the end of "ffsop is trying to ...".
func sePrompt(vaults []string) string {
	var names []string
	for _, v := range vaults {
		v = strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, v)
		if !slices.Contains(names, v) {
			names = append(names, v)
		}
	}
	return "read from " + strings.Join(names, ", ")
}

func seSealAll(seals []seSeal) ([]seSeal, error) {
	return seCall(seals, seSealJSON)
}

func seOpenAll(seals []seSeal, reason string) ([]seSeal, error) {
	return seCall(seals, func(req []byte) ([]byte, error) { return seOpenJSON(req, reason) })
}

func seCall(seals []seSeal, call func([]byte) ([]byte, error)) ([]seSeal, error) {
	for i := range seals { // JSON null is not Data to Swift
		if seals[i].Key == nil {
			seals[i].Key = []byte{}
		}
	}
	req, err := json.Marshal(seals)
	if err != nil {
		return nil, err
	}
	out, err := call(req)
	if err != nil {
		return nil, err
	}
	var got []seSeal
	if err := json.Unmarshal(out, &got); err != nil || len(got) != len(seals) {
		return nil, errors.New("Secure Enclave: not the keys asked for")
	}
	return got, nil
}
