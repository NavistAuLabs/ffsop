//go:build test

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// A fake Secure Enclave: a sealed blob is its place and its bytes. What opening asks is
// appended to $FAKE_SE_LOG; $FAKE_SE_REFUSE refuses it.
func seSealJSON(req []byte) ([]byte, error) {
	var seals []seSeal
	if err := json.Unmarshal(req, &seals); err != nil {
		return nil, err
	}
	for i, s := range seals {
		seals[i].Key, seals[i].Blob = []byte("handle"), append(append([]byte{}, s.Place...), s.Blob...)
	}
	return json.Marshal(seals)
}

func seOpenJSON(req []byte, reason string) ([]byte, error) {
	if log := os.Getenv("FAKE_SE_LOG"); log != "" {
		f, err := os.OpenFile(log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
		if err != nil {
			return nil, err
		}
		fmt.Fprintln(f, reason)
		f.Close()
	}
	if os.Getenv("FAKE_SE_REFUSE") != "" {
		return nil, fmt.Errorf("%w (fake)", ErrAuthRefused)
	}
	var seals []seSeal
	if err := json.Unmarshal(req, &seals); err != nil {
		return nil, err
	}
	for i, s := range seals {
		if n := len(s.Place); len(s.Blob) < n || string(s.Blob[:n]) != string(s.Place) {
			return nil, errors.New("Secure Enclave: not this vault's key")
		}
		seals[i].Blob = s.Blob[len(s.Place):]
	}
	return json.Marshal(seals)
}
