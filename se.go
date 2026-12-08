//go:build !test

package main

// The Secure Enclave, from se.swift. The Makefile builds libse.a and passes it, with the
// Swift runtime's library paths, in CGO_LDFLAGS: the flags Swift needs don't pass cgo's
// check of #cgo LDFLAGS.

/*
#cgo LDFLAGS: -framework CryptoKit -framework LocalAuthentication -framework Security -framework Foundation
#include <stdlib.h>
#include <stdint.h>
int se_seal(const uint8_t *req, long reqLen, uint8_t **out, long *outLen);
int se_open(const uint8_t *req, long reqLen, const char *reason, uint8_t **out, long *outLen);
*/
import "C"

import (
	"errors"
	"fmt"
	"unsafe"
)

func seResult(rc C.int, p *C.uint8_t, n C.long) ([]byte, error) {
	out := C.GoBytes(unsafe.Pointer(p), C.int(n))
	C.free(unsafe.Pointer(p))
	switch rc {
	case 0:
		return out, nil
	case 2:
		return nil, fmt.Errorf("%w (%s)", ErrAuthRefused, out)
	}
	return nil, errors.New("Secure Enclave: " + string(out))
}

func seSealJSON(req []byte) ([]byte, error) {
	var out *C.uint8_t
	var n C.long
	rc := C.se_seal((*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(req))), C.long(len(req)), &out, &n)
	return seResult(rc, out, n)
}

func seOpenJSON(req []byte, reason string) ([]byte, error) {
	r := C.CString(reason)
	defer C.free(unsafe.Pointer(r))
	var out *C.uint8_t
	var n C.long
	rc := C.se_open((*C.uint8_t)(unsafe.Pointer(unsafe.SliceData(req))), C.long(len(req)), r, &out, &n)
	return seResult(rc, out, n)
}
