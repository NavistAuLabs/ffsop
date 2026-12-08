# Build ffsop
#
# Requirements:
# - Xcode Command Line Tools (clang, swiftc)
# - Go 1.21+
#
# ffsop is signed ad hoc unless you pass a signing identity:
#   make SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)"
# No entitlements or provisioning profile are needed. The hardened runtime keeps other
# programs from injecting code into ffsop, which Inkan hands vault keys to.
SIGN_IDENTITY ?= -

# Version can be set via command line or defaults to git describe
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")

# MACOSX_DEPLOYMENT_TARGET is read by clang; CGO_CFLAGS carries the
# same floor into go build / go test (which otherwise inherit whatever
# MACOSX_DEPLOYMENT_TARGET is set in the shell — e.g. 11.3 from a nix shell).
MACOS_MIN := 13.0
export MACOSX_DEPLOYMENT_TARGET := $(MACOS_MIN)
export CGO_CFLAGS := -mmacosx-version-min=$(MACOS_MIN)

# The Swift library and the Swift runtime's search paths go in CGO_LDFLAGS,
# not in #cgo LDFLAGS (see se.go): those don't pass cgo's flag check.
SDK := $(shell xcrun --show-sdk-path)
export CGO_LDFLAGS := $(CURDIR)/libse.a -L$(SDK)/usr/lib/swift -L/usr/lib/swift

GO_SOURCES := $(shell find . -name '*.go' -not -path './spike/*' -not -path './.worktrees/*') go.mod go.sum

.PHONY: all clean install signed test

all: ffsop

# The Secure Enclave without Inkan (se.swift), as a static library for cgo
libse.a: se.swift
	swiftc -O -parse-as-library -emit-library -static -module-name se \
		-target $(shell uname -m)-apple-macos$(MACOS_MIN) -o libse.a se.swift

ffsop: libse.a $(GO_SOURCES)
	go generate
	go build -ldflags "-X main.Version=$(VERSION)" -o ffsop .
	@rm -f obfuscation.go
	codesign --force --identifier ffsop --sign "$(SIGN_IDENTITY)" --options runtime ffsop

PREFIX ?= $(HOME)/.local
install: signed
	install -m 755 ffsop $(PREFIX)/bin/
	@echo "Now run: ffsop signin"

# Signed with a Secure Enclave key of your own, made on first use, that needs your finger to
# sign: so every build can open the keys sealed for it, and nobody else can sign one.
# Override SIGNED_ID / SIGNED_AS if opening vault keys sealed under an earlier identifier.
SIGNED_ID ?= ffsop
SIGNED_AS ?= ffsop code signing
signed: ffsop
	@sc_auth list-ctk-identities | grep -qF "$(SIGNED_AS)" || sc_auth create-ctk-identity -l "$(SIGNED_AS)" -k p-256-ne -t bio -N "$(SIGNED_AS)"
	codesign --force --identifier $(SIGNED_ID) --sign "$(SIGNED_AS)" --options runtime ffsop
	codesign --verify --strict -R '=identifier $(SIGNED_ID) and certificate leaf[subject.CN] = "$(SIGNED_AS)"' ffsop

# Test binary: it uses testdata/fake-inkan
ffsop-test: libse.a $(GO_SOURCES)
	go generate
	go build -tags test -ldflags "-X main.Version=$(VERSION)" -o ffsop-test .
	@rm -f obfuscation.go

# Run unit and e2e tests
test: libse.a
	go generate
	go test ./...
	@rm -f obfuscation.go

clean:
	rm -f ffsop ffsop-test libse.a
