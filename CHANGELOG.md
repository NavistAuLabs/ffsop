# Changelog

All notable changes to `ffsop` will be documented in this file.

## [0.1.0] - Unreleased

### Added
- Hardened divergent fork of `jeremyschlatter/opcli` with per-vault Secure Enclave key sealing (no stored account password or account-wide key).
- Native integration with [inkan](https://github.com/NavistAu/inkan) for agent-aware Touch ID prompts (`FFSOP_FOR`, `FFSOP_REASON`, per-vault sealed bindings).
- Official 1Password Go SDK write daemon (`ffsop serve`) and batched write tool (`ffsop tool batch`) for atomic multi-item writes under a single Touch ID prompt.
- Minimal v63+ local SQLite schema support on the public branch.
