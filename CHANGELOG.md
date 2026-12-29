# Changelog

All notable changes to `ffsop` will be documented in this file.

## [0.1.0] - Unreleased

### Added
- Hardened divergent fork of `jeremyschlatter/opcli` with per-vault Secure Enclave key sealing (no stored account password or account-wide key).
- Native integration with [inkan](https://github.com/NavistAu/inkan) for agent-aware Touch ID prompts (`FFSOP_FOR`, `FFSOP_REASON`, per-vault sealed bindings).
- Read-only local SQLite reader (~30× faster than `op`), automatically used by `inkan-op` as a fast-read accelerator when on `PATH`.
- Minimal v63+ local SQLite schema support on the public branch.
