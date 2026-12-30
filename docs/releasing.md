# Release Checklist

Step-by-step process for cutting a new `ffsop` release.

## Prerequisites

- All feature work for the release is merged to `main` and CI + Audit are green.
- Version bump and changelog (steps 1–3) are prepared on a branch off `main` (e.g. `prep/vX.Y.Z`) and merged via PR into `main`.

## 1. Version Bump

One command rewrites every version touchpoint:

```sh
./scripts/set-version X.Y.Z            # preview first with --dry-run
```

This updates `VERSION` (count-guarded; aborts before writing anything if a touchpoint drifts).

`CHANGELOG.md` is intentionally **not** touched — write release notes by hand (next step).

## 2. Changelog

Add or finalise the `## [X.Y.Z] - YYYY-MM-DD` section at the top of `CHANGELOG.md` following Keep a Changelog format (`Added`, `Changed`, `Fixed`, `Removed`).

## 3. Documentation

Verify `README.md` reflects any CLI flags, 1Password database compatibility, or `inkan` integration changes.

## 4. Release Prep PR → `main`

Commit steps 1–3 on `prep/vX.Y.Z`, push, and open a PR into `main`.

**Release PR body rules:**

- **Breaking changes go first.** State clearly what changed and what users need to update in their CLI flags or scripts.
- **Write for an end user, not an implementer.** Explain *what* the feature does for someone using `ffsop` and *why* they'd care — avoid internal jargon unless a user directly configures it.
- **Group by user-facing theme with `####` headings**, not a single dense wall of terse bullets.
- **Stay concrete and scannable.** Name the command, flag, or environment variable the user actually touches, and link to `CHANGELOG.md` for full technical details (never use `--fill` or dump raw changelog paragraphs).

```sh
git push -u origin prep/vX.Y.Z
gh pr create --base main --head prep/vX.Y.Z --title "Release vX.Y.Z" --body-file - <<'EOF'
## Release vX.Y.Z

### Breaking Changes (pre-1.0)
- ...

---

### What's New

#### <User-facing theme>
...

Full technical details in [`CHANGELOG.md`](https://github.com/NavistAuLabs/ffsop/blob/main/CHANGELOG.md).
EOF
```

`main` is protected: wait for CI and Audit (`govulncheck`, workflow SHA pins) to pass before merging.

## 5. Release Pipeline

Merging the version bump to `main` automatically triggers `.github/workflows/release.yml` when `vX.Y.Z` is not yet tagged (and the repo is public):

1. Verifies `make test` on `macos-latest`.
2. Creates the GitHub Release `vX.Y.Z` with `ffsop-vX.Y.Z-src.tar.gz` and `SHA256SUMS`.
3. `NavistAu/homebrew-tap`'s pull-based `Sync Formulas` workflow updates `Formula/ffsop.rb` automatically within 30 minutes (or trigger manually with `gh workflow run sync-formulas.yml -R NavistAu/homebrew-tap -f formula=ffsop`).

## 6. Verify Publish

- **GitHub Release:** `gh release view vX.Y.Z --repo NavistAuLabs/ffsop`
- **Homebrew:** `brew info NavistAu/tap/ffsop`
