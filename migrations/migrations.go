// Package migrations defines the supported local database schema version.
package migrations

import "database/sql"

// SupportedVersion is the minimum 1Password local SQLite schema version
// expected by the public ffsop release.
const SupportedVersion = 63

// All is sized to SupportedVersion+1 for compatibility with version checks.
var All = make([]func(*sql.DB) error, SupportedVersion+1)
