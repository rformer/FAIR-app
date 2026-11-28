// Package bootstrap embeds the database role bootstrap (F-001 T-02,
// ADR-007): 0001_roles.sql, which scripts/db-bootstrap.sh runs through psql
// and internal/dbbootstrap runs from Go (F-014 T-17, design §3.6). The SQL
// file is the reference for both.
package bootstrap

import _ "embed"

// Roles is db/bootstrap/0001_roles.sql.
//
//go:embed 0001_roles.sql
var Roles string
