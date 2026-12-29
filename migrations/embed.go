package migrations

import "embed"

// FS embeds all SQL migration files executed in lexicographical order.
//
//go:embed *.sql
var FS embed.FS
