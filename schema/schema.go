// Package schema carries the kit's JSON Schema files inside the program.
package schema

import "embed"

// Files holds catalog.v1, dns.v1 and secrets.v1.
//
//go:embed *.schema.json
var Files embed.FS
