// Package web embeds the built React dashboard (web/dist) so the Go
// binary can serve it directly.
package web

import "embed"

//go:embed all:dist
var Dist embed.FS
