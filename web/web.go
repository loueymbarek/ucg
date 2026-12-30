// Package web has the finished pages for people. They are made from src with "npm run build".
package web

import "embed"

//go:embed dist
var Files embed.FS
