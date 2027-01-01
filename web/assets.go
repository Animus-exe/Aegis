// Package web embeds the private dashboard in the Aegis executable.
package web

import _ "embed"

//go:embed dashboard.html
var HTML []byte

//go:embed dashboard.css
var CSS []byte

//go:embed dashboard.js
var JS []byte

//go:embed instrument-sans.woff2
var Font []byte

//go:embed aegis.webp
var Artwork []byte

//go:embed orca.svg
var Orca []byte
