// Package examples supplies the starter configuration used by the CLI.
package examples

import _ "embed"

//go:embed config.server.example.json
var ServerConfig []byte
