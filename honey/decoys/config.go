// Package decoys serves local synthetic content. It has no origin connection
// and never logs request data. Aegis owns the public routes and telemetry.
package decoys

import (
	"crypto/rand"
	"strings"
	"time"
)

// One table drives policy reservations, dispatch and crawler exclusions.
const (
	Archive = "agent_canary_archive"
	Notes   = "agent_canary_notes"
	Export  = "agent_canary_export"
	Drip    = "agent_canary_drip"
	Verify  = "agent_canary_verify"
	Robots  = "robots"
)

var routes = [...]struct {
	path      string
	directory bool
	code      string
}{
	{"/archive", true, Archive},
	{"/internal-notes", false, Notes},
	{"/export", false, Export},
	{"/drip", true, Drip},
	{"/verify", true, Verify},
	{"/.well-known/agent-access", true, Verify},
}

// Reservations returns the exact names and subtrees owned by a mount.
// A dedicated directory keeps even unrecognized children off the origin.
// At the site root, reserve only the six endpoints.
func Reservations(prefix string, serveRobots bool) (paths, directories []string) {
	if serveRobots {
		paths = append(paths, "/robots.txt")
	}
	if prefix != "/" {
		return paths, []string{prefix}
	}
	for _, route := range routes {
		if route.directory {
			directories = append(directories, route.path)
		} else {
			paths = append(paths, route.path)
		}
	}
	return paths, directories
}

// Lookup takes a normalized site path. The prefix is validated by Aegis.
func Lookup(prefix, key string, serveRobots bool) string {
	if serveRobots && key == "/robots.txt" {
		return Robots
	}
	if prefix != "/" {
		suffix, ok := strings.CutPrefix(key, prefix)
		if !ok {
			return ""
		}
		if suffix == "" {
			return Archive
		}
		key = suffix
	}
	for _, route := range routes {
		if key == route.path || route.directory && strings.HasPrefix(key, route.path+"/") {
			return route.code
		}
	}
	return ""
}

type Config struct {
	// BasePath is empty for the site root. It comes from the validated
	// configuration, never the request URL or Host header.
	BasePath                                            string
	Secret                                              []byte
	AdmitDeception                                      bool
	MaxDripDuration, DripChunkDelay                     time.Duration
	MaxConcurrent, MaxPerIP                             int
	BaseDelay, MaxDelay                                 time.Duration
	HashRounds, PowMinBits, PowBitsPerDepth, PowMaxBits int
	ExportPageSize                                      int
}

// DefaultConfig uses a separate signing key per instance. Challenge tokens
// grant no privileges and are invalidated on restart.
func DefaultConfig() *Config {
	secret := make([]byte, 32)
	rand.Read(secret)
	return &Config{
		Secret:          secret,
		MaxDripDuration: 60 * time.Second, DripChunkDelay: 1200 * time.Millisecond,
		MaxConcurrent: 8, MaxPerIP: 2,
		BaseDelay: 500 * time.Millisecond, MaxDelay: 10 * time.Second,
		HashRounds: 400_000, PowMinBits: 26, PowBitsPerDepth: 2, PowMaxBits: 34,
		ExportPageSize: 50,
	}
}

func (cfg *Config) verifyURL() string {
	if cfg == nil {
		return "/verify"
	}
	return cfg.BasePath + "/verify"
}
