// Package honey implements local HTTP decoys and signed-session cooldowns.
// The guard supplies canonical route keys and owns authorization and storage.
package honey

import (
	"errors"
	"strings"
)

const (
	PathHit      = "agent_canary"
	DirectoryHit = "agent_canary_directory"
)

// Matcher is immutable after compilation. Exact decoys never match children.
type Matcher struct {
	exact       map[string]bool
	directories []string
}

// Compile calls keyFor to resolve each reservation using the guard's own
// normalization and access policy. Reject overlaps regardless of input order.
func Compile(paths, directories []string, keyFor func(string) (string, error)) (Matcher, error) {
	if len(paths)+len(directories) > 32 {
		return Matcher{}, errors.New("agentCanary allows at most 32 paths and directories combined")
	}
	var m Matcher
	for _, raw := range directories {
		key, err := keyFor(raw)
		if err != nil {
			return Matcher{}, err
		}
		for _, other := range m.directories {
			if contains(key, other) || contains(other, key) {
				return Matcher{}, errors.New("agentCanary directories must not overlap")
			}
		}
		m.directories = append(m.directories, key)
	}
	if len(paths) != 0 {
		m.exact = make(map[string]bool, len(paths))
	}
	for _, raw := range paths {
		key, err := keyFor(raw)
		if err != nil {
			return Matcher{}, err
		}
		if m.Match(key) != "" {
			return Matcher{}, errors.New("agentCanary paths must be distinct and outside reserved directories")
		}
		m.exact[key] = true
	}
	return m, nil
}

// Match returns one fixed event code or an empty string. Neither a request
// path nor a reservation name becomes a metric or journal field.
func (m Matcher) Match(key string) string {
	if m.exact[key] {
		return PathHit
	}
	for _, dir := range m.directories {
		if contains(dir, key) {
			return DirectoryHit
		}
	}
	return ""
}

func contains(dir, key string) bool {
	rest, ok := strings.CutPrefix(key, dir)
	return ok && (rest == "" || rest[0] == '/')
}
