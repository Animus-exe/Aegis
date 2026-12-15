package aegis

import (
	"bytes"
	"encoding/json"
	"io"

	"go.yaml.in/yaml/v3"
)

const (
	composeYAMLBytes = 256 << 10
	composeYAMLNodes = 8192
	composeYAMLDepth = 32
)

// Convert one literal mapping for the same checks used on Compose JSON.
// Parser diagnostics can contain private configuration values.
func (s *repoInspection) composeJSON(raw []byte) (result []byte, ok bool) {
	defer func() {
		if !ok {
			s.issue("Some Compose YAML files were unreadable or outside the supported format or limits.")
		}
	}()
	if len(raw) == 0 || len(raw) > composeYAMLBytes {
		return nil, false
	}
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	var doc yaml.Node
	if decoder.Decode(&doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 ||
		doc.Content[0].Kind != yaml.MappingNode || decoder.Decode(new(yaml.Node)) != io.EOF {
		return nil, false
	}
	remaining := composeYAMLNodes
	value, valid := composeYAMLValue(doc.Content[0], 1, &remaining)
	if !valid {
		return nil, false
	}
	data, err := json.Marshal(value)
	return data, err == nil
}

// Only decode individual scalars. Decoding a collection would let YAML
// expand aliases and merge keys before we can enforce the traversal budget.
func composeYAMLValue(n *yaml.Node, depth int, remaining *int) (any, bool) {
	if depth > composeYAMLDepth || *remaining <= len(n.Content) {
		return nil, false
	}
	*remaining--
	switch n.Kind {
	case yaml.MappingNode:
		if n.Tag != "!!map" || len(n.Content)%2 != 0 {
			return nil, false
		}
		fields := make(map[string]any, len(n.Content)/2)
		for i := 0; i < len(n.Content); i += 2 {
			key := n.Content[i]
			if key.Kind != yaml.ScalarNode || key.Tag != "!!str" || key.Value == "<<" {
				return nil, false
			}
			if _, duplicate := fields[key.Value]; duplicate {
				return nil, false
			}
			*remaining-- // Count the key too.
			value, ok := composeYAMLValue(n.Content[i+1], depth+1, remaining)
			if !ok {
				return nil, false
			}
			fields[key.Value] = value
		}
		return fields, true
	case yaml.SequenceNode:
		if n.Tag != "!!seq" {
			return nil, false
		}
		items := make([]any, len(n.Content))
		for i, child := range n.Content {
			value, ok := composeYAMLValue(child, depth+1, remaining)
			if !ok {
				return nil, false
			}
			items[i] = value
		}
		return items, true
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!str", "!!timestamp":
			return n.Value, true
		case "!!bool", "!!int", "!!float", "!!null":
			var value any
			if n.Decode(&value) == nil {
				return value, true
			}
		}
	}
	return nil, false
}
