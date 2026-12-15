package aegis

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A contract narrows a route's existing permissions. A nil segment list keeps
// the route's path matching. An explicit empty list allows only the prefix.
type RequestContract struct {
	Action     string      `json:"action"`
	Segments   []string    `json:"segments,omitzero"`
	Query      []FieldRule `json:"query,omitempty"`
	JsonFields []FieldRule `json:"jsonFields,omitempty"`
}

type FieldRule struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Required  bool     `json:"required,omitempty"`
	Values    []string `json:"values,omitempty"`
	MaxLength int      `json:"maxLength,omitempty"`
	Min       *int64   `json:"min,omitempty"`
	Max       *int64   `json:"max,omitempty"`
}

const (
	maxContractFields = 32
	// Remain exact even when the application reads JSON numbers as float64.
	maxContractUint = 1<<53 - 1
)

var (
	contractSlug = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)
	contractUUID = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
	contractJSON = regexp.MustCompile(`(?i)^[ \t]*application/json([ \t]*;[ \t]*charset[ \t]*=[ \t]*(utf-8|"utf-8"))?[ \t]*$`)
)

func (c *RequestContract) UnmarshalJSON(data []byte) error {
	*c = RequestContract{Action: "observe"}
	if _, err := decodeObject(data, c); err != nil {
		return err
	}
	if c.Action != "observe" && c.Action != "reject" {
		return errors.New("action must be observe or reject")
	}
	if len(c.Segments) > 16 {
		return errors.New("segments allows at most 16 entries")
	}
	for _, kind := range c.Segments {
		if kind != "uint" && kind != "slug" && kind != "uuid" {
			return errors.New("segments must use uint, slug or uuid")
		}
	}
	if c.JsonFields != nil && len(c.JsonFields) == 0 {
		return errors.New("jsonFields must be nonempty")
	}
	for _, fields := range [][]FieldRule{c.Query, c.JsonFields} {
		if len(fields) > maxContractFields {
			return fmt.Errorf("at most %d fields per list", maxContractFields)
		}
		seen := make(map[string]bool, len(fields))
		for _, field := range fields {
			key := strings.ToLower(field.Name)
			if seen[key] {
				return fmt.Errorf("duplicate field name %q", field.Name)
			}
			seen[key] = true
		}
	}
	return nil
}

func (f *FieldRule) UnmarshalJSON(data []byte) error {
	*f = FieldRule{}
	fields, err := decodeObject(data, f)
	if err != nil {
		return err
	}
	switch {
	case !validID(f.Name):
		return errors.New("invalid field name")
	case fields["values"] && f.Type != "enum":
		return errors.New("values requires enum")
	case fields["maxLength"] && f.Type != "text":
		return errors.New("maxLength requires text")
	case (f.Min != nil || f.Max != nil) && f.Type != "uint":
		return errors.New("min and max require uint")
	}
	switch f.Type {
	case "uint":
		for _, bound := range []*int64{f.Min, f.Max} {
			if bound != nil && (*bound < 0 || *bound > maxContractUint) {
				return fmt.Errorf("uint bounds must be 0 to %d", maxContractUint)
			}
		}
		if f.Min != nil && f.Max != nil && *f.Min > *f.Max {
			return errors.New("min cannot exceed max")
		}
	case "text":
		if f.MaxLength < 1 || f.MaxLength > 4096 {
			return errors.New("text maxLength must be 1 to 4096 bytes")
		}
	case "enum":
		if len(f.Values) == 0 || len(f.Values) > 32 {
			return errors.New("enum requires 1 to 32 values")
		}
		if err := checkList(f.Values, "values"); err != nil {
			return err
		}
		for _, v := range f.Values {
			if !contractText(v, 128) {
				return errors.New("invalid enum value or value exceeds 128 bytes")
			}
		}
	case "slug", "uuid", "bool":
	default:
		return errors.New("unsupported field type")
	}
	return nil
}

func contractWrite(method string) bool {
	return method == "POST" || method == "PUT" || method == "PATCH"
}

func (c *RequestContract) validate(r *Route) error {
	if c.Segments != nil && r.Match == "exact" {
		return errors.New("contract segments require a prefix route")
	}
	if c.JsonFields != nil && !slices.ContainsFunc(r.Methods, contractWrite) {
		return errors.New("contract jsonFields requires POST, PUT or PATCH")
	}
	if c.Action == "reject" && r.Scraping != nil {
		for _, key := range r.Scraping.PageKeys {
			if !slices.ContainsFunc(c.Query, func(f FieldRule) bool { return f.Name == key }) {
				return fmt.Errorf("scraping page key %q must appear in contract query", key)
			}
		}
	}
	return nil
}

func contractText(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for _, r := range s {
		// encoding/json replaces malformed Unicode, including lone surrogates.
		if r == utf8.RuneError || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func contractUint(raw string, min, max *int64) bool {
	if len(raw) == 0 || len(raw) > 16 || len(raw) > 1 && raw[0] == '0' {
		return false
	}
	n, err := strconv.ParseUint(raw, 10, 53)
	return err == nil && (min == nil || int64(n) >= *min) && (max == nil || int64(n) <= *max)
}

func (f *FieldRule) accepts(v any, query bool) bool {
	// JSON values must have the correct primitive type. Query parameters
	// arrive as strings, with canonical spellings for booleans and integers.
	if f.Type == "bool" {
		if query {
			return v == "true" || v == "false"
		}
		_, ok := v.(bool)
		return ok
	}
	if f.Type == "uint" && !query {
		n, ok := v.(json.Number)
		return ok && contractUint(string(n), f.Min, f.Max)
	}
	s, ok := v.(string)
	if !ok {
		return false
	}
	switch f.Type {
	case "uint":
		return contractUint(s, f.Min, f.Max)
	case "slug":
		return contractSlug.MatchString(s)
	case "uuid":
		return contractUUID.MatchString(s)
	case "text":
		return contractText(s, f.MaxLength)
	case "enum":
		return slices.Contains(f.Values, s)
	}
	return false
}

func (c *RequestContract) pathAllowed(prefix, path string) bool {
	if c.Segments == nil {
		return true
	}
	if len(c.Segments) == 0 {
		return path == prefix
	}
	// Check the canonical escaped spelling passed to the origin. The wider
	// case-insensitive route lookup is insufficient for a typed prefix.
	tail, ok := strings.CutPrefix(path, strings.TrimSuffix(prefix, "/")+"/")
	if !ok {
		return false
	}
	for i, kind := range c.Segments {
		value, rest, more := strings.Cut(tail, "/")
		rule := FieldRule{Type: kind}
		if more != (i+1 < len(c.Segments)) || !rule.accepts(value, true) {
			return false
		}
		tail = rest
	}
	return true
}

// Per-request state keeps the route configuration immutable across clients.
type contractFields struct {
	rules []FieldRule
	seen  [maxContractFields]bool
}

func (f *contractFields) add(name string, value any, query bool) bool {
	for i := range f.rules {
		rule := &f.rules[i]
		if rule.Name == name {
			if f.seen[i] || !rule.accepts(value, query) {
				return false
			}
			f.seen[i] = true
			return true
		}
	}
	return false
}

func (f *contractFields) complete() bool {
	for i, rule := range f.rules {
		if rule.Required && !f.seen[i] {
			return false
		}
	}
	return true
}

func (c *RequestContract) queryAllowed(raw string) bool {
	fields := contractFields{rules: c.Query}
	if raw == "" {
		return fields.complete()
	}
	if len(c.Query) == 0 || strings.Contains(raw, ";") {
		return false
	}
	for pair := range strings.SplitSeq(raw, "&") {
		key, val, ok := strings.Cut(pair, "=")
		if !ok {
			return false
		}
		name, keyErr := url.QueryUnescape(key)
		value, valErr := url.QueryUnescape(val)
		if keyErr != nil || valErr != nil || !fields.add(name, value, true) {
			return false
		}
	}
	return fields.complete()
}

func (c *RequestContract) checkHead(r *http.Request, route *Route, path, target string) string {
	if route.Match == "exact" && route.Prefix != path || !c.pathAllowed(route.Prefix, path) {
		return "contract_path"
	}
	_, query, _ := strings.Cut(target, "?")
	if !c.queryAllowed(query) {
		return "contract_query"
	}
	// net/http moves transfer coding into TransferEncoding. Reject a second
	// framing declaration or a length that disagrees with the parsed request.
	lengths := r.Header.Values("Content-Length")
	if r.Header.Values("Transfer-Encoding") != nil || len(lengths) > 1 ||
		len(lengths) == 1 && (r.ContentLength < 0 || lengths[0] != strconv.FormatInt(r.ContentLength, 10)) ||
		len(r.TransferEncoding) != 0 && (r.ContentLength >= 0 || !slices.Equal(r.TransferEncoding, []string{"chunked"})) {
		return "contract_body"
	}
	if len(c.JsonFields) == 0 || !contractWrite(r.Method) {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return "contract_body"
		}
		return ""
	}
	if r.ContentLength == 0 && len(r.TransferEncoding) == 0 {
		return "contract_body"
	}
	types := r.Header.Values("Content-Type")
	if len(types) != 1 || len(types[0]) != utf8.RuneCountInString(types[0]) ||
		!contractJSON.MatchString(types[0]) || r.Header.Values("Content-Encoding") != nil {
		return "contract_media"
	}
	// Avoid interpreting a different media type from the origin after
	// hop-by-hop removal or header normalization by a downstream gateway.
	for _, name := range []string{"Content_Type", "Content_Encoding", "Content_Length", "Transfer_Encoding"} {
		if r.Header.Values(name) != nil {
			return "contract_media"
		}
	}
	for _, line := range r.Header.Values("Connection") {
		for name := range strings.SplitSeq(line, ",") {
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "content-type", "content-encoding", "content-length", "transfer-encoding":
				return "contract_media"
			}
		}
	}
	return ""
}

func (c *RequestContract) checkBody(method string, body []byte) string {
	if len(c.JsonFields) == 0 || !contractWrite(method) {
		if len(body) != 0 {
			return "contract_body"
		}
		return ""
	}
	// Tokenize once without rebuilding the object. Decoding into a map would
	// silently collapse repeated field names and coerce numbers to float64.
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return "contract_body"
	}
	fields := contractFields{rules: c.JsonFields}
	for d.More() {
		key, err := d.Token()
		if err != nil {
			return "contract_body"
		}
		name, ok := key.(string)
		value, err := d.Token()
		if !ok || err != nil || !fields.add(name, value, false) {
			return "contract_body"
		}
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') || !fields.complete() {
		return "contract_body"
	}
	if _, err := d.Token(); err != io.EOF {
		return "contract_body"
	}
	return ""
}
