package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	visitorCookieName = "__Host-aegis-visit"
	visitorLifetime   = 15 * time.Minute
	visitorTimestamp  = 12 // Unix seconds followed by nanoseconds
	visitorPayload    = visitorTimestamp + 16
)

// The nonce separates anonymous browsing histories. It grants no privileges.
// A new process invalidates earlier cookies along with the in-memory history.
type visitorSigner struct {
	key [32]byte
}

func newVisitorSigner() *visitorSigner {
	v := new(visitorSigner)
	rand.Read(v.key[:])
	return v
}

func (v *visitorSigner) sign(payload []byte) []byte {
	m := hmac.New(sha256.New, v.key[:])
	m.Write(payload)
	return m.Sum(nil)
}

func (v *visitorSigner) issue(h http.Header, now time.Time) string {
	var payload [visitorPayload]byte
	binary.BigEndian.PutUint64(payload[:8], uint64(now.Unix()))
	binary.BigEndian.PutUint32(payload[8:visitorTimestamp], uint32(now.Nanosecond()))
	nonce := payload[visitorTimestamp:]
	rand.Read(nonce)
	token := append(payload[:], v.sign(payload[:])...)
	cookie := http.Cookie{
		Name: visitorCookieName, Value: base64.RawURLEncoding.EncodeToString(token),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(visitorLifetime / time.Second),
	}
	// Do not let a shared cache distribute the same identifier to other visitors.
	h.Set("Cache-Control", "private, no-store")
	for _, name := range []string{"CDN-Cache-Control", "Cloudflare-CDN-Cache-Control", "Surrogate-Control", "X-Accel-Expires"} {
		h.Del(name)
	}
	h.Add("Set-Cookie", cookie.String())
	return base64.RawURLEncoding.EncodeToString(nonce)
}

func visitorPair(part string) bool {
	name, _, _ := strings.Cut(part, "=")
	return strings.Trim(name, " \t") == visitorCookieName
}

func (v *visitorSigner) read(h http.Header, now time.Time) string {
	var token string
	for _, line := range h.Values("Cookie") {
		for part := range strings.SplitSeq(line, ";") {
			if !visitorPair(part) {
				continue
			}
			if token != "" {
				return ""
			}
			var ok bool
			token, ok = strings.CutPrefix(strings.Trim(part, " \t"), visitorCookieName+"=")
			if !ok || len(token) != base64.RawURLEncoding.EncodedLen(visitorPayload+sha256.Size) {
				return ""
			}
		}
	}
	if token == "" {
		return ""
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != visitorPayload+sha256.Size || !hmac.Equal(raw[visitorPayload:], v.sign(raw[:visitorPayload])) {
		return ""
	}
	issued := time.Unix(int64(binary.BigEndian.Uint64(raw[:8])), int64(binary.BigEndian.Uint32(raw[8:visitorTimestamp])))
	if now.Before(issued) || !now.Before(issued.Add(visitorLifetime)) {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(raw[visitorTimestamp:visitorPayload])
}

// Keep application cookies intact, including ordering, repeated names,
// quoted values and values containing '='. Remove malformed reserved pairs too.
func stripVisitorCookie(h http.Header) {
	lines := h.Values("Cookie")
	kept := lines[:0]
	for _, line := range lines {
		if strings.Contains(line, visitorCookieName) {
			parts := strings.Split(line, ";")
			rest := slices.DeleteFunc(parts, visitorPair)
			if len(rest) != len(parts) {
				line = strings.Trim(strings.Join(rest, ";"), " \t;")
				if line == "" {
					continue
				}
			}
		}
		kept = append(kept, line)
	}
	if len(kept) == 0 {
		h.Del("Cookie")
	} else {
		h["Cookie"] = kept
	}
}

func stripVisitorSetCookie(h http.Header) {
	kept := slices.DeleteFunc(h.Values("Set-Cookie"), func(line string) bool {
		pair, _, _ := strings.Cut(line, ";")
		return visitorPair(pair)
	})
	if len(kept) == 0 {
		h.Del("Set-Cookie")
	} else {
		h["Set-Cookie"] = kept
	}
}
