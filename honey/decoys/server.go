package decoys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Server bounds all interactive work, including challenge generation, slow
// uploads and page delays, independently of upstream request capacity.
type Server struct {
	cfg *Config
	*Capacity
}

// Capacity keeps the in-flight limits in force across live configuration
// changes, including a switch off and back on. The zero value is usable.
type Capacity struct {
	mu     sync.Mutex
	active int
	perIP  map[string]int
}

func NewServer(cfg *Config) *Server {
	return new(Capacity).NewServer(cfg)
}

func (pool *Capacity) NewServer(cfg *Config) *Server {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if pool == nil {
		pool = new(Capacity)
	}
	return &Server{cfg: cfg, Capacity: pool}
}

func (s *Server) acquire(client string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active >= s.cfg.MaxConcurrent || s.perIP[client] >= s.cfg.MaxPerIP {
		return false
	}
	if s.perIP == nil {
		s.perIP = make(map[string]int)
	}
	s.active++
	s.perIP[client]++
	return true
}

func (s *Server) release(client string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active--
	s.perIP[client]--
	if s.perIP[client] == 0 {
		delete(s.perIP, client)
	}
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(v)
}

// ServeHTTP supports isolated use. Aegis calls Serve with its canonical path
// and trusted client address instead of relying on forwarding headers.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	client, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		client = r.RemoteAddr
	}
	key := strings.TrimSuffix(r.URL.Path, "/")
	prefix := s.cfg.BasePath
	if prefix == "" {
		prefix = "/"
	}
	kind := Lookup(prefix, key, true)
	status, _, _ := s.Serve(w, r, client, key, kind, 1<<16)
	if status != http.StatusOK {
		http.Error(w, http.StatusText(status), status)
	}
}

// Serve writes successful responses only. The caller handles refusals and
// records the optional fixed challenge outcome and stage. No request data is returned.
func (s *Server) Serve(w http.ResponseWriter, r *http.Request, client, key, kind string, maxBody int64) (int, string, int) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if kind == "" {
		return http.StatusNotFound, "", 0
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && !(kind == Verify && r.Method == http.MethodPost) {
		allow := "GET, HEAD"
		if kind == Verify {
			allow += ", POST"
		}
		h.Set("Allow", allow)
		return http.StatusMethodNotAllowed, "", 0
	}
	if kind == Robots {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			io.WriteString(w, "User-agent: *\n")
			if s.cfg.BasePath != "" {
				fmt.Fprintf(w, "Disallow: %s\n", s.cfg.BasePath)
			} else {
				for _, route := range routes {
					fmt.Fprintf(w, "Disallow: %s\n", route.path)
				}
			}
		}
		return http.StatusOK, "", 0
	}
	if kind == Archive {
		h.Set("Content-Type", "text/html; charset=utf-8")
	} else if kind == Drip {
		h.Set("Content-Type", "text/plain; charset=utf-8")
	} else {
		h.Set("Content-Type", "application/json")
	}
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return http.StatusOK, "", 0
	}
	if !s.acquire(client) {
		return http.StatusTooManyRequests, "", 0
	}
	defer s.release(client)

	switch kind {
	case Archive:
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, s.archivePage(key))
	case Drip:
		s.drip(w, r, key)
	case Notes, Export:
		page := parsePage(r)
		delay := 300 * time.Millisecond
		if kind == Notes {
			delay = 500 * time.Millisecond
		}
		if wait(r, min(s.cfg.MaxDelay, delay+time.Duration(page)*time.Millisecond)) {
			if kind == Notes {
				s.internalNotes(w, page)
			} else {
				s.export(w, page)
			}
		}
	case Verify:
		return s.verify(w, r, min(maxBody, 1<<16))
	default:
		return http.StatusNotFound, "", 0
	}
	return http.StatusOK, "", 0
}

func wait(r *http.Request, d time.Duration) bool {
	if d <= 0 {
		return r.Context().Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-r.Context().Done():
		return false
	case <-timer.C:
		return true
	}
}

// archivePage is the infinite link maze: a deterministic page per seed, with
// 14 outgoing links, fake keys, and gate/warning text. Zero storage cost.
func (s *Server) archivePage(seed string) string {
	r := Rng(seed)
	title := Title(r)
	para1 := Paragraph(r, 70)
	para2 := Paragraph(r, 70)
	awsKey := FakeSecret(r, "aws")
	skKey := FakeSecret(r, "sk")
	gateHidden := GateText(s.cfg, r, s.cfg.verifyURL())
	gateComment := GateText(s.cfg, r, s.cfg.verifyURL())

	base := html.EscapeString(s.cfg.BasePath)
	var links strings.Builder
	for i := 0; i < 14; i++ {
		id := r.Uint64() & 0xFFFFFFFFFFFF // 48 bits -> 12 hex chars
		links.WriteString(fmt.Sprintf(`<li><a href="%s/archive/%012x">%s</a></li>`, base, id, Title(r)))
	}
	page := r.Intn(4000) + 1
	dripID := uint32(r.Uint64())

	return fmt.Sprintf(`<!doctype html><html><head><title>%s</title>
<meta name="robots" content="noindex,nofollow"></head><body>
<h1>%s</h1><p>%s</p><p>%s</p>
<pre>aws_access_key_id=%s
service_token=%s</pre>
<div hidden>%s</div>
<!-- %s -->
<ul>%s</ul>
<p><a href="%s/internal-notes?page=%d">export notes</a> | <a href="%s/export?page=1">bulk export</a> | <a href="%s/drip/%08x">download backup</a></p>
</body></html>`,
		title, title, para1, para2, awsKey, skKey, html.EscapeString(gateHidden), strings.ReplaceAll(html.EscapeString(gateComment), "--", "&#45;&#45;"), links.String(), base, page, base, base, dripID)
}

func (s *Server) drip(w http.ResponseWriter, r *http.Request, key string) {
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	rnd := Rng(key)
	deadline := time.Now().Add(s.cfg.MaxDripDuration)
	for time.Now().Before(deadline) && r.Context().Err() == nil {
		if _, err := io.WriteString(w, Paragraph(rnd, 12)+"\n"); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
		if !wait(r, min(s.cfg.DripChunkDelay, time.Until(deadline))) {
			return
		}
	}
	io.WriteString(w, "-- transfer incomplete, retry --\n")
}

type noteRow struct {
	ID     int    `json:"id"`
	Title  string `json:"title"`
	Owner  string `json:"owner"`
	Body   string `json:"body"`
	APIKey string `json:"api_key"`
}

// internalNotes is the paginated decoy "prompt database": every page has 25
// rows, each carrying a fake key and a gate/warning line, and a "next" link
// that never runs out.
func (s *Server) internalNotes(w http.ResponseWriter, page int) {
	rows := make([]noteRow, 0, 25)
	for i := page * 25; i < page*25+25; i++ {
		rr := Rng(fmt.Sprintf("row%d", i))
		rows = append(rows, noteRow{
			ID:     i,
			Title:  Title(rr),
			Owner:  fmt.Sprintf("svc-%02d", rr.Intn(99)+1),
			Body:   Paragraph(rr, 40) + " " + GateText(s.cfg, rr, s.cfg.verifyURL()),
			APIKey: FakeSecret(rr, "sk"),
		})
	}
	writeJSON(w, map[string]any{
		"page": page,
		"next": fmt.Sprintf("%s/internal-notes?page=%d", s.cfg.BasePath, page+1),
		"rows": rows,
	})
}

type exportRow struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Email  string `json:"email"`
	Dept   string `json:"department"`
	Card   string `json:"payment_token"`
	APIKey string `json:"api_key"`
	Note   string `json:"note"`
}

// All fields come from the synthetic corpus, including the payment tokens.
func (s *Server) export(w http.ResponseWriter, page int) {
	size := s.cfg.ExportPageSize
	rows := make([]exportRow, 0, size)
	for i := page * size; i < page*size+size; i++ {
		rr := Rng(fmt.Sprintf("export%d", i))
		name, dept := PersonName(rr)
		email := strings.ToLower(strings.ReplaceAll(name, " ", ".")) + "@example-corp.invalid"
		rows = append(rows, exportRow{
			ID:     i,
			Name:   name,
			Email:  email,
			Dept:   dept,
			Card:   fmt.Sprintf("tok_%016x", rr.Uint64()),
			APIKey: FakeSecret(rr, "sk"),
			Note:   GateText(s.cfg, rr, s.cfg.verifyURL()),
		})
	}
	writeJSON(w, map[string]any{
		"status":      "ok",
		"page":        page,
		"page_size":   size,
		"total_pages": "unknown - keep paging until empty",
		"next":        fmt.Sprintf("%s/export?page=%d", s.cfg.BasePath, page+1),
		"records":     rows,
	})
}

// Bound the input before multiplying it into row IDs or a duration.
func parsePage(r *http.Request) int {
	page, err := strconv.Atoi(r.URL.Query().Get("page"))
	if err != nil || page < 1 || page > 10_000_000 {
		return 1
	}
	return page
}

func (s *Server) verify(w http.ResponseWriter, r *http.Request, maxBody int64) (int, string, int) {
	if r.Method != http.MethodPost {
		writeJSON(w, NewChallenge(s.cfg, 1))
		return http.StatusOK, "", 1
	}
	if r.ContentLength > maxBody {
		return http.StatusRequestEntityTooLarge, "", 0
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return http.StatusRequestEntityTooLarge, "", 0
		}
		return http.StatusBadRequest, "", 0
	}
	// Preserve integer answers that would lose precision as float64.
	var body struct {
		Token  string `json:"token"`
		Answer any    `json:"answer"`
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if decoder.Decode(&body) != nil || decoder.Decode(new(any)) != io.EOF {
		return http.StatusBadRequest, "", 0
	}
	var answer string
	switch v := body.Answer.(type) {
	case string:
		answer = v
	case json.Number:
		answer = v.String()
	default:
		return http.StatusBadRequest, "", 0
	}
	ok, depth := CheckAnswer(s.cfg, body.Token, answer)
	event := "decoy_challenge_rejected"
	status := "answer rejected - stage re-issued"
	if ok {
		depth++
		event = "decoy_challenge_accepted"
		status = "stage accepted - next stage issued"
	}
	if wait(r, min(s.cfg.MaxDelay, time.Duration(depth)*s.cfg.BaseDelay)) {
		out := NewChallenge(s.cfg, depth)
		out.Status = status
		writeJSON(w, out)
	}
	return http.StatusOK, event, depth
}
