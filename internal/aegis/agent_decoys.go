package aegis

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"aegis/honey"
	"aegis/honey/decoys"
)

// DecoyPolicy is explicitly enabled by a mount prefix. The site root opts
// into the original six endpoints, never a reservation of the whole site.
type DecoyPolicy struct {
	Level           string `json:"level,omitempty"`
	Intensity       string `json:"intensity,omitempty"`
	Prefix          string `json:"prefix"`
	ServeRobots     bool   `json:"serveRobots,omitempty"`
	AdmitDeception  bool   `json:"admitDeception,omitempty"`
	MaxConcurrent   int    `json:"maxConcurrent"`
	MaxPerIP        int    `json:"maxPerIP"`
	MaxDripSeconds  int    `json:"maxDripSeconds"`
	DripChunkMs     int    `json:"dripChunkMs"`
	BaseDelayMs     int    `json:"baseDelayMs"`
	MaxDelayMs      int    `json:"maxDelayMs"`
	HashRounds      int    `json:"hashRounds"`
	PowMinBits      int    `json:"powMinBits"`
	PowMaxBits      int    `json:"powMaxBits"`
	PowBitsPerDepth int    `json:"powBitsPerDepth"`
	ExportPageSize  int    `json:"exportPageSize"`

	key string
}

func (p *DecoyPolicy) UnmarshalJSON(data []byte) error {
	d := decoys.DefaultConfig()
	*p = DecoyPolicy{Level: "interactive", Intensity: "custom",
		MaxConcurrent: d.MaxConcurrent, MaxPerIP: d.MaxPerIP,
		MaxDripSeconds: int(d.MaxDripDuration / time.Second), DripChunkMs: int(d.DripChunkDelay.Milliseconds()),
		BaseDelayMs: int(d.BaseDelay.Milliseconds()), MaxDelayMs: int(d.MaxDelay.Milliseconds()),
		HashRounds: d.HashRounds, PowMinBits: d.PowMinBits, PowMaxBits: d.PowMaxBits,
		PowBitsPerDepth: d.PowBitsPerDepth, ExportPageSize: d.ExportPageSize,
	}
	keys, err := decodeObject(data, p)
	if err != nil {
		return err
	}
	if keys["level"] && !keys["intensity"] {
		p.Intensity = "medium"
	}
	if !validDecoyChoice(p.Level, p.Intensity) {
		return errors.New("use monitor, interactive or guarded with low, medium or high intensity")
	}
	if !keys["maxPerIP"] {
		p.MaxPerIP = min(p.MaxPerIP, p.MaxConcurrent)
	}
	path, target, err := canonicalTarget(p.Prefix)
	switch {
	case err != nil || path != target || strings.Contains(path, "*") || path != "/" && strings.HasSuffix(path, "/"):
		return errors.New("decoys.prefix requires / or a directory without wildcards, a query or a trailing slash")
	case p.MaxConcurrent < 1 || p.MaxConcurrent > 64 || p.MaxPerIP < 1 || p.MaxPerIP > p.MaxConcurrent:
		return errors.New("decoys requires maxConcurrent in 1..64 and maxPerIP in 1..maxConcurrent")
	case p.MaxDripSeconds < 1 || p.MaxDripSeconds > 60 || p.DripChunkMs < 100 || p.DripChunkMs > 10000:
		return errors.New("decoys requires maxDripSeconds in 1..60 and dripChunkMs in 100..10000")
	case p.BaseDelayMs < 0 || p.BaseDelayMs > 10000 || p.MaxDelayMs < 0 || p.MaxDelayMs > 10000:
		return errors.New("decoy delays must be in 0..10000 milliseconds")
	case p.HashRounds < 1 || p.HashRounds > 400000 || p.ExportPageSize < 1 || p.ExportPageSize > 100:
		return errors.New("decoys requires hashRounds in 1..400000 and exportPageSize in 1..100")
	case p.PowMinBits < 1 || p.PowMinBits > p.PowMaxBits || p.PowMaxBits > 34 || p.PowBitsPerDepth < 0 || p.PowBitsPerDepth > 34:
		return errors.New("decoys requires 1 <= powMinBits <= powMaxBits <= 34 and powBitsPerDepth in 0..34")
	}
	p.Prefix, p.key = path, pathKey(path)
	return nil
}

func (p *DecoyPolicy) server(timeout time.Duration, pool *decoys.Capacity) *decoys.Server {
	cfg := decoys.DefaultConfig()
	cfg.BasePath = strings.TrimSuffix(p.Prefix, "/")
	cfg.AdmitDeception = p.AdmitDeception
	cfg.MaxConcurrent, cfg.MaxPerIP = p.MaxConcurrent, p.MaxPerIP
	cfg.MaxDripDuration = min(timeout, time.Duration(p.MaxDripSeconds)*time.Second)
	cfg.DripChunkDelay = time.Duration(p.DripChunkMs) * time.Millisecond
	cfg.BaseDelay = time.Duration(p.BaseDelayMs) * time.Millisecond
	cfg.MaxDelay = min(timeout, time.Duration(p.MaxDelayMs)*time.Millisecond)
	cfg.HashRounds, cfg.ExportPageSize = p.HashRounds, p.ExportPageSize
	cfg.PowMinBits, cfg.PowMaxBits, cfg.PowBitsPerDepth = p.PowMinBits, p.PowMaxBits, p.PowBitsPerDepth
	return pool.NewServer(cfg)
}

// Keep the journal and incident allowlists in sync for passive and interactive
// hits. Outcomes are secondary signals and must not count as additional hits.
func isCanaryHit(code string) bool {
	switch code {
	case honey.PathHit, honey.DirectoryHit, decoys.Archive, decoys.Notes, decoys.Export, decoys.Drip, decoys.Verify:
		return true
	}
	return false
}

func (g *requestGuard) serveDecoy(w http.ResponseWriter, r *http.Request, client, key, kind string, route *Route, server *decoys.Server) (int, string, int) {
	status, signal, stage := server.Serve(w, r, client, key, kind, g.config.MaxBodyBytes)
	switch status {
	case http.StatusOK:
		g.signalRoute(signal, route)
	case http.StatusTooManyRequests:
		// Keep the specific counter internal. Use the existing public error.
		g.record("decoy_capacity", true, route)
		writeRefusal(w, status, "capacity", 1)
	case http.StatusRequestEntityTooLarge:
		g.refuse(w, status, "body_too_large", 0, route)
	case http.StatusBadRequest:
		g.refuse(w, status, "invalid_body", 0, route)
	case http.StatusMethodNotAllowed:
		g.refuse(w, status, "method_not_allowed", 0, route)
	default:
		g.refuse(w, http.StatusNotFound, "route_not_found", 0, route)
	}
	return status, signal, stage
}
