package aegis

import (
	"encoding/json"
	"io"
	"mime"
	"net/http"
)

const sandboxPath = "/api/sandbox"

// The private dashboard authenticates the operator, origin and CSRF token
// before dispatch. Only explicit, temporary durations can relax enforcement.
func (d *dashboard) changeSandbox(w http.ResponseWriter, r *http.Request) {
	s := d.g.sandbox
	if s == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	var change struct {
		Revision uint64 `json:"revision"`
		Hours    int    `json:"hours"`
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 256))
	if err != nil || !json.Valid(data) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	fields, err := decodeObject(data, &change)
	if err != nil || len(fields) != 2 || change.Hours != 0 && change.Hours != 24 && change.Hours != 168 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if code := d.authorize(r, true); code != 0 {
		w.WriteHeader(code)
		return
	}
	if !s.change(d.g.now(), change.Revision, change.Hours) {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if change.Hours == 0 {
		d.g.signal("sandbox_stopped")
		// The operator can always restore enforcement even if storage is down.
		_ = s.flush(d.g.now())
	} else {
		d.g.signal("sandbox_started")
	}
	w.WriteHeader(http.StatusNoContent)
}
