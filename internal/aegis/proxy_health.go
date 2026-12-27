package aegis

import (
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
)

const proxyHealthPath = "/_aegis/health"

// The edge is itself a loopback peer. Require the listener authority and a
// direct probe with no forwarding headers as well as a loopback socket.
func (g *guard) serveHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	direct := err == nil && net.ParseIP(host).IsLoopback() && r.Host == net.JoinHostPort(loopback, strconv.Itoa(g.config.ListenPort))
	for name := range r.Header {
		key := strings.ReplaceAll(strings.ToLower(name), "_", "-")
		if key == "forwarded" || key == "x-real-ip" || strings.HasPrefix(key, "x-forwarded-") {
			direct = false
			break
		}
	}
	if !direct || r.RequestURI != proxyHealthPath || (r.Method != "GET" && r.Method != "HEAD") || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	if r.Method == "GET" {
		_, _ = io.WriteString(w, "ok\n")
	}
}
