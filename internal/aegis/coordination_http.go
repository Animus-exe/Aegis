package aegis

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"
)

const coordinatorPath = "/v1/state"

var errStateConflict = errors.New("coordinator state changed during update")
var errCoordinator = errors.New("coordinator unavailable or invalid response")

func stateTag(doc []byte) string { return fmt.Sprintf(`"%x"`, sha256.Sum256(doc)) }

// The two Aegis peers always declare the document size. Keep a bounded
// streaming fallback for internal TLS terminators using chunked framing.
func readCoordinatorBody(r io.Reader, size int64) ([]byte, error) {
	if size > stateDocumentLimit {
		return nil, errStateDocument
	}
	if size < 0 {
		return io.ReadAll(io.LimitReader(r, stateDocumentLimit+1))
	}
	data := make([]byte, size)
	_, err := io.ReadFull(r, data)
	return data, err
}

type coordinatorClient struct {
	target, token string
	client        *http.Client
}

func newCoordinatorClient(origin, token string) *coordinatorClient {
	return &coordinatorClient{origin + coordinatorPath, token, &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:         (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			TLSHandshakeTimeout: 3 * time.Second, IdleConnTimeout: 15 * time.Second,
			MaxConnsPerHost: 4, MaxResponseHeaderBytes: 4096, DisableCompression: true,
		},
	}}
}

// Only an explicit precondition failure is safe to retry. A lost response
// might mean that the other end has already committed the write.
func (c *coordinatorClient) exchange(ctx context.Context, data []byte, tag string) ([]byte, error) {
	method := http.MethodGet
	if data != nil {
		method = http.MethodPut
	}
	req, err := http.NewRequestWithContext(ctx, method, c.target, bytes.NewReader(data))
	if err != nil {
		return nil, errCoordinator
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Cache-Control", "no-store")
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", tag)
		req.GetBody = nil
	}
	resp, err := c.client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errCoordinator
	}
	defer resp.Body.Close()
	if data != nil && resp.StatusCode == http.StatusPreconditionFailed {
		return nil, errStateConflict
	}
	if len(resp.Header.Values("ETag")) != 1 || len(resp.Header.Values("Content-Encoding")) != 0 {
		return nil, errCoordinator
	}
	if resp.StatusCode == http.StatusNoContent && resp.Header.Get("ETag") == stateTag(data) {
		return nil, nil
	}
	if data != nil || resp.StatusCode != http.StatusOK || resp.ContentLength > stateDocumentLimit {
		return nil, errCoordinator
	}
	doc, err := readCoordinatorBody(resp.Body, resp.ContentLength)
	if err != nil || checkDocument(doc) != nil || resp.Header.Get("ETag") != stateTag(doc) {
		return nil, errCoordinator
	}
	return doc, nil
}

func (c *coordinatorClient) Update(ctx context.Context, fn func([]byte) ([]byte, error)) error {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for n := 0; n < 16; n++ {
		if n > 0 {
			if err := stateRetry(ctx, n); err != nil {
				return err
			}
		}
		doc, err := c.exchange(ctx, nil, "")
		if err != nil {
			return err
		}
		tag := stateTag(doc)
		next, err := fn(doc)
		if err != nil {
			return err
		}
		if next == nil {
			return ctx.Err()
		}
		if err := checkDocument(next); err != nil {
			return err
		}
		if _, err := c.exchange(ctx, next, tag); err != errStateConflict {
			return err
		}
	}
	return errStateConflict
}

type coordinatorHandler struct {
	store         stateBackend
	authorization [sha256.Size]byte
	active        chan struct{}
}

func newCoordinatorHandler(store stateBackend, token string) coordinatorHandler {
	return coordinatorHandler{store, sha256.Sum256([]byte("Bearer " + token)), make(chan struct{}, 8)}
}

func (h coordinatorHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	sum := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if len(r.Header.Values("Authorization")) != 1 || subtle.ConstantTimeCompare(sum[:], h.authorization[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.RequestURI != coordinatorPath || len(r.Header.Values("Origin")) > 0 {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// Pollers reuse their connections between reads. Bound simultaneous
	// full-size document transfers separately from idle, open sockets.
	select {
	case h.active <- struct{}{}:
		defer func() { <-h.active }()
	case <-r.Context().Done():
		return
	case <-time.After(time.Second):
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var doc []byte
	switch r.Method {
	case http.MethodGet:
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	case http.MethodPut:
		if len(r.Header.Values("If-Match")) != 1 {
			w.WriteHeader(http.StatusPreconditionRequired)
			return
		}
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if r.ContentLength > stateDocumentLimit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		var err error
		doc, err = readCoordinatorBody(r.Body, r.ContentLength)
		if len(doc) > stateDocumentLimit {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if err != nil || checkDocument(doc) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	default:
		w.Header().Set("Allow", "GET, PUT")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	err := h.store.Update(ctx, func(old []byte) ([]byte, error) {
		if r.Method == http.MethodGet {
			doc = old
			return nil, nil
		}
		if r.Header.Get("If-Match") != stateTag(old) {
			return nil, errStateConflict
		}
		return doc, nil
	})
	if err != nil {
		if errors.Is(err, errStateConflict) {
			w.WriteHeader(http.StatusPreconditionFailed)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	w.Header().Set("ETag", stateTag(doc))
	if doc == nil || r.Method == http.MethodPut {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(doc)))
	_, _ = w.Write(doc)
}

type coordinatorConfig struct {
	Listen    string `json:"listen"`
	File      string `json:"file"`
	TokenFile string `json:"tokenFile"`
	CertFile  string `json:"certFile"`
	KeyFile   string `json:"keyFile"`
}

func serveCoordinator(ctx context.Context, configPath string, stderr io.Writer) error {
	var cfg coordinatorConfig
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return errors.New("invalid coordinator configuration")
	}
	if _, err := decodeObject(raw, &cfg); err != nil {
		return err
	}
	addr, err := netip.ParseAddrPort(cfg.Listen)
	if err != nil || addr.Addr().Zone() != "" || !addr.Addr().IsLoopback() && !addr.Addr().IsGlobalUnicast() {
		return errors.New("use a specific coordinator listen IP and port")
	}
	conf, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	for _, p := range []string{conf, cfg.TokenFile, cfg.CertFile, cfg.KeyFile} {
		if p != "" && (p == cfg.File || p == cfg.File+".lock") {
			return errors.New("keep coordinator state and lock separate from credentials and configuration")
		}
	}
	token, err := readCoordinatorToken(cfg.TokenFile)
	if err != nil {
		return err
	}
	var cert tls.Certificate
	secure := cfg.CertFile != "" || cfg.KeyFile != ""
	if secure {
		if !secretPath(cfg.KeyFile) || !secretPath(cfg.CertFile) {
			return errors.New("use absolute paths for coordinator certFile and keyFile")
		}
		for _, p := range []string{cfg.CertFile, cfg.KeyFile} {
			info, err := os.Lstat(p)
			if err != nil || !info.Mode().IsRegular() || p == cfg.KeyFile && info.Mode().Perm()&0137 != 0 {
				return errors.New("use regular coordinator TLS files and keep the key private")
			}
		}
		cert, err = tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
		if err != nil {
			return errors.New("cannot load coordinator TLS certificate and key")
		}
	} else if !addr.Addr().IsLoopback() {
		return errors.New("coordinator TLS required outside loopback")
	}
	store, err := newStateBackend(cfg.File, "", "")
	if err != nil {
		return err
	}
	if err := store.Update(ctx, func([]byte) ([]byte, error) { return nil, nil }); err != nil {
		return err
	}
	l, err := net.Listen("tcp", addr.String())
	if err != nil {
		return err
	}
	defer l.Close()
	var listener net.Listener = &boundedListener{l, make(chan struct{}, 256)}
	if secure {
		listener = tls.NewListener(listener, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	}
	server := &http.Server{
		Handler:           newCoordinatorHandler(store, token),
		ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 8 * time.Second, WriteTimeout: 12 * time.Second,
		IdleTimeout: 20 * time.Second, MaxHeaderBytes: 4096,
		DisableGeneralOptionsHandler: true, ErrorLog: quietLog,
	}
	defer server.Close()
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	fmt.Fprintf(stderr, "aegis coordinator listening on %s (TLS=%t).\n", l.Addr(), secure)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		drain, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return server.Shutdown(drain)
	}
}
