package aegis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Bound open sockets as well as admitted requests, including connections
// waiting for their first complete set of headers.
type boundedListener struct {
	net.Listener
	slots chan struct{}
}

type trackedConn struct {
	net.Conn
	release func()
}

func (conn *trackedConn) Close() error {
	err := conn.Conn.Close()
	conn.release()
	return err
}

func (l *boundedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &trackedConn{conn, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			conn.Close()
		}
	}
}

func serve(ctx context.Context, c *Config, out, stderr io.Writer) (result error) {
	g, err := newGuard(c)
	if err != nil {
		return err
	}
	defer g.transport.CloseIdleConnections()
	defer func() {
		if err := g.sandbox.flush(g.now()); err != nil {
			result = errors.Join(result, err)
		}
	}()
	port, capacity := c.ListenPort, max(128, c.MaxConcurrent*4)
	timeout, mode := g.timeout, c.Mode+" mode"
	report := func() {
		now := g.now()
		currentMode := c.Mode
		if g.sandbox.active(now) {
			currentMode = "sandbox"
		}
		_ = json.NewEncoder(out).Encode(struct {
			Type string `json:"type"`
			Mode string `json:"mode"`
			Metrics
			Intelligence     *intelligenceMetrics `json:"intelligence,omitempty"`
			ProtectionHealth *protectionHealth    `json:"protectionHealth,omitempty"`
		}{"aegis_metrics", currentMode, g.snapshot(), g.intelligence.metrics(now), g.protectionHealth(now)})
	}
	listener, err := net.Listen("tcp4", net.JoinHostPort(loopback, strconv.Itoa(port)))
	if err != nil {
		return fmt.Errorf("aegis listener failed: %w", err)
	}
	server := &http.Server{
		Handler: g, ErrorLog: quietLog, DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout: min(timeout, 10*time.Second), ReadTimeout: timeout,
		WriteTimeout: timeout + time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	defer listener.Close()
	var dash *dashboard
	var samples <-chan time.Time
	var dashDone chan error
	if c.Dashboard != nil {
		addr := net.JoinHostPort(loopback, strconv.Itoa(c.Dashboard.Port))
		local, err := net.Listen("tcp4", addr)
		if err != nil {
			return fmt.Errorf("dashboard listener failed: %w", err)
		}
		repository, stopRepository := startRepository(ctx, c.Dashboard.Repository, g.ai)
		defer stopRepository()
		dash = &dashboard{g: g, host: addr, started: time.Now().UTC(), history: []trafficSample{}, repository: repository,
			settings: providerManager{client: newAIProvider}}
		console := &http.Server{Handler: dash, ErrorLog: quietLog, DisableGeneralOptionsHandler: true,
			ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096}
		defer console.Close()
		dashDone = make(chan error, 1)
		go func() { dashDone <- console.Serve(&boundedListener{local, make(chan struct{}, 16)}) }()
		interval := time.NewTicker(5 * time.Second)
		defer interval.Stop()
		samples = interval.C
		fmt.Fprintf(stderr, "dashboard listening on http://%s/ (token required).\n", addr)
	}
	defer report()
	if g.intelligence != nil {
		var repo *repositoryMonitor
		if dash != nil {
			repo = dash.repository
		}
		stop := g.intelligence.start(repo)
		defer func() {
			if err := stop(); err != nil {
				result = errors.Join(result, errors.New("could not flush defensive history"))
			}
		}()
	}
	stopAI := g.startAI(ctx)
	defer stopAI()
	done := make(chan error, 1)
	defer server.Close()
	go func() { done <- server.Serve(&boundedListener{listener, make(chan struct{}, capacity)}) }()
	fmt.Fprintf(stderr, "aegis listening on http://%s (%s).\n", listener.Addr(), mode)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case now := <-samples:
			dash.sample(now)
		case err := <-dashDone:
			return fmt.Errorf("dashboard stopped: %w", err)
		case <-ticker.C:
			if err := g.sandbox.flush(g.now()); err != nil {
				fmt.Fprintln(stderr, "Sandbox history could not be saved. Check dashboard.sandboxFile.")
			}
			report()
		case err := <-done:
			return fmt.Errorf("aegis stopped: %w", err)
		case <-ctx.Done():
			drain, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			if err := server.Shutdown(drain); err != nil {
				_ = server.Close()
				if !errors.Is(err, context.DeadlineExceeded) {
					return err
				}
			}
			if err := <-done; !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
	}
}
