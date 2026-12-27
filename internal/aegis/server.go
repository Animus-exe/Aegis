package aegis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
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

func serve(ctx context.Context, c *Config, out, stderr io.Writer) error {
	return serveReloadable(ctx, c, out, stderr, nil, nil)
}

func serveReloadable(ctx context.Context, c *Config, out, stderr io.Writer, reload <-chan os.Signal, load func() (*Config, error)) (result error) {
	g, err := newGuard(c)
	if err != nil {
		return err
	}
	live := &liveProxy{}
	port, capacity := c.ListenPort, max(128, c.MaxConcurrent*4)
	timeout, mode := g.timeout, c.Mode+" mode"
	report := func() {
		now := g.now()
		_ = json.NewEncoder(out).Encode(struct {
			Type string `json:"type"`
			Mode string `json:"mode"`
			Metrics
			Intelligence     *intelligenceMetrics `json:"intelligence,omitempty"`
			ProtectionHealth *protectionHealth    `json:"protectionHealth,omitempty"`
			Notifications    *notificationStatus  `json:"notifications,omitempty"`
		}{"aegis_metrics", g.currentMode(now), g.snapshot(), g.intelligence.metrics(now), g.protectionHealth(now), g.notifier.status()})
	}
	var listener net.Listener
	if !c.logsOnly {
		listener, err = net.Listen("tcp4", net.JoinHostPort(loopback, strconv.Itoa(port)))
		if err != nil {
			return fmt.Errorf("aegis listener failed: %w", err)
		}
		defer listener.Close()
	}
	server := &http.Server{
		Handler: live, ErrorLog: quietLog, DisableGeneralOptionsHandler: true,
		ReadHeaderTimeout: min(timeout, 10*time.Second), ReadTimeout: timeout,
		WriteTimeout: timeout + time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	var console *http.Server
	var local net.Listener
	var samples <-chan time.Time
	var dashDone chan error
	if c.Dashboard != nil {
		addr := net.JoinHostPort(loopback, strconv.Itoa(c.Dashboard.Port))
		local, err = net.Listen("tcp4", addr)
		if err != nil {
			return fmt.Errorf("dashboard listener failed: %w", err)
		}
		live.dash = &dashboard{host: addr, started: time.Now().UTC(), history: []trafficSample{}, settings: providerManager{client: newAIProvider}}
		console = &http.Server{Handler: http.HandlerFunc(live.dashboardHTTP), ErrorLog: quietLog, DisableGeneralOptionsHandler: true,
			ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 4096}
		dashDone = make(chan error, 1)
		interval := time.NewTicker(5 * time.Second)
		defer interval.Stop()
		samples = interval.C
	}
	g.ipHistory, err = c.openIPHistory(g.now())
	if err != nil {
		if local != nil {
			_ = local.Close()
		}
		return err
	}
	if local != nil {
		fmt.Fprintf(stderr, "dashboard listening on http://%s/ (token required).\n", live.dash.host)
	}
	live.current = startPolicy(ctx, g, live.dash)
	var retired <-chan error
	defer report()
	defer func() {
		if retired != nil {
			result = errors.Join(result, <-retired)
		}
		live.current.stopWorkers(true)
		result = errors.Join(result, live.current.flush())
	}()
	if console != nil {
		defer console.Close()
		go func() { dashDone <- console.Serve(&boundedListener{local, make(chan struct{}, 16)}) }()
	}
	var done chan error
	if listener != nil {
		done = make(chan error, 1)
		go func() { done <- server.Serve(&boundedListener{listener, make(chan struct{}, capacity)}) }()
		defer server.Close()
		fmt.Fprintf(stderr, "aegis listening on http://%s (%s).\n", listener.Addr(), mode)
	} else {
		fmt.Fprintln(stderr, "Following audit inputs in logs-only mode. Proxy listener disabled.")
	}

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case now := <-samples:
			live.dash.sample(now)
		case err := <-retired:
			retired = nil
			if err != nil {
				fmt.Fprintln(stderr, "Previous policy history could not be saved.")
			}
		case <-reload:
			if retired != nil {
				fmt.Fprintln(stderr, "Reload skipped while previous requests drain. Retry SIGHUP.")
				continue
			}
			candidate, err := load()
			if err != nil {
				// A decoder diagnostic can quote arbitrary bytes from a bad file.
				fmt.Fprintln(stderr, "Reload rejected. Configuration validation failed. Run the offline configuration check. Previous settings remain active.")
				continue
			}
			retired, err = live.reload(ctx, candidate)
			if err != nil {
				fmt.Fprintf(stderr, "Reload rejected (%v). Previous settings remain active.\n", err)
				continue
			}
			g = live.current.g
			fmt.Fprintf(stderr, "Configuration reloaded (%s mode).\n", g.currentMode(g.now()))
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
			if listener == nil {
				return nil
			}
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
