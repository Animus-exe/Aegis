package aegis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	_ "modernc.org/sqlite"
)

const historyAge = 30 * 24 * time.Hour
const visitGap = 30 * time.Minute
const historyPageSize = 30

var errIPHistory = errors.New("check dashboard.traffic.historyFile, its private directory, site and available disk space")

// This database is local to the dashboard. IP data never enters the incident
// document, shared coordinator, notifications or model inputs.
type ipHistory struct {
	db                     *sql.DB
	directory              ipDirectory
	queue                  chan historyWrite
	done                   chan struct{}
	stored, missed         atomic.Uint64
	writeFault, pruneFault atomic.Bool
}

type historyWrite struct {
	event   trafficEvent
	barrier chan struct{}
}

type ipHistoryStatus struct {
	Days   int    `json:"days"`
	Stored uint64 `json:"stored"`
	Missed uint64 `json:"missed"`
	Fault  bool   `json:"fault"`
}

func (h *ipHistory) status() *ipHistoryStatus {
	if h == nil {
		return nil
	}
	return &ipHistoryStatus{int(historyAge / (24 * time.Hour)), h.stored.Load(), h.missed.Load(), h.writeFault.Load() || h.pruneFault.Load()}
}

func (c *Config) ipHistoryPath() string {
	if c.Dashboard == nil || c.Dashboard.Traffic == nil {
		return ""
	}
	return c.Dashboard.Traffic.HistoryFile
}

func checkHistoryPath(file string, create bool) error {
	if file == "" {
		return nil
	}
	dir, name := filepath.Dir(file), filepath.Base(file)
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errIPHistory
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errIPHistory
	}
	defer root.Close()
	for _, suffix := range []string{"", "-wal", "-shm", "-journal"} {
		st, err := root.Lstat(name + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !stateRegular(st) {
			return errIPHistory
		}
	}
	if create {
		f, err := openStateEntry(root, name, os.O_CREATE|os.O_RDWR)
		if err != nil {
			return errIPHistory
		}
		if f.Close() != nil {
			return errIPHistory
		}
	}
	return nil
}

func (c *Config) openIPHistory(now time.Time) (*ipHistory, error) {
	file := c.ipHistoryPath()
	if file == "" {
		return nil, nil
	}
	if err := checkHistoryPath(file, true); err != nil {
		return nil, err
	}
	u := url.URL{Scheme: "file", Path: file, RawQuery: "mode=rw&_pragma=busy_timeout(2000)&_pragma=trusted_schema(OFF)&_pragma=secure_delete(ON)&_pragma=synchronous(FULL)"}
	db, err := sql.Open("sqlite", u.String())
	if err != nil {
		return nil, errIPHistory
	}
	db.SetMaxOpenConns(3)
	h := &ipHistory{db: db, queue: make(chan historyWrite, 2048), done: make(chan struct{})}
	if h.init(siteDigest(c)) != nil || h.prune(now) != nil {
		db.Close()
		return nil, errIPHistory
	}
	go h.run()
	return h, nil
}

func (h *ipHistory) init(site string) error {
	var tables int
	if err := h.db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
		return err
	}
	if tables == 0 {
		tx, err := h.db.Begin()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		if _, err = tx.Exec(`CREATE TABLE aegis_history(site TEXT NOT NULL, version INTEGER NOT NULL);
    CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL, seen INTEGER NOT NULL,
      kind TEXT NOT NULL, severity TEXT NOT NULL, route TEXT NOT NULL, method TEXT NOT NULL,
      status INTEGER NOT NULL, signal TEXT NOT NULL, details BLOB NOT NULL);
    CREATE INDEX source_time ON events(source,seen,id);
    CREATE INDEX expiry ON events(seen);`); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO aegis_history VALUES(?,1)", site); err != nil {
			return err
		}
		if err = tx.Commit(); err != nil {
			return err
		}
	}
	var owner string
	if err := h.db.QueryRow("SELECT site FROM aegis_history WHERE version=1").Scan(&owner); err != nil || owner != site {
		return errIPHistory
	}
	var mode string
	if err := h.db.QueryRow("PRAGMA journal_mode=WAL").Scan(&mode); err != nil || mode != "wal" {
		return errIPHistory
	}
	return nil
}

func (h *ipHistory) prune(now time.Time) error {
	result, err := h.db.Exec("DELETE FROM events WHERE seen<=?", now.Add(-historyAge).UnixNano())
	if err != nil {
		return err
	}
	if n, _ := result.RowsAffected(); n > 0 {
		_, err = h.db.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	}
	return err
}

// The file follower can wait for the next batch instead of losing a large
// burst. The proxy must never hold up HTTP traffic while waiting for disk.
func (h *ipHistory) record(e trafficEvent) {
	if e.Source == "" {
		return
	}
	if e.Input != "proxy" {
		select {
		case h.queue <- historyWrite{event: e}:
		case <-h.done:
			h.missed.Add(1)
		}
		return
	}
	select {
	case h.queue <- historyWrite{event: e}:
	default:
		h.missed.Add(1)
	}
}

func (h *ipHistory) save(events []trafficEvent) error {
	tx, err := h.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.Prepare("INSERT INTO events(source,seen,kind,severity,route,method,status,signal,details) VALUES(?,?,?,?,?,?,?,?,?)")
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, e := range events {
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		route := e.Route
		if e.Kind == "web" {
			if e.Target != "" {
				if route == "" || e.Target == "/"+route {
					route = e.Target
				} else {
					route += " · " + e.Target
				}
			}
			if route == "" {
				route = "Unclassified path"
			}
		}
		if _, err = stmt.Exec(e.Source, e.At.UnixNano(), e.Kind, e.Severity, route, e.Method, e.Status, e.Signal, raw); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (h *ipHistory) run() {
	defer close(h.done)
	flush := time.NewTicker(200 * time.Millisecond)
	prune := time.NewTicker(10 * time.Minute)
	defer flush.Stop()
	defer prune.Stop()
	batch := make([]trafficEvent, 0, 256)
	commit := func() {
		if len(batch) == 0 {
			return
		}
		err := h.save(batch)
		h.writeFault.Store(err != nil)
		if err != nil {
			h.missed.Add(uint64(len(batch)))
		} else {
			h.stored.Add(uint64(len(batch)))
		}
		clear(batch)
		batch = batch[:0]
	}
	for {
		select {
		case w := <-h.queue:
			if w.barrier != nil {
				commit()
				close(w.barrier)
				continue
			}
			if w.event.Source == "" {
				commit()
				return
			}
			batch = append(batch, w.event)
			if len(batch) == cap(batch) {
				commit()
			}
		case <-flush.C:
			commit()
		case now := <-prune.C:
			h.pruneFault.Store(h.prune(now) != nil)
		}
	}
}

func (h *ipHistory) flush(ctx context.Context) error {
	ready := make(chan struct{})
	select {
	case h.queue <- historyWrite{barrier: ready}:
	case <-ctx.Done():
		return ctx.Err()
	case <-h.done:
		return errIPHistory
	}
	select {
	case <-ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-h.done:
		return errIPHistory
	}
}

func (h *ipHistory) close() error {
	if h == nil {
		return nil
	}
	h.queue <- historyWrite{}
	<-h.done
	h.directory.clear()
	if h.db.Close() != nil || h.writeFault.Load() || h.pruneFault.Load() {
		return errIPHistory
	}
	return nil
}

type timelineQuery struct {
	Source  string `json:"source"`
	ViewID  string `json:"viewId"`
	History bool   `json:"history"`
	Key     string `json:"key"`
	Value   string `json:"value"`
	Oldest  bool   `json:"oldest"`
	Offset  int    `json:"offset"`
	Through int64  `json:"through"`
}

func (q timelineQuery) valid() bool {
	if q.Offset < 0 || q.Offset%historyPageSize != 0 || q.Through < 0 || len(q.Value) > 100 {
		return false
	}
	switch q.Key {
	case "", "all", "web", "database", "server", "flagged":
		return q.Value == ""
	case "signal", "route", "day":
		return q.Value != ""
	}
	return false
}

type historyRoute struct {
	Count    int             `json:"count"`
	Methods  map[string]bool `json:"methods"`
	Statuses map[int]bool    `json:"statuses"`
}
type historySignal struct {
	Count int    `json:"count"`
	Level string `json:"level"`
}
type historyDay struct {
	Events  int `json:"events"`
	Visits  int `json:"visits"`
	Flagged int `json:"flagged"`
}
type historyPage struct {
	Source  string                    `json:"source"`
	Entries []trafficEvent            `json:"entries"`
	First   time.Time                 `json:"first"`
	Last    time.Time                 `json:"last"`
	Visits  int                       `json:"visits"`
	Returns int                       `json:"returns"`
	Areas   map[string]int            `json:"areas"`
	Days    map[string]*historyDay    `json:"days"`
	Routes  map[string]*historyRoute  `json:"routes"`
	Signals map[string]*historySignal `json:"signals"`
	High    int                       `json:"high"`
	Matches int                       `json:"matches"`
	Offset  int                       `json:"offset"`
	Through int64                     `json:"through"`
}

// Read only the selected address's metadata in timestamp order, then fetch
// payloads for one page. Keep day, route and reason totals independent of
// filters. The high-water ID freezes pagination as new events arrive.
func (h *ipHistory) page(ctx context.Context, now time.Time, q timelineQuery) (*historyPage, error) {
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if err := h.flush(ctx); err != nil {
		return nil, err
	}
	tx, err := h.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	p := &historyPage{Source: q.Source, Offset: q.Offset, Through: q.Through, Entries: []trafficEvent{}, Areas: map[string]int{}, Days: map[string]*historyDay{}, Routes: map[string]*historyRoute{}, Signals: map[string]*historySignal{}}
	if p.Through == 0 {
		if err = tx.QueryRowContext(ctx, "SELECT coalesce(max(id),0) FROM events").Scan(&p.Through); err != nil {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT seen,kind,severity,route,method,status,signal FROM events
  WHERE source=? AND seen>? AND seen<=? AND id<=? ORDER BY seen,id`, q.Source, now.Add(-historyAge).UnixNano(), now.UnixNano(), p.Through)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var seen int64
		var area, level, route, method, signal string
		var status int
		if err = rows.Scan(&seen, &area, &level, &route, &method, &status, &signal); err != nil {
			return nil, err
		}
		at := time.Unix(0, seen).UTC()
		day := at.Format(time.DateOnly)
		d := p.Days[day]
		if d == nil {
			d = &historyDay{}
			p.Days[day] = d
		}
		d.Events++
		if p.First.IsZero() {
			p.First = at
		}
		if p.Last.IsZero() || at.Sub(p.Last) >= visitGap {
			p.Visits++
			d.Visits++
		}
		p.Last = at
		p.Areas["all"]++
		p.Areas[area]++
		if level == "high" {
			p.High++
		}
		if level != "info" {
			p.Areas["flagged"]++
			d.Flagged++
			s := p.Signals[signal]
			if s == nil {
				s = &historySignal{}
				p.Signals[signal] = s
			}
			s.Count++
			if priorityRank(level) > priorityRank(s.Level) {
				s.Level = level
			}
		}
		if area == "web" {
			r := p.Routes[route]
			if r == nil {
				r = &historyRoute{Methods: map[string]bool{}, Statuses: map[int]bool{}}
				p.Routes[route] = r
			}
			r.Count++
			r.Methods[method] = true
			if status != 0 {
				r.Statuses[status] = true
			}
		}
		matches := q.Key == "" || q.Key == "all" || area == q.Key || q.Key == "flagged" && level != "info" ||
			q.Key == "day" && q.Value == day || q.Key == "route" && area == "web" && q.Value == route || q.Key == "signal" && q.Value == signal
		if matches {
			p.Matches++
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	p.Returns = max(0, p.Visits-1)
	if p.Offset >= p.Matches {
		p.Offset = max(0, (p.Matches-1)/historyPageSize*historyPageSize)
	}
	if p.Matches == 0 {
		return p, nil
	}
	filter := ""
	args := []any{q.Source, now.Add(-historyAge).UnixNano(), now.UnixNano(), p.Through}
	switch q.Key {
	case "web", "server", "database":
		filter = " AND kind=?"
		args = append(args, q.Key)
	case "flagged":
		filter = " AND severity!='info'"
	case "route":
		filter = " AND kind='web' AND route=?"
		args = append(args, q.Value)
	case "signal":
		filter = " AND signal=?"
		args = append(args, q.Value)
	case "day":
		day, err := time.Parse(time.DateOnly, q.Value)
		if err != nil {
			return nil, err
		}
		filter = " AND seen>=? AND seen<?"
		args = append(args, day.UnixNano(), day.Add(24*time.Hour).UnixNano())
	}
	order := " ORDER BY seen DESC,id DESC"
	if q.Oldest {
		order = " ORDER BY seen,id"
	}
	args = append(args, historyPageSize, p.Offset)
	details, err := tx.QueryContext(ctx, "SELECT id,details FROM events WHERE source=? AND seen>? AND seen<=? AND id<=?"+filter+order+" LIMIT ? OFFSET ?", args...)
	if err != nil {
		return nil, err
	}
	defer details.Close()
	for details.Next() {
		var raw []byte
		var id uint64
		var e trafficEvent
		if err = details.Scan(&id, &raw); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &e) != nil || e.Source != q.Source {
			return nil, errIPHistory
		}
		e.ID = id
		p.Entries = append(p.Entries, e)
	}
	return p, details.Err()
}
