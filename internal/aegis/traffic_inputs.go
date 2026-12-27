package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Follow regular files only, read-only, starting at the initial EOF. Do not
// keep an incomplete SQL statement or login line between polls. The cursor
// advances only over complete records, or over discarded oversized lines.
const maxAuditLine = 64 << 10
const maxAuditRead = 512 << 10

type logCursor struct {
	file     os.FileInfo
	offset   int64
	skipping bool
	started  bool
	status   inputStatus
}

func (g *guard) startTraffic(ctx context.Context) func() {
	if g.traffic == nil {
		return func() {}
	}
	var inputs []trafficInput
	if t := g.config.Dashboard.Traffic; t != nil {
		inputs = t.Inputs
	}
	if g.traffic.cursors == nil {
		for _, in := range inputs {
			g.traffic.cursors = append(g.traffic.cursors, logCursor{status: inputStatus{ID: in.ID, Format: in.Format}})
		}
	}
	cursors := g.traffic.cursors
	poll := func() {
		for i, in := range inputs {
			cursors[i].poll(g, in, i)
		}
	}
	poll()
	child, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-child.Done():
				// Collect complete lines since the last tick before the archive
				// writer drains. Keep the normal per-input read bound.
				poll()
				return
			case <-ticker.C:
				g.traffic.expire(g.now())
				poll()
			}
		}
	}()
	return func() { cancel(); <-done }
}

func (c *logCursor) poll(g *guard, in trafficInput, idx int) {
	c.status.State = "unavailable"
	defer func() {
		c.started = true
		g.traffic.mu.Lock()
		g.traffic.inputs[idx] = c.status
		g.traffic.mu.Unlock()
	}()
	info, err := os.Lstat(in.File)
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	f, err := os.OpenFile(in.File, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !os.SameFile(info, fi) || !fi.Mode().IsRegular() {
		return
	}
	if c.file == nil || !os.SameFile(c.file, fi) || fi.Size() < c.offset {
		c.file = fi
		c.offset = 0
		c.skipping = false
		if !c.started {
			c.offset = fi.Size()
		}
	}
	c.status.State = "following"
	n := min(fi.Size()-c.offset, maxAuditRead)
	if n == 0 {
		return
	}
	if fi.Size()-c.offset > n {
		c.status.State = "catching_up"
	}
	data := make([]byte, n)
	defer clear(data)
	read, err := f.ReadAt(data, c.offset)
	if err != nil && !errors.Is(err, io.EOF) {
		c.status.State = "unavailable"
		return
	}
	data = data[:read]
	for len(data) > 0 {
		end := bytes.IndexByte(data, '\n')
		if end < 0 {
			if c.skipping || len(data) > maxAuditLine {
				if !c.skipping {
					c.status.Ignored++
				}
				c.skipping = true
				c.offset += int64(len(data))
			}
			return
		}
		line := bytes.TrimSpace(data[:end])
		c.offset += int64(end + 1)
		data = data[end+1:]
		if c.skipping {
			c.skipping = false
			continue
		}
		if end > maxAuditLine || len(line) == 0 || !g.auditLine(in, line) {
			c.status.Ignored++
			continue
		}
		at := g.now().UTC()
		c.status.Events++
		c.status.LastEvent = &at
	}
}

var sshLogin = regexp.MustCompile(`(?:^|\s)sshd(?:-session)?(?:\[[0-9]+\])?: (Failed|Accepted) ([^\s]+) for .+ from ([0-9a-fA-F:.]+) port ([0-9]+)(?:\s|$)`)

// Only classify top-level command families. A statement being logged is
// evidence of an attempt. It does not establish that data left the host.
var exportSQL = regexp.MustCompile(`(?is)^(?:COPY\b.*?\sTO\s|SELECT\b.*?\sINTO\s+(?:OUTFILE|DUMPFILE)\b|BACKUP\s+DATABASE\b)`)

func databaseOperation(sql string) string {
	sql = strings.TrimSpace(sql)
	if exportSQL.MatchString(sql) {
		return "export"
	}
	head := sql
	if at := strings.IndexAny(sql, " \r\n\t"); at >= 0 {
		head = sql[:at]
	}
	switch strings.ToUpper(strings.TrimRight(head, ";")) {
	case "READ", "SELECT", "SHOW", "FETCH", "EXPLAIN", "DESCRIBE":
		return "read"
	case "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REPLACE", "MERGE", "COPY":
		return "write"
	case "DROP", "CREATE", "ALTER", "GRANT", "REVOKE":
		return "schema"
	}
	return "statement"
}

func (e *trafficEvent) statement(sql string) {
	e.Action = databaseOperation(sql)
	head := strings.TrimSpace(sql)
	if i := strings.IndexAny(head, " \t\n\r;"); i >= 0 {
		head = head[:i]
	}
	switch verb := strings.ToUpper(head); verb {
	case "SELECT", "SHOW", "READ", "FETCH", "EXPLAIN", "DESCRIBE", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REPLACE", "MERGE", "COPY", "CREATE", "DROP", "ALTER", "GRANT", "REVOKE", "BACKUP", "WRITE", "SET", "CALL", "BEGIN", "COMMIT", "ROLLBACK":
		e.Command = strings.Clone(verb)
		if e.Action == "export" && verb == "COPY" {
			e.Command = "COPY TO"
		}
	}
}

type auditRecord struct {
	IP      string `json:"ip"`
	Event   string `json:"event"`
	Outcome string `json:"outcome"`
	Rows    int64  `json:"rows"`
	Bytes   int64  `json:"bytes"`
}

func (g *guard) auditLine(in trafficInput, line []byte) bool {
	e := trafficEvent{Input: in.ID, Format: in.Format}
	var ip string
	switch in.Format {
	case "network":
		var flow struct {
			IP, Protocol, Event string
			Port                int
		}
		if json.Unmarshal(line, &flow) != nil || flow.Port < 1 || flow.Port > 65535 || normalizeAddress(flow.IP) == "" ||
			(flow.Protocol != "tcp" && flow.Protocol != "udp") || (flow.Event != "connect" && flow.Event != "accepted" && flow.Event != "denied") {
			return false
		}
		e.Kind, e.Action, ip, e.Port, e.Protocol = "server", flow.Event, flow.IP, flow.Port, flow.Protocol
		if e.Action == "denied" {
			e.highlight("low", "network_denied")
		} else {
			switch e.Port {
			case 22, 3389, 5985, 5986:
				e.highlight("low", "remote_access_port")
			case 1433, 1521, 3306, 5432, 6379, 27017:
				e.highlight("low", "database_port")
			}
		}
	case "ssh":
		match := sshLogin.FindSubmatch(line)
		if match == nil {
			return false
		}
		e.Kind, e.Action = "server", "login_failed"
		if string(match[1]) == "Accepted" {
			e.Action = "login_success"
		}
		switch m := string(match[2]); m {
		case "password", "publickey", "keyboard-interactive", "keyboard-interactive/pam", "hostbased", "none", "gssapi-with-mic":
			e.AuthMethod = m
		}
		ip = string(match[3])
		if port, err := strconv.Atoi(string(match[4])); err == nil && port > 0 && port <= 65535 {
			e.ClientPort = port
		}
	case "windows":
		var win struct {
			EventID   int
			IPAddress string
			LogonType int
		}
		if json.Unmarshal(line, &win) != nil || (win.EventID != 4624 && win.EventID != 4625) {
			return false
		}
		ip = win.IPAddress
		e.WindowsEvent = win.EventID
		if win.LogonType > 0 && win.LogonType <= 13 {
			e.LogonType = win.LogonType
		}
		e.Kind, e.Action = "server", "login_failed"
		if win.EventID == 4624 {
			e.Action = "login_success"
		}
		switch win.LogonType {
		case 3:
			e.Target = "network"
		case 10:
			e.Target = "remote_desktop"
		case 2:
			e.Target = "interactive"
		case 5:
			e.Target = "service"
		}
	case "postgresql":
		var pg struct {
			Remote             string `json:"remote_host"`
			State              string `json:"state_code"`
			Application        string `json:"application_name"`
			Message, Statement string
		}
		if json.Unmarshal(line, &pg) != nil {
			return false
		}
		e.Kind, ip = "database", pg.Remote
		msg := pg.Message
		switch {
		case strings.HasPrefix(pg.State, "28"):
			e.Action = "login_failed"
		case strings.HasPrefix(msg, "connection authorized"):
			e.Action = "login_success"
		case strings.HasPrefix(msg, "connection received"):
			e.Action = "connect"
		case strings.HasPrefix(msg, "disconnection:"):
			e.Action = "disconnect"
		case strings.HasPrefix(msg, "statement: "):
			e.statement(msg[len("statement: "):])
		case strings.HasPrefix(msg, "execute "):
			_, sql, ok := strings.Cut(msg, ": ")
			if !ok {
				return false
			}
			e.statement(sql)
		case pg.Statement != "":
			e.statement(pg.Statement)
		default:
			return false
		}
		if pg.State != "" && pg.State != "00000" && e.Action != "login_failed" {
			e.Reason = "failed"
		}
		if pg.Application == "pg_dump" || pg.Application == "pg_dumpall" {
			e.Family = "dump_client"
			e.highlight("medium", "dump_client")
		}
	case "mysql":
		var my struct {
			Class, Event string
			Login        struct{ IP string }
			Connection   struct{ Status int } `json:"connection_data"`
			General      struct {
				Query   string
				Status  int
				Command string `json:"sql_command"`
			} `json:"general_data"`
			Table struct{ Query string } `json:"table_access_data"`
			Stats struct {
				Rows  int64 `json:"rows_sent"`
				Bytes int64 `json:"bytes_sent"`
			} `json:"query_statistics"`
		}
		if json.Unmarshal(bytes.TrimSuffix(line, []byte(",")), &my) != nil {
			return false
		}
		e.Kind, ip = "database", my.Login.IP
		switch my.Class {
		case "connection":
			e.ResultCode = my.Connection.Status
			switch my.Event {
			case "disconnect":
				e.Action = "disconnect"
			case "connect", "change_user":
				e.Action = "login_success"
				if my.Connection.Status != 0 {
					e.Action = "login_failed"
				}
			default:
				return false
			}
		case "general":
			e.ResultCode = my.General.Status
			e.Rows, e.Bytes = my.Stats.Rows, my.Stats.Bytes
			if my.General.Status != 0 {
				e.Reason = "failed"
			}
			sql := my.General.Query
			if sql == "" {
				sql = my.General.Command
			}
			e.statement(sql)
		case "table_access":
			e.statement(my.Event)
			if exportSQL.MatchString(my.Table.Query) {
				e.statement(my.Table.Query)
			}
		default:
			return false
		}
		e.AuditClass = my.Class
		if e.ResultCode < 0 || e.ResultCode > 65535 {
			e.ResultCode = 0
		}
	case "database":
		var db auditRecord
		if json.Unmarshal(line, &db) != nil {
			return false
		}
		switch db.Event {
		case "connect", "disconnect", "login_failed", "login_success", "statement", "read", "write", "schema", "export", "dump_completed":
		default:
			return false
		}
		if db.Outcome != "" && db.Outcome != "success" && db.Outcome != "failed" {
			return false
		}
		if db.Event == "dump_completed" && db.Outcome != "success" {
			return false
		}
		e.Kind, e.Action, ip, e.Rows, e.Bytes, e.Reason = "database", db.Event, db.IP, db.Rows, db.Bytes, db.Outcome
	case "web", "caddy":
		var web struct {
			IP, Path, Method, UserAgent string
			Status                      int
			Size                        *int64
			Duration                    *float64
			Request                     struct {
				IP                 string `json:"remote_ip"`
				Client             string `json:"client_ip"`
				Method, URI, Proto string
				Headers            struct {
					Agent []string `json:"User-Agent"`
				}
			}
		}
		if json.Unmarshal(line, &web) != nil || web.Status < 100 || web.Status > 599 {
			return false
		}
		if in.Format == "caddy" {
			web.IP, web.Path, web.Method = web.Request.IP, web.Request.URI, web.Request.Method
			e.HTTPVersion = safeHTTPVersion(web.Request.Proto)
			e.AddressField = "remote_ip"
			if web.Request.Client != "" {
				web.IP = web.Request.Client
				e.AddressField = "client_ip"
			}
			if len(web.Request.Headers.Agent) > 0 {
				web.UserAgent = web.Request.Headers.Agent[0]
			}
		}
		e.HasQuery = strings.Contains(web.Path, "?")
		if web.Size != nil && *web.Size >= 0 && *web.Size < 1<<53 {
			e.ResponseBytes = web.Size
		}
		if web.Duration != nil && *web.Duration >= 0 && *web.Duration <= 86400 {
			us := int64(*web.Duration * 1e6)
			e.DurationUS = &us
		}
		e.Kind, e.Action, e.Status, e.Method, ip, e.Monitor = "web", "observed", web.Status, safeMethod(web.Method), web.IP, true
		if web.Path == "" || web.Method == "" {
			return false
		}
		path, _, err := canonicalTarget(web.Path)
		if err == nil {
			r := g.config.matchRoute(path)
			e.webTarget(g.config, r, path)
			if e.Login && (web.Status == 401 || web.Status == 403 || web.Status == 429) {
				collector := g.failureTracker()
				t := g.config.Intelligence.thresholds()
				level, _, failures := collector.failure(g.now(), r, "web/"+in.ID, collector.key(in.ID+"\x00"+pathKey(path)), collector.key(normalizeAddress(ip)), t)
				if failures > 0 {
					e.PageFailures, e.WindowSeconds = failures, t.WindowSeconds
				}
				e.highlight(level, "password_guessing")
			}
		} else {
			e.highlight("medium", "invalid_target")
		}
		_, _, family := classifyIndicators(g.config.ClientIndicators, false, http.Header{"User-Agent": {web.UserAgent}}, func(code string) {
			if e.Indicator == "" {
				e.Indicator = code
			}
		})
		if family != "unlabelled" {
			e.Family = family
		}
	default:
		return false
	}
	if e.Rows < 0 || e.Bytes < 0 || e.Rows > 1<<53 || e.Bytes > 1<<53 {
		return false
	}
	g.logTraffic(e, normalizeAddress(ip))
	return true
}
