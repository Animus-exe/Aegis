package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

type NotificationConfig struct {
	Mode           string `json:"mode,omitempty"`
	Provider       string `json:"provider"`
	SecretFile     string `json:"secretFile"`
	ChatID         string `json:"chatId,omitempty"`
	Label          string `json:"label,omitempty"`
	SummaryMinutes int    `json:"summaryMinutes"`
}

var (
	discordWebhook = regexp.MustCompile(`^https://discord\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_.-]{12,}$`)
	slackWebhook   = regexp.MustCompile(`^https://hooks\.slack\.com/services/[a-zA-Z0-9]+/[a-zA-Z0-9]+/[a-zA-Z0-9_-]{12,}$`)
	telegramToken  = regexp.MustCompile(`^[0-9]+:[a-zA-Z0-9_-]{12,}$`)
	telegramChat   = regexp.MustCompile(`^(-?[1-9][0-9]{0,18}|@[a-zA-Z][a-zA-Z0-9_]{3,31})$`)
)

func (n *NotificationConfig) UnmarshalJSON(data []byte) error {
	*n = NotificationConfig{Mode: "status", SummaryMinutes: 60}
	fields, err := decodeObject(data, n)
	if err != nil {
		return err
	}
	switch {
	case n.Mode != "status" && n.Mode != "high":
		return errors.New("notifications mode must be high or status")
	case n.Mode == "high" && fields["summaryMinutes"] && n.SummaryMinutes != 0:
		return errors.New("omit summaryMinutes for high severity alerts")
	case n.Provider != "discord" && n.Provider != "slack" && n.Provider != "telegram":
		return errors.New("choose discord, slack or telegram")
	case !secretPath(n.SecretFile):
		return errors.New("use a clean absolute secretFile path")
	case n.Provider == "telegram" && !telegramChat.MatchString(n.ChatID):
		return errors.New("set chatId to a numeric Telegram chat ID string or @channel")
	case n.Provider != "telegram" && fields["chatId"]:
		return errors.New("chatId is only for Telegram")
	case fields["label"] && (!validID(n.Label) || strings.Contains(n.Label, ".")):
		return errors.New("use a short label with letters, digits, underscores or hyphens")
	case n.SummaryMinutes < 0 || n.SummaryMinutes > 1440:
		return errors.New("set summaryMinutes to 0..1440")
	}
	if n.Mode == "high" {
		n.SummaryMinutes = 0
	}
	return nil
}

type notificationStatus struct {
	Mode       string     `json:"mode"`
	Provider   string     `json:"provider"`
	Sent       int64      `json:"sent"`
	Failed     int64      `json:"failed"`
	LastSentAt *time.Time `json:"lastSentAt,omitempty"`
	LastError  string     `json:"lastError,omitempty"`
}

type notifier struct {
	cfg      *NotificationConfig
	endpoint string
	client   *http.Client
	delivery atomic.Pointer[notificationStatus]
}

func (n *notifier) status() *notificationStatus {
	if n == nil {
		return nil
	}
	return n.delivery.Load()
}

// The entire URL is a credential. Accept only a provider's standard endpoint,
// never an arbitrary target, and keep it out of Config, logs and status.
func (c *Config) loadNotifier() (*notifier, error) {
	cfg := c.Notifications
	if cfg == nil {
		return nil, nil
	}
	secret, err := c.readCredential(cfg.SecretFile, func(in io.Reader) (string, error) {
		b, err := io.ReadAll(io.LimitReader(in, 515))
		if err != nil || len(b) > 514 {
			return "", errors.New("cannot read notification credential")
		}
		return strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r"), nil
	})
	if err != nil {
		return nil, fmt.Errorf("notifications: %w", err)
	}
	var endpoint string
	switch {
	case cfg.Provider == "discord" && discordWebhook.MatchString(secret):
		endpoint = secret + "?wait=true"
	case cfg.Provider == "slack" && slackWebhook.MatchString(secret):
		endpoint = secret
	case cfg.Provider == "telegram" && telegramToken.MatchString(secret):
		endpoint = "https://api.telegram.org/bot" + secret + "/sendMessage"
	default:
		return nil, errors.New("check notifications.secretFile for a single matching webhook URL or bot token")
	}
	if !c.separateProvider(endpoint) {
		return nil, errors.New("keep notifications separate from application traffic")
	}
	n := &notifier{cfg: cfg, endpoint: endpoint, client: &http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16 << 10,
		},
	}}
	n.delivery.Store(&notificationStatus{Provider: cfg.Provider, Mode: cfg.Mode})
	return n, nil
}

// Return fixed categories only. Both HTTP errors and provider replies can
// contain the secret URL, message text or private channel information.
func (n *notifier) post(ctx context.Context, message string) error {
	title := "Aegis"
	if n.cfg.Label != "" {
		title += " · " + n.cfg.Label
	}
	message = title + " · " + message
	payload := map[string]any{"text": message}
	switch n.cfg.Provider {
	case "discord":
		payload = map[string]any{"content": message, "allowed_mentions": map[string]any{"parse": []string{}}}
	case "telegram":
		payload["chat_id"] = n.cfg.ChatID
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return errors.New("invalid notification")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, n.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid notification endpoint")
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := n.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return errors.New("timeout")
		}
		return errors.New("connection failed")
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	if n.cfg.Provider == "discord" {
		return nil
	}
	const limit = 16 << 10
	reply, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err == nil && len(reply) <= limit {
		if n.cfg.Provider == "slack" && string(bytes.TrimSpace(reply)) == "ok" {
			return nil
		}
		var result struct {
			OK bool `json:"ok"`
		}
		if n.cfg.Provider == "telegram" && json.Unmarshal(reply, &result) == nil && result.OK {
			return nil
		}
	}
	return errors.New("delivery unconfirmed")
}
