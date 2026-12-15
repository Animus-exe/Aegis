package aegis

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"
	"unicode/utf8"
)

const (
	deepSeekEndpoint  = "https://api.deepseek.com/chat/completions"
	openAIEndpoint    = "https://api.openai.com/v1/chat/completions"
	anthropicEndpoint = "https://api.anthropic.com/v1/messages"
	aiResponseLimit   = 16 << 10
	// Leave headroom under the 15-second traffic job lifetime. A shorter
	// explicit setting still applies to every request, including repository reviews.
	aiTimeoutSeconds = 14
	aiReviewPrompt   = `Review anonymous aggregate counts for one traffic history. A window starts at the first suspicious event and lasts at most windowSeconds.
requests counts recorded events so far, successes counts successful responses since that event, distinctPaths counts suspicious paths up to 16.
originMiss counts missing or unsupported pages, originDenied counts access denials, protectedPath counts attempts to read protected paths.
method and contract count request policy violations, clientLimit counts rate limits, collection counts automated reading signals.
Prioritize repeated denied access and rejected inputs. Optional apiRoute=1 or databaseRoute=1 describes a configured API or database-backed HTTP route. Neither means a violation or proves database access.
Optional pressure distinguishes client rate (1), shared rate (2), and shared concurrency (3). capacity counts shared refusals. pressureWindows counts consecutive one-minute windows reaching the refusal threshold, capped at three. pressureSpanMs covers their observed span.
For pressure alone, always choose watch. Treat a single busy window as uncertain. Repeated qualifying windows indicate sustained pressure consistent with possible denial of service or excess demand. Flag this pattern as suspicious without attributing it to an individual.
priorSuccesses covers successful activity before this window over approximately three minutes. recentPages and uniquePages describe the preceding HTML reading sample, including the flagged page.
spanMs and meanGapMs measure duration and mean spacing. gapVariationPct measures gap standard deviation relative to the mean. rapidGapsPct is the percentage of intervals up to 500ms.
sessionHints is a capped count of different unverified client hints, not a count of people. signedSession indicates a locally verified anonymous cookie. sustained marks a long-duration reading pattern.
reviewNumber counts reviews of this incident and paceRefusals counts early retries during rate limiting. Zero reading statistics may mean no sample is available.
Assess the observed pattern separately from the need for a short reversible limit. Never infer an actor, software or intent.
Use likely_benign for ordinary errors or recovery, uncertain for sparse evidence, suspicious for a concerning pattern worth monitoring even when a benign explanation is plausible, and likely_abuse for persistent independent violations with few or no successes.
Watch continues normal access. Throttle recommends pacing at one request every two seconds for 20 seconds. Only when paceRefusals is at least three does throttle recommend a temporary cooldown.
Choose watch for a single signal kind, reading alone, a short ambiguous burst or recovery. Successful reading and tab timing alone are not evidence of an attack. Allow for shared networks, ordinary errors, broken assets and outdated forms.
Assess combinations of independent policy failures even when intent is unclear. Repeated access denials or repeated protected path refusals warrant suspicious and watch even for one page. A denial cannot establish successful access.
With few or no successes, an access denial combined with a method or contract violation across several paths merits suspicious and watch. Repeated failures of both method and contract on one endpoint also merit suspicious and watch. These can come from a shared address or an outdated client. Keep short ambiguous patterns under observation. Reconsider throttle for persistent, corroborated violations once eight or more violations have accumulated.
Misses alone, ordinary browsing and a single invalid submission do not justify a suspicious assessment.
Only likely_abuse can recommend throttle. Examples include repeated protected path and method refusals or repeated form contract and method violations. Any assessment can recommend watch. Review rounds do not count as violations.
Return only a JSON object with assessment ("likely_benign", "uncertain", "suspicious" or "likely_abuse"), action ("watch" or "throttle") and confidence in that action (integer 0 to 100).`
)

// Provider error bodies and transport errors may contain secrets or arbitrary
// text. Only these fixed categories can leave the adapter.
var (
	errAIAuth        = errors.New("AI provider rejected credentials")
	errAIQuota       = errors.New("AI provider quota exceeded")
	errAIResponse    = errors.New("invalid AI provider response")
	errAIUnavailable = errors.New("AI provider unavailable")
	errAITimeout     = errors.New("AI provider timed out")
	errAIExpired     = errors.New("AI job expired")
)

type aiVerdict struct {
	Action     string `json:"action"`
	Confidence int    `json:"confidence"`
	Assessment string `json:"assessment,omitempty"`
}

type aiProvider struct {
	client               *http.Client
	lifetime             context.Context // canceled when dashboard credentials change
	endpoint, model, key string
	provider             string
}

func newAIProvider(cfg *AIConfig, key string) *aiProvider {
	p := &aiProvider{model: cfg.Model, key: key, provider: cfg.Provider, endpoint: cfg.providerURL()}
	// Isolate provider traffic from origin connections, environment proxies
	// and redirection. The key is only attached to the one configured POST.
	timeout := cfg.TimeoutSeconds
	if timeout < 1 || timeout > aiTimeoutSeconds {
		timeout = aiTimeoutSeconds
	}
	p.client = &http.Client{
		Timeout:       time.Duration(timeout) * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext:            (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
			TLSHandshakeTimeout:    3 * time.Second,
			MaxConnsPerHost:        2,
			IdleConnTimeout:        30 * time.Second,
			MaxResponseHeaderBytes: 16 << 10,
			DisableCompression:     true,
		},
	}
	return p
}

func (p *aiProvider) close() { p.client.CloseIdleConnections() }

func (p *aiProvider) review(ctx context.Context, e aiEvidence) (aiVerdict, error) {
	counts, err := json.Marshal(e)
	if err != nil {
		return aiVerdict{}, errAIUnavailable
	}
	body, err := p.complete(ctx, aiReviewPrompt, counts)
	if err != nil {
		return aiVerdict{}, err
	}
	return parseAIResponse(body)
}

// All reviews share transport safeguards and the provider envelope.
// Each caller owns its fixed prompt, numeric input and verdict validation.
func (p *aiProvider) complete(ctx context.Context, prompt string, counts []byte) ([]byte, error) {
	payload := map[string]any{"model": p.model, "stream": false}
	user := map[string]string{"role": "user", "content": string(counts)}
	if p.provider == "anthropic" {
		payload["system"] = prompt
		payload["messages"] = []map[string]string{user}
		// These models enable adaptive thinking by default. Request one
		// short text response for the strict JSON verdict parser.
		switch p.model {
		case "claude-haiku-5-5", "claude-opus-5":
			payload["thinking"] = map[string]string{"type": "disabled"}
		case "claude-sonnet-5-5":
			payload["thinking"] = map[string]string{"type": "between_tools"}
		}
	} else {
		payload["messages"] = []map[string]string{{"role": "system", "content": prompt}, user}
		payload["response_format"] = map[string]string{"type": "json_object"}
	}
	if p.provider == "openai" {
		// Chat Completions counts reasoning tokens toward this ceiling too.
		payload["max_completion_tokens"] = 1024
		payload["store"] = false
	} else {
		payload["max_tokens"] = 128
	}
	if p.provider == "deepseek" {
		payload["thinking"] = map[string]string{"type": "disabled"}
	}
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, errAIUnavailable
	}
	if p.lifetime != nil {
		// Both the individual review deadline and the credential lifetime
		// bound the request, including while reading its response body.
		requestCtx, cancel := context.WithCancel(ctx)
		stop := context.AfterFunc(p.lifetime, cancel)
		defer stop()
		defer cancel()
		if p.lifetime.Err() != nil {
			return nil, errAIUnavailable
		}
		ctx = requestCtx
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint, bytes.NewReader(data))
	if err != nil || req.URL.Scheme != "https" || req.URL.Host == "" || req.URL.User != nil || p.key == "" {
		return nil, errAIUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	if p.provider == "anthropic" {
		req.Header.Set("X-API-Key", p.key)
		req.Header.Set("Anthropic-Version", "2023-06-01")
	} else {
		req.Header.Set("Authorization", "Bearer "+p.key)
	}
	res, err := p.client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errAITimeout
		}
		return nil, errAIUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errAIAuth
	case http.StatusPaymentRequired, http.StatusTooManyRequests:
		return nil, errAIQuota
	default:
		return nil, errAIUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, aiResponseLimit+1))
	if errors.Is(err, context.DeadlineExceeded) {
		return nil, errAITimeout
	}
	if err != nil || ctx.Err() != nil {
		return nil, errAIUnavailable
	}
	if len(body) > aiResponseLimit {
		return nil, errAIResponse
	}
	if p.provider == "anthropic" {
		return normalizeAnthropicResponse(body)
	}
	return body, nil
}

// Read only the protocol fields we use from an already validated JSON object.
// Providers can add usage counters and other metadata. Repeated fields must
// never let a later answer silently replace an earlier one.
func readAIFields(data []byte, fields map[string]any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return false
	}
	for d.More() {
		tok, err := d.Token()
		name, ok := tok.(string)
		if err != nil || !ok {
			return false
		}
		dest, known := fields[name]
		fields[name] = nil
		if !known {
			dest = new(json.RawMessage)
		}
		if dest == nil || d.Decode(dest) != nil {
			return false
		}
	}
	return true
}

// Translate only one final assistant text block into the shared envelope.
// No other provider data survives into the verdict parsers.
func normalizeAnthropicResponse(data []byte) ([]byte, error) {
	if len(data) > aiResponseLimit || !utf8.Valid(data) || !json.Valid(data) {
		return nil, errAIResponse
	}
	var kind, role, stop string
	var blocks []json.RawMessage
	var fault, sequence any
	if !readAIFields(data, map[string]any{
		"type": &kind, "role": &role, "stop_reason": &stop, "stop_sequence": &sequence,
		"content": &blocks, "error": &fault,
	}) || kind != "message" || role != "assistant" || stop != "end_turn" ||
		fault != nil || sequence != nil || len(blocks) != 1 {
		return nil, errAIResponse
	}
	var blockType, text string
	var citations []json.RawMessage
	if !readAIFields(blocks[0], map[string]any{
		"type": &blockType, "text": &text, "citations": &citations,
	}) || blockType != "text" || len(citations) != 0 || !json.Valid([]byte(text)) {
		return nil, errAIResponse
	}
	content, err := json.Marshal(text)
	if err != nil {
		return nil, errAIResponse
	}
	return []byte(`{"choices":[{"finish_reason":"stop","message":{"role":"assistant","content":` + string(content) + `}}]}`), nil
}

func parseAIContent(data []byte) ([]byte, error) {
	if len(data) > aiResponseLimit || !utf8.Valid(data) || !json.Valid(data) {
		return nil, errAIResponse
	}
	var choices []json.RawMessage
	var fault any
	if !readAIFields(data, map[string]any{"choices": &choices, "error": &fault}) || fault != nil || len(choices) != 1 {
		return nil, errAIResponse
	}
	var finish string
	var message json.RawMessage
	if !readAIFields(choices[0], map[string]any{"finish_reason": &finish, "message": &message}) || finish != "stop" {
		return nil, errAIResponse
	}
	var role, content, refusal string
	var tools []json.RawMessage
	var function any
	if !readAIFields(message, map[string]any{
		"role": &role, "content": &content, "refusal": &refusal, "tool_calls": &tools, "function_call": &function,
	}) || role != "" && role != "assistant" || refusal != "" || len(tools) != 0 || function != nil {
		return nil, errAIResponse
	}
	raw := []byte(content)
	if !utf8.Valid(raw) || !json.Valid(raw) {
		return nil, errAIResponse
	}
	return raw, nil
}

func parseAIResponse(data []byte) (aiVerdict, error) {
	return parseTrafficVerdict(data, "throttle", true)
}

// Challenge reviews and archived comparisons use only the original two fields.
func parseReviewChoice(data []byte, intervention string) (aiVerdict, error) {
	return parseTrafficVerdict(data, intervention, false)
}

func parseTrafficVerdict(data []byte, intervention string, allowAssessment bool) (aiVerdict, error) {
	raw, err := parseAIContent(data)
	if err != nil {
		return aiVerdict{}, err
	}
	var verdict aiVerdict
	seen, err := decodeObject(raw, &verdict)
	if err != nil || !seen["action"] || !seen["confidence"] ||
		verdict.Action != "watch" && verdict.Action != intervention || verdict.Confidence < 0 || verdict.Confidence > 100 {
		return aiVerdict{}, errAIResponse
	}
	// An omitted assessment preserves legacy responses. An empty, unknown
	// or incompatible assessment must never be treated as an omission.
	if seen["assessment"] {
		if !allowAssessment {
			return aiVerdict{}, errAIResponse
		}
		switch verdict.Assessment {
		case "likely_abuse":
		case "likely_benign", "uncertain", "suspicious":
			if verdict.Action != "watch" {
				return aiVerdict{}, errAIResponse
			}
		default:
			return aiVerdict{}, errAIResponse
		}
	}
	return verdict, nil
}
