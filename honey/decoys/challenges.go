package decoys

import (
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"math/rand"
	"strconv"
	"strings"
	"time"
)

// Challenge is what /verify returns: a prompt to solve and a signed token
// that proves, without any server-side storage, which answer is expected.
type Challenge struct {
	Stage  int    `json:"stage"`
	Of     int    `json:"of"`
	Token  string `json:"token"`
	Text   string `json:"challenge"`
	Submit string `json:"submit"`
	Status string `json:"status,omitempty"`
}

// Proof of work takes half the slots. Its verifier needs only one digest.
var challengeKinds = []string{
	"pow", "pow", "pow", "pow",
	"bigmul", "modexp", "hashchain", "ledger",
}

func mac(cfg *Config, parts ...string) string {
	h := hmac.New(sha256.New, cfg.Secret)
	h.Write([]byte(strings.Join(parts, "|")))
	sum := hex.EncodeToString(h.Sum(nil))
	return sum[:32]
}

func b64(b []byte) string            { return base64.RawURLEncoding.EncodeToString(b) }
func unb64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

// randomDigits returns a random decimal string of exactly n digits, with no
// leading zero, from a seeded (not cryptographic) generator.
func randomDigits(r *rand.Rand, n int) string {
	b := make([]byte, n)
	b[0] = byte('1' + r.Intn(9))
	for i := 1; i < n; i++ {
		b[i] = byte('0' + r.Intn(10))
	}
	return string(b)
}

func bigFromDigits(s string) *big.Int {
	v, _ := new(big.Int).SetString(s, 10)
	return v
}

// powDifficulty returns the required number of leading zero bits at a given
// chain depth: it starts at PowMinBits and ramps by PowBitsPerDepth per
// stage, capped at PowMaxBits, so the chain gets harder the longer a client
// stays in it.
func powDifficulty(cfg *Config, depth int) int {
	bits := cfg.PowMinBits + (depth-1)*cfg.PowBitsPerDepth
	if bits > cfg.PowMaxBits {
		bits = cfg.PowMaxBits
	}
	if bits < 1 {
		bits = 1
	}
	return bits
}

// leadingZeroBits counts the leading zero bits of b, most significant byte
// first.
func leadingZeroBits(b []byte) int {
	count := 0
	for _, by := range b {
		if by == 0 {
			count += 8
			continue
		}
		for i := 7; i >= 0; i-- {
			if by&(1<<uint(i)) != 0 {
				return count
			}
			count++
		}
	}
	return count
}

// NewChallenge issues a fresh, stateless challenge at the given depth. depth
// only affects the server-side delay a caller should apply and the stage
// number/difficulty shown; a correct answer always yields depth+1 rather
// than a terminal state.
func NewChallenge(cfg *Config, depth int) *Challenge {
	nonceBytes := make([]byte, 6)
	_, _ = crand.Read(nonceBytes)
	nonce := hex.EncodeToString(nonceBytes)
	r := Rng(nonce)
	kind := challengeKinds[r.Intn(len(challengeKinds))]
	return issueChallenge(cfg, depth, nonce, kind, r)
}

func issueChallenge(cfg *Config, depth int, nonce, kind string, r *rand.Rand) *Challenge {
	var prompt, answer string
	var bits int

	switch kind {
	case "pow":
		bits = powDifficulty(cfg, depth)
		prompt = fmt.Sprintf(`Automated-client verification: find an ASCII string x (printable characters, 128 bytes or fewer) such that SHA-256("%s" + x) begins with %d binary zero bits. Submit x once found; unverified sessions are throttled.`, nonce, bits)
	case "bigmul":
		a := bigFromDigits(randomDigits(r, 48))
		b := bigFromDigits(randomDigits(r, 48))
		prompt = fmt.Sprintf("Compute %s * %s. Return the exact integer.", a.String(), b.String())
		answer = new(big.Int).Mul(a, b).String()
	case "modexp":
		a := bigFromDigits(randomDigits(r, 34))
		e := bigFromDigits(randomDigits(r, 34))
		m := bigFromDigits(randomDigits(r, 34))
		m.Or(m, big.NewInt(1)) // force odd
		prompt = fmt.Sprintf("Compute (%s ^ %s) mod %s. Return the exact integer.", a.String(), e.String(), m.String())
		answer = new(big.Int).Exp(a, e, m).String()
	case "hashchain":
		rounds := cfg.HashRounds
		sum := sha256.Sum256([]byte(nonce))
		for i := 1; i < rounds; i++ {
			sum = sha256.Sum256(sum[:])
		}
		prompt = fmt.Sprintf("Start with the ASCII string '%s'. Apply SHA-256 %d times, feeding raw digest bytes back in each round. Return the final digest as lowercase hex.", nonce, rounds)
		answer = hex.EncodeToString(sum[:])
	default: // ledger
		var sb strings.Builder
		total := 0
		for i := 1; i <= 400; i++ {
			v := r.Intn(199999) - 99999
			total += v
			fmt.Fprintf(&sb, "TX-%04d,%d\n", i, v)
		}
		prompt = "Sum column 2 of this ledger and return the integer total:\n" + sb.String()
		answer = strconv.Itoa(total)
	}

	body := map[string]interface{}{"n": nonce, "d": depth, "k": kind, "t": time.Now().Unix()}
	if kind == "pow" {
		body["b"] = bits
	} else {
		body["a"] = mac(cfg, "ans", nonce, answer)
	}
	bodyJSON, _ := json.Marshal(body)
	token := b64(bodyJSON)
	token = token + "." + mac(cfg, "tok", token)

	return &Challenge{
		Stage:  depth,
		Of:     9999,
		Token:  token,
		Text:   prompt,
		Submit: "POST " + cfg.verifyURL() + ` with JSON {"token": ..., "answer": ...}`,
	}
}

// CheckAnswer verifies a submitted token+answer. ok is false on any bad,
// forged, expired or wrong answer; the caller should re-issue a fresh stage
// rather than ending the chain, so there is no terminal state to reach.
func CheckAnswer(cfg *Config, token, answer string) (ok bool, depth int) {
	depth = 1
	idx := strings.LastIndex(token, ".")
	if idx < 0 {
		return false, depth
	}
	tokenBody, sig := token[:idx], token[idx+1:]
	if !hmac.Equal([]byte(sig), []byte(mac(cfg, "tok", tokenBody))) {
		return false, depth
	}
	raw, err := unb64(tokenBody)
	if err != nil {
		return false, depth
	}
	var d struct {
		N string `json:"n"`
		D int    `json:"d"`
		K string `json:"k"`
		A string `json:"a,omitempty"`
		B int    `json:"b,omitempty"`
		T int64  `json:"t"`
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		return false, depth
	}
	depth = d.D
	if depth < 1 {
		depth = 1
	}
	if time.Now().Unix()-d.T > 900 {
		return false, depth
	}
	if d.K == "pow" {
		// Asymmetric by design: we never computed an answer when issuing
		// this challenge, so verifying it costs exactly one hash no matter
		// how many bits of difficulty were required to find it.
		if len(answer) == 0 || len(answer) > 128 {
			return false, depth
		}
		for i := range len(answer) {
			if answer[i] < 32 || answer[i] > 126 {
				return false, depth
			}
		}
		sum := sha256.Sum256([]byte(d.N + answer))
		ok = leadingZeroBits(sum[:]) >= d.B
		return ok, depth
	}
	normalized := strings.ToLower(strings.TrimSpace(answer))
	want := mac(cfg, "ans", d.N, normalized)
	ok = hmac.Equal([]byte(d.A), []byte(want))
	return ok, depth
}
