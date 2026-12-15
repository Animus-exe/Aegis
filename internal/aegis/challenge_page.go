package aegis

import (
	"crypto/rand"
	"html/template"
	"net/http"
)

type challengeView struct {
	Target, Ticket, Code, Channel, Nonce string
	Invalid, Verified                    bool
}

func writeChallengePage(w http.ResponseWriter, status int, target, ticket, code, channel string, invalid bool) {
	renderChallenge(w, status, challengeView{Target: target, Ticket: ticket, Code: code, Channel: channel, Invalid: invalid})
}

func writeChallengeSuccess(w http.ResponseWriter, target, channel string) {
	renderChallenge(w, http.StatusOK, challengeView{Target: target, Channel: channel, Verified: true})
}

func renderChallenge(w http.ResponseWriter, status int, view challengeView) {
	view.Nonce = rand.Text()
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "private, no-store")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; style-src 'nonce-"+view.Nonce+"'; script-src 'nonce-"+view.Nonce+"'")
	// Preserve Origin for the native form POST without sharing the article URL.
	h.Set("Referrer-Policy", "strict-origin")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	w.WriteHeader(status)
	_ = challengeDocument.Execute(w, view)
}

// The handler supplies a validated site-relative target. Only the original
// link determines the next navigation. A tab notification can request a
// fresh GET, but never supplies a destination or confers access.
var challengeDocument = template.Must(template.New("challenge").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .Verified}}Check complete{{else if .Invalid}}Try the code again{{else}}Confirm your visit{{end}}</title>
<style nonce="{{.Nonce}}">
*{box-sizing:border-box}
body{margin:0;min-height:100vh;min-height:100svh;display:grid;place-items:center;padding:1rem;background:#f1f6f4;color:#183632;font:1rem/1.55 system-ui,sans-serif}
main{width:min(100%,27rem);min-width:0;padding:clamp(1.25rem,6vw,2.25rem);background:white;border:1px solid #d7e4df;border-radius:1.25rem;box-shadow:0 14px 44px #0c43330b}
header{display:flex;align-items:center;gap:.5rem;font-size:.86rem;font-weight:650;color:#176153}
h1{font-size:clamp(1.65rem,6vw,2rem);line-height:1.2;letter-spacing:-.035em;margin:1.35rem 0 .6rem}
p{margin:0;color:#435f59}
strong{display:block;background:#edf6f3;color:#125445;border:1px solid #d3e8e0;border-radius:.7rem;margin:1.3rem 0;padding:.65rem 0 .65rem .3em;text-align:center;font:650 2rem/1.4 ui-monospace,monospace;letter-spacing:.3em;user-select:all;-webkit-user-select:all}
label{display:block;font-weight:600;margin-bottom:.4rem}
button,input{border-radius:.6rem;min-height:3rem;width:100%;font:inherit}
input{border:1px solid #819992;padding:.55rem .8rem;letter-spacing:.18em}
button{margin:.9rem 0;background:#115e4d;color:white;font-weight:650;cursor:pointer;border:0;padding:.7rem}
button:hover{background:#104739}
a{color:#115e4d;text-underline-offset:.18em}
:focus-visible{outline:3px solid #185ac1;outline-offset:3px}
#error{margin:.5rem 0 0;color:#9b2922}
[aria-invalid]{border-color:#9b2922}
footer{font-size:.9rem;text-align:center}
</style>
</head>
<body>
<main>
<header>
<svg aria-hidden="true" width="23" height="26" viewBox="0 0 24 26" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round" stroke-linecap="round">
<path d="M12 2 3 5v7c0 6 4 10 9 12 5-2 9-6 9-12V5Z"/><path d="m8 13 3 3 5-6"/>
</svg>
Anonymous reading check
</header>
{{if .Verified}}
<h1>Check complete</h1>
<p>Returning to your page. <a id="reload" href="{{.Target}}">Continue reading</a></p>
{{else}}
<h1>Confirm your visit</h1>
<p>Several pages opened quickly. Type or paste the four digits below to continue without signing in.</p>
<strong id="code">{{.Code}}</strong>
<form id="verify" method="post" action="?__aegis_verify=1" autocomplete="off">
<input type="hidden" name="target" value="{{.Target}}">
<input type="hidden" name="ticket" value="{{.Ticket}}">
<input type="hidden" name="notify" id="notify" value="1" disabled>
<label for="answer">Four-digit code</label>
<input type="text" name="answer" id="answer" inputmode="numeric" pattern="[0-9]{4}" maxlength="4" required aria-describedby="code{{if .Invalid}} error{{end}}"{{if .Invalid}} aria-invalid="true"{{end}}>
{{if .Invalid}}<p role="alert" id="error">That code didn’t match. Enter the digits shown above and try again.</p>{{end}}
<button type="submit">Continue reading</button>
</form>
<footer>Already verified in another tab? <a id="reload" href="{{.Target}}">Reload this page</a></footer>
{{end}}
</main>
<script nonce="{{.Nonce}}">
const link = document.getElementById("reload");
{{if .Verified}}
try {
  const updates = new BroadcastChannel("aegis-" + {{.Channel}});
  updates.postMessage("verified");
  updates.close();
} catch {
  // The current tab can still return to the article.
}
location.replace(link.href);
{{else}}
try {
  const updates = new BroadcastChannel("aegis-" + {{.Channel}});
  updates.onmessage = event => {
    if (event.data === "verified") location.replace(link.href);
  };
  document.getElementById("notify").disabled = false;
} catch {
  // Keep the plain HTML form and its normal redirect.
}
{{end}}
</script>
</body></html>`))
