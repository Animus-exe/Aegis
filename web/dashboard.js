"use strict";

(() => {
  const byID = id => document.getElementById(id);
  const put = (id, value) => { byID(id).textContent = value; };
  const number = n => (n || 0).toLocaleString();
  const clock = iso => new Date(iso).toLocaleTimeString();
  const stamp = iso => new Date(iso).toLocaleString();
  const total = counts => Object.values(counts || {}).reduce((a, b) => a + b, 0);
  const decoyLabels = {
    agent_canary_archive: "Decoy archive requested",
    agent_canary_notes: "Synthetic notes requested",
    agent_canary_export: "Synthetic export requested",
    agent_canary_drip: "Decoy download requested",
    agent_canary_verify: "Decoy verification requested"
  };
  const decoySignals = {
    decoys_enabled: "Decoy settings applied", decoys_disabled: "Decoys disabled",
    decoy_probe_limit: "Guarded cooldown started", decoy_probe_blocked: "Guarded request limited",
    decoy_probe_table_full: "Guarded tracking at capacity"
  };
  const signalLabels = {
    ...decoySignals,
    sandbox_started: "Sandbox started", sandbox_stopped: "Enforcement restored",
    ...Object.fromEntries(Object.entries(decoyLabels).map(([code, title]) => [code, "Local · " + title])),
    decoy_challenge_accepted: "Local · Decoy stage solved",
    decoy_challenge_rejected: "Local · Decoy answer rejected",
    decoy_capacity: "Local · Decoy capacity reached",
    access_probing: "Local · Access denied across multiple paths",
    artex_assessment: "Local · ARTEX assessment label",
    artex_enrich: "Local · ARTEX enrichment label",
    artex_framework: "Local · ARTEX family label",
    artex_header: "Local · ARTEX header name",
    artex_canary_match: "Local · ARTEX and decoy in one session",
    agent_canary: "Local · Reserved decoy requested",
    agent_canary_directory: "Local · Decoy directory requested",
    agent_session_limited: "Local · Agent session cooldown started",
    agent_table_full: "Local · Agent session table full",
    access_cooldown: "Local · Access denial cooldown",
    access_probing_table_full: "Local · Access denial tracking at capacity",
    database_exposure: "Local · Public database-backed request blocked",
    sustained_pressure: "Local · Sustained traffic pressure",
    shared_rate_pressure: "Local · Repeated shared rate limits",
    concurrency_pressure: "Local · Repeated concurrency limits",
    scraping_early: "Local · Early collection signal",
    scraping_pause: "Local · Brief reading pause",
    scraping_challenge: "Local · Anonymous check requested",
    scraping_challenge_invalid: "Local · Anonymous check unsuccessful",
    scraping_verified: "Local · Anonymous check completed",
    challenges_enabled: "Local · Anonymous verification enabled",
    challenges_disabled: "Local · Anonymous verification disabled",
    ai_challenge: "AI · Anonymous check recommended",
    ai_ambiguous: "AI · More evidence needed",
    ai_timeout: "AI · Review timed out",
    ai_suspicious: "AI · Suspicious activity reported",
    ai_likely_abuse: "AI · Likely abuse reported",
    scraping_resumed: "Local · Reading pause lifted",
    scraping_shared: "Local · Possible shared network",
    ai_reassessment: "AI · Public activity reassessed after a behavior change",
    ai_boundary_review: "AI · Private access review after public browsing",
    ai_access_review: "AI · Review of repeated access denials",
    ai_api_review: "AI · API traffic review",
    ai_database_review: "AI · Database-backed HTTP traffic review",
    ai_pressure_review: "AI · Rate and capacity review",
    ai_reused: "AI · Recommendation reused for matching evidence",
    ai_boundary_full: "AI · Private access review at capacity"
  };
  const readable = code => signalLabels[code] || code.replaceAll("_", " ").replace(/^ai /, "AI ");
  const element = (tag, text, className) => {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (className) el.className = className;
    return el;
  };
  const empty = text => element("div", text, "empty");
  const badge = (id, label, tone) => {
    put(id, label);
    byID(id).className = "badge " + tone;
  };

  // Keep samples in their actual five-second slots, including quiet intervals.
  let samples = [];
  function chart() {
    const panel = byID("chart");
    if (!samples.length) {
      panel.replaceChildren(empty("Waiting for the first traffic interval."));
      return;
    }
    const w = Math.max(212, panel.clientWidth);
    const h = 176, right = w - 5, bottom = h - 26;
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 " + w + " " + h);
    svg.setAttribute("role", "img");
    const recent = samples.at(-1);
    svg.setAttribute("aria-label", "Traffic in five-second intervals. Latest interval, " +
      number(recent.requests) + " requests, " + number(recent.rejected) + " rejected.");
    function draw(tag, attrs, text) {
      const el = document.createElementNS(svg.namespaceURI, tag);
      for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
      if (text !== undefined) el.textContent = text;
      svg.append(el);
      return el;
    }
    const peak = Math.max(4, ...samples.map(s => s.requests || 0));
    const top = Math.ceil(peak / 4) * 4;
    const format = new Intl.NumberFormat(undefined, {notation: "compact"});
    const left = 11 + format.format(top).length * 7;
    const x = i => right - (samples.length - 1 - i) * (right - left) / 59;
    const y = value => bottom - ((value || 0) / top) * (bottom - 12);
    for (let i = 0; i <= 4; i++) {
      const value = i * top / 4;
      draw("line", {x1: left, x2: right, y1: y(value), y2: y(value), stroke: "var(--line)"});
      draw("text", {x: 0, y: y(value) + 4}, format.format(value));
    }
    const last = samples.length - 1;
    const tick = Math.ceil(59 / Math.max(1, Math.floor((right - left) / 108)));
    for (let i = last; i >= 0; i -= tick) {
      if (x(i) < 85) break;
      draw("text", {x: x(i), y: h - 3, "text-anchor": "end"}, clock(samples[i].at));
    }
    for (const [key, color] of [["requests", "var(--teal)"], ["rejected", "var(--rust)"]]) {
      const points = samples.map((s, i) => x(i) + "," + y(s[key])).join(" ");
      if (key === "requests") {
        draw("polygon", {points: x(0) + "," + bottom + " " + points + " " + right + "," + bottom, fill: color, opacity: ".08"});
      }
      draw("polyline", {points, stroke: color, "stroke-width": 2, fill: "none", "stroke-linejoin": "round"});
      draw("circle", {cx: right, cy: y(recent[key]), r: 3, fill: color});
    }
    const step = (right - left) / 59;
    samples.forEach((s, i) => {
      const rect = draw("rect", {x: x(i) - step / 2, y: 0, width: step, height: bottom, fill: "transparent"});
      const title = document.createElementNS(svg.namespaceURI, "title");
      title.textContent = clock(s.at) + " · " + number(s.requests) + " requests · " +
        number(s.forwarded) + " forwarded · " + number(s.rejected) + " rejected";
      rect.append(title);
    });
    panel.replaceChildren(svg);
  }
  new ResizeObserver(() => { if (!byID("workspace").hidden) chart(); }).observe(byID("chart"));

  function table(id, columns) {
    const wrapper = element("div", undefined, "scroll");
    const grid = element("table");
    const header = grid.createTHead().insertRow();
    for (const label of columns) header.append(element("th", label));
    wrapper.append(grid);
    byID(id).replaceChildren(wrapper);
    return grid.createTBody();
  }
  function row(body, values) {
    const tr = body.insertRow();
    for (const v of values) tr.insertCell().append(v);
    return tr;
  }
  function reasons(id, counts) {
    const entries = Object.entries(counts || {}).sort((a, b) => b[1] - a[1]);
    const lines = entries.map(([key, value]) => {
      const line = element("div", undefined, "reason");
      line.append(element("span", readable(key)), element("strong", number(value)));
      return line;
    });
    byID(id).replaceChildren(...(lines.length ? lines : [empty("None recorded")]));
  }
  function local(m) {
    reasons("blocks", m.rejected);
    reasons("observed", m.observed);
    reasons("signals", m.signals);
    const entries = Object.entries(m.routeLimits || {}).sort((a, b) =>
      ((b[1].forwarded || 0) + total(b[1].rejected)) - ((a[1].forwarded || 0) + total(a[1].rejected)));
    if (!entries.length) {
      byID("routes").replaceChildren(empty("No route counters configured."));
      return;
    }
    const body = table("routes", ["Route", "Forwarded", "Rejected", "Observed", "Signals", "Investigate"]);
    for (const [id, counts] of entries) {
      const inspect = element("a", "View events");
      inspect.href = "#protection-log";
      inspect.onclick = () => {
        resetLogFilters();
        byID("log-search").value = id;
        eventLog();
      };
      row(body, [id, number(counts.forwarded), number(total(counts.rejected)), number(total(counts.observed)), number(total(counts.signals)), inspect]);
    }
  }

  const outcomes = {
    challenge: ["Reading check", "warn"],
    watch: ["Watch", ""], observed: ["Observe only", "warn"], paced: ["Rate limited", "warn"],
    throttled: ["Throttled", "alert"],
    unconfirmed: ["Unconfirmed", ""], expired: ["Expired", ""], auth: ["Key rejected", "alert"],
    quota: ["Quota limited", "warn"], unavailable: ["Unavailable", "warn"], invalid: ["Invalid reply", "warn"]
  };
  const errors = ["auth", "quota", "unavailable", "invalid"];
  const assessments = new Map([
    ["likely_benign", "Likely benign"], ["uncertain", "Uncertain"],
    ["suspicious", "Suspicious"], ["likely_abuse", "Likely abuse"]
  ]);
  const providers = new Map([
    ["openai", "OpenAI"], ["anthropic", "Claude (Anthropic)"],
    ["deepseek", "DeepSeek"], ["compatible", "OpenAI-compatible"]
  ]);
  const pressureTypes = new Map([
    [1, "Client rate limit"], [2, "Shared rate limit"], [3, "Concurrency limit"]
  ]);
  // Only Aegis decision codes select text here. A model score describes
  // confidence in the recommendation, including a recommendation to watch.
  const decisionChecks = new Map([
    ["challenge", "The review selected an anonymous check for this burst. Only a new page during the active pause can trigger it."],
    ["reading_watch", "The review kept the local two-second pause. It did not request a form."],
    ["burst_ended", "The reader had already resumed. This decision cannot restart the check."],
    ["model_watch", "The model recommended watching. Its score measures confidence in that choice."],
    ["monitor", "The model flagged this activity for closer monitoring. The evidence did not warrant a restriction."],
    ["ambiguous", "The model flagged a pattern that can also arise from ordinary errors. Aegis needs more evidence before raising an alert or applying a restriction."],
    ["advisory", "This review can only advise. Aegis cannot apply a restriction from it."],
    ["low_confidence", "The model score fell below the configured confidence minimum."],
    ["insufficient_signals", "The local checks found too little independent evidence to apply the recommendation."],
    ["below_minimum", "The suspicious event count fell below the policy minimum."],
    ["recovered", "The latest traffic no longer met the conditions for a restriction."],
    ["expired", "The review expired before Aegis could apply the result."],
    ["timeout", "The provider did not return a decision before the review timed out. Local rules still apply."],
    ["provider_error", "Aegis received no usable decision from the provider. Local rules still apply."],
    ["observe_only", "Observation mode recorded the recommendation without restricting requests."],
    ["pacing", "The recommendation passed local checks. Aegis began spacing out requests."],
    ["cooldown", "Further early retries and another qualifying review triggered a temporary block."]
  ]);
  const labels = {
    requests: "Requests", successes: "Successes", distinctPaths: "Distinct paths", originMiss: "Origin misses",
    originDenied: "Origin denials", protectedPath: "Protected paths", method: "Method violations",
    contract: "Contract violations", clientLimit: "Client limits", collection: "Collection signals"
  };
  let monitor = {}, page = 0;
  const expandedDecisions = new Set();
  const pageSize = 8;
  const violationsOnly = "Policy violations only";
  const needsEvidence = "More evidence needed";
  const capacityReview = e => Number.isSafeInteger(e?.capacity) && e.capacity > 0;
  function decisionRoute(d) {
    if (capacityReview(d.evidence)) return pressureTypes.get(d.evidence.pressure) || "Site and shared route limits";
    if (d.advisory) return d.route ? "Private access after " + d.route : "Private access";
    const scope = d.evidence?.databaseRoute === 1 ? "Database-backed HTTP" : d.evidence?.apiRoute === 1 ? "API" : "";
    return scope ? scope + " · " + (d.route || "Default") : d.route || "Default";
  }
  const decisionKey = d => [d.at, decisionRoute(d), d.outcome, d.evidence?.reviewNumber].join("|");
  function ledger() {
    const filter = byID("filter").value;
    const query = byID("decision-search").value.trim().toLocaleLowerCase();
    const rows = (monitor.decisions || []).filter(d => {
      const outcome = filter === "all" || filter === d.outcome || (filter === "errors" && errors.includes(d.outcome));
      const text = [decisionRoute(d), d.outcome, outcomes[d.outcome]?.[0], assessments.get(d.assessment),
        d.check, decisionChecks.get(d.check), pressureTypes.get(d.evidence?.pressure),
        d.check === "ambiguous" ? needsEvidence : "",
        d.reused === true ? "Reused recommendation" : "", d.violationsOnly === true ? violationsOnly : ""].join(" ").toLocaleLowerCase();
      return outcome && (!query || text.includes(query));
    });
    page = Math.min(page, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
    const start = page * pageSize;
    byID("paging").hidden = rows.length <= pageSize;
    byID("filter").disabled = !monitor.decisions?.length;
    byID("prev").disabled = !page;
    byID("next").disabled = start + pageSize >= rows.length;
    put("range", (start + 1) + "–" + Math.min(start + pageSize, rows.length) + " of " + rows.length);
    if (!rows.length) {
      byID("decisions").replaceChildren(empty(monitor.action === "off" ? "AI review is off." :
        !monitor.decisions?.length ? "No AI decisions recorded since startup." : "No decisions match these filters."));
      return;
    }
    const columns = ["Time", "Route", "AI assessment", "Outcome", "Restriction end", "Model score", "Requests", "Evidence"];
    const body = table("decisions", columns);
    for (const d of rows.slice(start, start + pageSize)) {
      const [label, tone] = Object.hasOwn(outcomes, d.outcome) ? outcomes[d.outcome] : ["Unknown", ""];
      const assessment = assessments.get(d.assessment);
      const e = d.evidence || {};
      const key = decisionKey(d);
      const open = expandedDecisions.has(key);
      const button = element("button", open ? "Hide" : "Details");
      button.setAttribute("aria-expanded", String(open));
      const confidence = errors.includes(d.outcome) || d.outcome === "expired" ||
        !Number.isInteger(d.confidence) || d.confidence < 0 || d.confidence > 100 ? "—" : number(d.confidence) + " / 100";
      const rating = element("span", assessment || "—", "assessment");
      if (assessment) rating.classList.add(d.check === "ambiguous" ? "uncertain" : d.assessment);
      if (d.reused === true) rating.append(element("small", " · Reused"));
      const result = element("div");
      result.append(element("span", d.check === "timeout" ? "Timed out" : label, "badge " + tone));
      if (d.check === "ambiguous") result.append(element("br"), element("small", needsEvidence));
      if (d.violationsOnly === true) result.append(element("br"), element("small", violationsOnly));
      row(body, [stamp(d.at), decisionRoute(d), rating, result,
        d.until ? clock(d.until) : "—", confidence, number(e.requests), button]);
      const detail = body.insertRow();
      detail.hidden = !open;
      const cell = detail.insertCell();
      cell.className = "detail";
      cell.colSpan = columns.length;
      const counts = capacityReview(e) ? ["Rate or capacity refusals " + number(e.capacity)] :
        Object.entries(labels).map(([key, title]) => title + " " + number(e[key]));
      cell.textContent = ["Window " + number(e.windowSeconds) + "s", ...counts].join(" · ");
      const explanation = decisionChecks.get(d.check);
      if (explanation) cell.prepend(element("p", explanation, "decision-check"));
      if (d.violationsOnly === true) {
        cell.append(element("p", "This restriction applies only to disallowed methods, rejected request contracts and protected paths. Valid requests from the same address still pass the AI check."));
      }
      if (d.reused === true) {
        cell.append(element("p", "Aegis reused an earlier recommendation for identical evidence. It checked the current activity separately."));
      }
      const pressure = pressureTypes.get(e.pressure);
      if (pressure) {
        const details = [pressure];
        if (Number.isSafeInteger(e.pressureWindows) && e.pressureWindows > 0)
          details.push("Intervals reaching the threshold " + number(e.pressureWindows));
        if (Number.isSafeInteger(e.pressureSpanMs) && e.pressureSpanMs >= 0)
          details.push("Time span " + number(e.pressureSpanMs) + " ms");
        cell.append(element("p", details.join(" · ")));
      }
      if (capacityReview(e)) {
        cell.append(element("p", "Advisory only. Shared limits can also affect legitimate visitors during busy periods."));
      } else if (d.advisory) {
        cell.append(element("p", "Advisory only. Aegis denied the private requests before they reached the site. " +
          (d.route ? "The route shown is the last public route." : "This review covers repeated access denials.")));
      }
      if (e.apiRoute === 1 || e.databaseRoute === 1) {
        cell.append(element("p", e.databaseRoute === 1 ?
          "Database-backed HTTP route. Aegis reviewed web requests and has no visibility into database queries." :
          "API route. Aegis reviewed request and response counts."));
      }
      if (!capacityReview(e) && (e.reviewNumber || e.recentPages || e.priorSuccesses || e.paceRefusals)) {
        const history = [
          "Review " + number(e.reviewNumber), "Pacing refusals " + number(e.paceRefusals),
          "Prior successes " + number(e.priorSuccesses)
        ];
        if (e.recentPages || e.collection) history.push(
          "Recent pages " + number(e.recentPages),
          "Unique pages " + number(e.uniquePages), "Reading span " + number(e.spanMs) + " ms",
          "Mean gap " + number(e.meanGapMs) + " ms", "Gap variation " + number(e.gapVariationPct) + "%",
          "Rapid gaps " + number(e.rapidGapsPct) + "%", "Sustained reading " + (e.sustained ? "Yes" : "No"),
          "Signed session " + (e.signedSession ? "Yes" : "No"),
          "Unverified client hints " + number(e.sessionHints)
        );
        cell.append(element("p", history.join(" · ")));
      }
      button.onclick = () => {
        detail.hidden = !detail.hidden;
        button.setAttribute("aria-expanded", String(!detail.hidden));
        button.textContent = detail.hidden ? "Details" : "Hide";
        if (detail.hidden) expandedDecisions.delete(key);
        else expandedDecisions.add(key);
      };
    }
  }
  byID("filter").onchange = () => { page = 0; ledger(); };
  byID("decision-search").oninput = () => { page = 0; ledger(); };
  byID("prev").onclick = () => { page--; ledger(); };
  byID("next").onclick = () => { page++; ledger(); };

  const safeModel = model => typeof model === "string" && /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,127}$/.test(model) &&
    !model.includes("://") && !/^sk-/i.test(model) ? model : "";
  function agents(roles) {
    const panel = byID("agent-status");
    const names = {traffic: "Traffic", incident: "Incident", repository: "Repository"};
    panel.hidden = !roles?.some(role => role.enabled);
    panel.replaceChildren();
    if (panel.hidden) return;
    for (const role of roles) {
      if (!Object.hasOwn(names, role.role)) continue;
      const card = element("div");
      card.dataset.role = role.role;
      const title = element("div", undefined, "heading");
      title.append(element("strong", names[role.role] + " agent"), element("span",
        !role.enabled ? "Off" : role.active ? number(role.active) + " active" : "Idle",
        role.active ? "badge good" : "badge"));
      card.append(title);
      if (role.enabled) {
        card.append(element("p", safeModel(role.model)), element("p",
          number(role.calls) + " calls · " + number(role.completed) + " completed · " + number(role.failed) + " failed"),
          element("p", number(role.skipped) + " skipped · " + number(role.reused) + " reused"));
        if (role.lastOutcome) card.append(element("p", "Last outcome · " + readable(role.lastOutcome)));
      }
      panel.append(card);
    }
  }
  function trafficStatus(ai, health) {
    if (ai.action === "off") return ["Off", "", "AI review is disabled. Local rules still apply."];
    const paused = health?.pausedUntil ? " Reviews resume after " + stamp(health.pausedUntil) + "." : "";
    switch (health?.state) {
      case "ready":
        return ["Ready", "good", "Received a fresh traffic review in the last five minutes."];
      case "misconfigured":
        return ["Check setup", "alert", health.reason === "auth" ?
          "Provider rejected the credentials. Check the key and model access." : "Check the AI configuration."];
      case "paused":
        return ["Paused", "warn", (health.reason === "quota" ? "Provider quota reached." :
          health.reason === "invalid" ? "Invalid provider reply." : "Provider unavailable.") + paused];
      case "exhausted":
        return health.reason === "minute_limit" ?
          ["Minute limit", "warn", "The rolling minute budget is full. Local rules still apply."] :
          ["Daily limit", "warn", "The daily budget resets at midnight UTC. Local rules still apply."];
      case "degraded":
        return ["Degraded", "warn", (health.reason === "timeout" ? "A review timed out." :
          health.reason === "queue_full" ? "The review queue is full." :
          "Awaiting a fresh traffic review.") + " Local rules still apply."];
      default:
        return ["Unverified", "", health?.reason === "stale_review" ?
          "No fresh traffic review in the last five minutes." : "Waiting for the first eligible traffic review."];
    }
  }
  function reviews(ai, health, sandbox) {
    const off = ai.action === "off";
    const [label, tone, note] = trafficStatus(ai, health);
    badge("health", label, tone);
    put("health-note", note);
    const model = safeModel(ai.model);
    agents(off ? null : ai.agents);
    put("model", off ? "" : [providers.get(ai.provider) || "Unknown provider", model].filter(Boolean).join(" / "));
    byID("budget").hidden = off;
    put("used", number(ai.callsToday) + " / " + number(ai.dailyLimit));
    byID("progress").max = ai.dailyLimit || 1;
    byID("progress").value = ai.callsToday || 0;
    put("action", sandbox ? "Sandbox" : ai.action === "throttle" ? "Auto throttle" : "Observe only");
    put("pacing-label", sandbox ? "Projected pacing" : "Active pacing");
    put("cooldown-label", sandbox ? "Projected cooldowns" : "Active cooldowns");
    put("limit", number(ai.minuteLimit));
    put("queue", number(ai.queueDepth));
    put("active-pacing", number(ai.activePacing));
    put("active", number(ai.activeCooldowns));
    const changed = monitor.action !== ai.action || JSON.stringify(monitor.decisions) !== JSON.stringify(ai.decisions);
    monitor = ai;
    const keys = new Set((ai.decisions || []).map(decisionKey));
    for (const key of expandedDecisions) if (!keys.has(key)) expandedDecisions.delete(key);
    if (changed) ledger();
  }

  let repo, repoPage = 0, retryAt = 0;
  const checkButton = byID("repo-check");
  const findingsPerPage = 5;
  function findings() {
    const items = repo.findings || [];
    const start = repoPage * findingsPerPage;
    const end = Math.min(start + findingsPerPage, items.length);
    byID("repo-paging").hidden = items.length <= findingsPerPage;
    byID("repo-prev").disabled = !start;
    byID("repo-next").disabled = end >= items.length;
    put("repo-range", items.length ? (start + 1) + "–" + end + " of " + number(items.length) : "");
    if (!items.length) {
      const text = repo.state === "complete" && repo.filesChecked ?
        "No findings from the checks performed." : "No findings available for this check.";
      byID("repo-findings").replaceChildren(empty(text));
      return;
    }
    const body = table("repo-findings", ["Severity", "Rule and location", "Guidance"]);
    for (const item of items.slice(start, end)) {
      const tone = item.severity === "high" ? "alert" : item.severity === "medium" ? "warn" : "";
      const source = item.source === "sarif" ? "Source SARIF" : item.source === "server-sarif" ? "Server SARIF" : "Local";
      const label = element("div");
      label.append(element("strong", item.rule), element("small", (item.new ? "New · " : "") + source + " check"));
      if (item.file) label.append(element("code", item.file + (item.line ? ":" + item.line : "")));
      row(body, [element("span", item.severity, "badge " + tone), label, item.advice]);
    }
  }
  byID("repo-prev").onclick = () => { repoPage--; findings(); };
  byID("repo-next").onclick = () => { repoPage++; findings(); };

  const reviewCategories = {
    permissions: "File permissions", dependencies: "Dependencies", database: "Database",
    staging: "Staging", examples: "Examples", sarif: "Source analysis", server: "Server hardening"
  };
  const reviewStates = {
    pending: ["Pending", "", "Waiting for the repository check and review to finish."],
    clear: ["No findings", "", "This check found nothing to prioritize."],
    incomplete: ["Incomplete", "warn", "Review the local coverage before requesting another check."],
    paused: ["Paused", "warn", "Provider reviews are paused. Local checks continue."],
    busy: ["Busy", "", "Traffic reviews took priority over this repository review."],
    budget: ["Limit reached", "warn", "A repository or shared AI call limit prevented this review."],
    failed: ["Failed", "alert", "The model could not prioritize this check. Review the findings below."]
  };
  function repositoryReview(data) {
    const panel = byID("repo-ai");
    const review = data?.aiReview;
    panel.replaceChildren();
    panel.hidden = !review;
    panel.classList.remove("reviewed");
    if (!review) return;
    const heading = element("div", undefined, "heading");
    heading.append(element("h3", "AI review"));
    panel.append(heading);
    // A new check can start while the last local findings remain visible.
    const state = data.running ? "pending" : review.state;
    if (state !== "reviewed" || !Object.hasOwn(reviewCategories, review.category)) {
      const [title, tone, note] = Object.hasOwn(reviewStates, state) ? reviewStates[state] :
        ["Unavailable", "warn", "No priority is available for this check."];
      heading.append(element("span", title, "badge " + tone));
      panel.append(element("p", note));
      return;
    }
    panel.classList.add("reviewed");
    const details = [];
    if (Number.isInteger(review.confidence) && review.confidence >= 0 && review.confidence <= 100) {
      details.push("Model score " + number(review.confidence) + " / 100");
    }
    if (Number.isFinite(Date.parse(review.reviewedAt))) details.push("Reviewed " + stamp(review.reviewedAt));
    heading.append(element("span", "Suggested priority · " + reviewCategories[review.category], "priority"));
    if (details.length) heading.append(element("small", details.join(" · "), "details"));
    if (review.advice) panel.append(element("p", review.advice));
    panel.append(element("small", "The model selects a category from finding counts. Aegis supplies the guidance. Verify it against your deployment."));
  }

  function windowsUpdates(checks = [], unverified = false) {
    const panel = byID("repo-windows");
    const list = byID("repo-windows-list");
    panel.hidden = !checks.length;
    list.replaceChildren();
    const labels = {
      unknown: "Unverified", reported: "Reported", restart_required: "Restart pending",
      review: "Review report", pass_reported: "Pass reported", not_applicable_reported: "N/A reported"
    };
    const urgent = checks.filter(c => ["reported", "restart_required", "review"].includes(c.status)).length;
    const unknown = checks.filter(c => c.status === "unknown").length;
    const title = ["Windows, IIS and .NET updates"];
    if (urgent) title.push(urgent + (urgent === 1 ? " needs review" : " need review"));
    if (unknown) title.push(unknown + " unverified");
    put("repo-windows-title", checks.length ? title.join(" · ") : "");
    if (!checks.length || urgent || unverified) {
      panel.open = !!checks.length;
    }
    for (const c of checks) {
      const item = element("div");
      const tone = ["reported", "restart_required"].includes(c.status) ? "alert" : c.status === "review" ? "warn" : "";
      item.append(element("span", labels[c.status] || labels.unknown, "badge " + tone),
        element("strong", c.cve + " · " + c.component));
      if (c.hint) item.append(element("p", c.hint));
      item.append(element("p", c.advice));
      list.append(item);
    }
  }

  function clearRepository() {
    repo = undefined;
    repoPage = retryAt = 0;
    repositoryReview();
    windowsUpdates();
    checkButton.hidden = true;
    checkButton.disabled = true;
    byID("repo-state").className = "badge";
    byID("repo-paging").hidden = true;
    for (const id of ["repo-state", "repo-notice", "repo-summary", "repo-coverage",
      "repo-schedule", "repo-issues", "repo-findings", "repo-range"]) {
      byID(id).replaceChildren();
    }
  }
  function repoButton() {
    if (retryAt && retryAt <= Date.now()) {
      retryAt = 0;
      put("repo-notice", "");
    }
    checkButton.disabled = paused || !repo || repo.running || !!retryAt;
  }
  function repository(data) {
    if (!data) {
      clearRepository();
      badge("repo-state", "Off", "");
      put("repo-coverage", "Add dashboard.repository.path to the server configuration to enable local checks.");
      return;
    }
    const changed = !repo || data.checkedAt !== repo.checkedAt;
    const redraw = changed || data.state !== repo.state || data.nextCheck !== repo.nextCheck;
    // The AI result can arrive after the local scan, with the same checkedAt.
    if (redraw || data.running !== repo.running || JSON.stringify(data.aiReview) !== JSON.stringify(repo.aiReview)) {
      repositoryReview(data);
    }
    repo = data;
    checkButton.hidden = false;
    if (changed) {
      repoPage = 0;
      if (!retryAt) put("repo-notice", "");
    }
    repoButton();
    if (data.running) badge("repo-state", "Checking", "");
    else if (data.state === "complete") badge("repo-state", "Complete", "");
    else if (data.state === "partial") badge("repo-state", "Partial", "warn");
    else if (data.state === "pending") badge("repo-state", "Pending", "");
    else badge("repo-state", "Unavailable", "alert");
    if (!redraw) return;
    const times = [];
    if (data.checkedAt) times.push("Last local check " + stamp(data.checkedAt));
    if (data.reportAt) times.push("Source SARIF report " + stamp(data.reportAt));
    if (data.serverReportAt) times.push("Server SARIF report " + stamp(data.serverReportAt));
    if (data.nextCheck) times.push("Next check " + stamp(data.nextCheck));
    put("repo-schedule", times.join(" · "));
    const issues = (data.issues || []).map(issue => element("li", issue));
    if (data.total > (data.findings || []).length) {
      issues.push(element("li", "Details available for " + number(data.findings?.length) +
        " of " + number(data.total) + " findings."));
    }
    byID("repo-issues").replaceChildren(...issues);
    windowsUpdates(data.windowsUpdates, data.windowsUnverified);
    const results = data.state === "complete" || data.state === "partial";
    if (!results) {
      put("repo-coverage", data.state === "pending" ? "Waiting for the first check." :
        "Check the configured repository path and service permissions.");
      byID("repo-summary").replaceChildren();
      byID("repo-findings").replaceChildren();
      byID("repo-paging").hidden = true;
      return;
    }
    byID("repo-summary").replaceChildren(
      element("strong", number(data.total) + (data.total === 1 ? " finding" : " findings")),
      element("span", number(data.high) + " high", "badge alert"),
      element("span", number(data.medium) + " medium", "badge warn"),
      element("span", number(data.low) + " low", "badge"));
    if (data.changes) {
      const changes = data.changes;
      byID("repo-summary").append(element("small", number(changes.added) + " new · " +
        number(changes.removed) + " no longer reported since the previous complete check",
        "details"));
    }
    put("repo-coverage", number(data.entries) + " entries · " + number(data.filesChecked) +
      " files checked · " + number(data.skipped) + " skipped");
    findings();
  }

  const eventLabels = {
    ...decoySignals,
    sandbox_started: "Sandbox started", sandbox_stopped: "Enforcement restored",
    ...decoyLabels,
    decoy_challenge_accepted: "Decoy stage solved",
    decoy_challenge_rejected: "Decoy answer rejected",
    decoy_capacity: "Decoy capacity reached",
    agent_canary_directory: "Decoy directory requested",
    agent_canary: "Reserved decoy requested", agent_cooldown: "Agent session cooldown",
    agent_session_limited: "Session cooldown started", agent_table_full: "Session tracking at capacity",
    artex_assessment: "ARTEX assessment label", artex_enrich: "ARTEX enrichment label",
    artex_framework: "ARTEX family label", artex_header: "ARTEX header name",
    artex_canary_match: "ARTEX and decoy in one session",
    authentication_required: "Private access denied", protected_path: "Protected path requested",
    method_not_allowed: "Method not allowed", route_not_found: "Unlisted route requested",
    invalid_target: "Invalid request target", invalid_host: "Unexpected request host",
    probing_cooldown: "Probe cooldown applied", reconnaissance_like: "Repeated probing detected",
    client_rate: "Client rate limit", site_rate: "Site rate limit", capacity: "Site capacity limit",
    route_capacity: "Route capacity limit", route_group_capacity: "Shared route group capacity limit",
    route_client_rate: "Route client rate limit",
    route_sustained_rate: "Sustained route rate limit", route_aggregate_rate: "Shared route rate limit",
    route_group_client_rate: "Route group client rate limit", route_group_aggregate_rate: "Shared route group rate limit",
    route_group_cooldown: "Shared budget cooldown", mixed_violations: "Mixed input violations",
    contract_path: "Path contract mismatch", contract_query: "Query contract mismatch",
    contract_body: "Body contract mismatch", contract_media: "Media contract mismatch",
    upstream_failed: "Origin connection failed", upstream_timeout: "Origin response timed out",
    scraping_like: "Collection pattern detected", scraping_early: "Early collection signal",
    scraping_shared: "Possible shared network", scraping_blocked: "Collection cooldown applied",
    ai_paced: "AI pacing started", ai_throttled: "AI cooldown started", ai_observed: "AI recommendation observed",
    ai_ambiguous: "More evidence needed", ai_timeout: "AI review timed out",
    ai_watch: "AI watching activity", ai_unconfirmed: "AI recommendation not applied",
    ai_pacing: "Request arrived during AI pacing", ai_cooldown: "Request refused during AI cooldown",
    ai_auth: "AI provider rejected credentials", ai_quota: "AI provider quota reached",
    ai_unavailable: "AI provider unavailable", ai_invalid: "AI provider reply unusable",
    ai_expired: "AI review expired", ai_reassessment: "Activity reassessment requested",
    ai_boundary_review: "Private access advisory requested",
    refusal_anomaly: "Unusual refusal rate", request_anomaly: "Unusual request volume"
  };
  const eventTitle = code => eventLabels[code] || readable(code);
  const eventNotes = {
    decoys_enabled: "An operator applied the enabled decoy configuration on this instance.",
    decoys_disabled: "Interactive responses stopped. The directory stays reserved.",
    decoy_probe_limit: "Distinct denied or missing public paths triggered a short address cooldown.",
    decoy_probe_blocked: "A public request was limited during an active Guarded cooldown.",
    decoy_probe_table_full: "Aegis could not track another address. Check the client limit.",
    agent_canary_archive: "A client requested a synthetic archive page. Check whether a legitimate page links into the reserved directory.",
    agent_canary_notes: "A client requested synthetic notes. The request stayed inside Aegis.",
    agent_canary_export: "A client requested a synthetic export. Aegis did not read application records.",
    agent_canary_drip: "A client requested a simulated download. The stream contains generated text only.",
    agent_canary_verify: "A client requested the decoy challenge endpoint. These challenges never grant application access.",
    decoy_challenge_accepted: "A correct answer advances the decoy challenge by one stage. Session limits stay in force.",
    decoy_challenge_rejected: "An answer was incorrect or its challenge token was invalid or expired.",
    decoy_capacity: "The local decoy pool or its per-address limit was full. Check the decoy limits and request volume.",
    agent_canary_directory: "A reserved directory or one of its descendants returned a local 404. Check for legitimate links into this directory.",
    agent_canary: "A reserved path returned a local 404. Check for legitimate links and crawlers before attributing this request to an agent.",
    agent_session_limited: "Aegis temporarily limits public requests carrying this signed visitor cookie. Other visitors sharing the address keep their own access.",
    agent_cooldown: "A signed visitor returned during a local cooldown. This request does not extend the timer.",
    agent_table_full: "The triggering request stopped locally. Aegis could not retain another session cooldown.",
    artex_enrich: "A client used an ARTEX enrichment label. This is a self-reported product name. Confirm the activity independently.",
    artex_framework: "A product label matches an ARTEX family client. Check authorized work before changing policy.",
    artex_header: "A request contained a header name associated with ARTEX. Aegis records no header values in this event.",
    artex_canary_match: "A reserved path and a blocked ARTEX indicator occurred in the same signed session during one cooldown. Check for authorized activity. These signals cannot prove identity.",
    access_probing: "The application returned 401 or 403 on several distinct paths on one route. Check for expired sessions and shared addresses before tightening the limit.",
    artex_assessment: "The client identified itself as an ARTEX assessment. Anyone can send this label. Check your authorized testing schedule before changing the policy.",
    database_exposure: "Aegis blocked a public request to a database-backed HTTP route before it reached the site. Set access to private and require credentials for restricted data. Set allowPublicData to true only for data intended for public access.",
    sustained_pressure: "Requests repeatedly reached rate or capacity limits. Excess demand or a denial-of-service attempt could cause this pattern. Check site availability and origin load.",
    scraping_pause: "A short burst of distinct pages triggered a request to retry after two seconds. A reader restoring tabs can trigger the same check.",
    scraping_challenge: "A rapid sequence of new pages triggered a local reading check. Restoring several tabs can also trigger it.",
    scraping_challenge_invalid: "A reading check was incorrect, expired or invalid. No answer or page address is stored here.",
    scraping_verified: "A reader completed the local check for this burst. All other limits and access rules still apply.",
    scraping_resumed: "The reader retried a paused page or left a gap. All other access rules still apply.",
    authentication_required: "A private route required a valid, scoped credential. The request was refused before reaching the origin.",
    protected_path: "The request matched a protected path rule. Review repeated events and route counters before changing policy.",
    ai_access_review: "Repeated access denials prompted a review. Private routes still require valid credentials.",
    ai_api_review: "Aegis requested a review of HTTP activity on a configured API route.",
    ai_database_review: "Aegis requested a review of HTTP activity on a database-backed route. Database queries stay outside the review.",
    ai_pressure_review: "Rate or capacity refusals prompted a review. Ordinary demand can also reach these limits.",
    ai_ambiguous: decisionChecks.get("ambiguous"),
    ai_timeout: decisionChecks.get("timeout"),
    ai_paced: "The AI recommendation passed local checks. Aegis began pacing this activity; compliant requests can still pass.",
    ai_throttled: "A qualifying AI review and local evidence started a temporary cooldown. See AI decisions for the submitted evidence and expiry.",
    ai_observed: "A qualifying recommendation was recorded in observation mode without applying an AI restriction.",
    ai_watch: "Aegis continued monitoring without adding a restriction. See AI decisions for the assessment and local checks.",
    ai_unconfirmed: "The recommendation did not pass all local enforcement checks. Inspect the AI decision to see why.",
    ai_auth: "Verify the configured provider credential and account. Local protection continues while AI reviews are unavailable.",
    ai_quota: "Review the provider quota and dashboard call budgets. Local protection continues.",
    upstream_failed: "Aegis could not complete the origin connection. Review application availability and upstream connectivity.",
    upstream_timeout: "The origin did not complete the response within the configured deadline. Review origin latency and capacity."
  };
  const sourceNames = {local: "Local rules", ai: "AI monitor"};
  const actionNames = {blocked: "Blocked", observed: "Observed", signal: "Signal"};
  let eventState = {entries: [], capacity: 256, total: 0}, eventPage = 0, eventNow = 0, siteOrigin = "";
  const eventsPerPage = 12, expandedEvents = new Set();
  function logFilters() {
    return {
      search: byID("log-search").value.trim(), severity: byID("log-severity").value,
      source: byID("log-source").value, action: byID("log-action").value, window: byID("log-window").value
    };
  }
  function filteredEvents() {
    const f = logFilters(), query = f.search.toLocaleLowerCase();
    const cutoff = f.window === "all" ? -Infinity : eventNow - Number(f.window) * 60000;
    return eventState.entries.filter(e => {
      const text = [e.code, eventTitle(e.code), e.route, e.source, sourceNames[e.source], e.action,
        actionNames[e.action], e.severity].join(" ").toLocaleLowerCase();
      return (f.severity === "all" || f.severity === e.severity) &&
        (f.source === "all" || f.source === e.source) &&
        (f.action === "all" || f.action === e.action) &&
        Date.parse(e.at) >= cutoff && (!query || text.includes(query));
    });
  }
  function eventLog() {
    const entries = filteredEvents();
    eventPage = Math.min(eventPage, Math.max(0, Math.ceil(entries.length / eventsPerPage) - 1));
    const start = eventPage * eventsPerPage, end = Math.min(start + eventsPerPage, entries.length);
    put("log-count", number(eventState.entries.length));
    put("log-summary", number(entries.length) + " matching · " + number(eventState.entries.length) +
      " retained of " + number(eventState.total) + " recorded · Latest " + number(eventState.capacity) + " events kept in memory");
    put("log-range", entries.length ? (start + 1) + "–" + end + " of " + number(entries.length) : "0 results");
    byID("log-paging").hidden = entries.length <= eventsPerPage;
    byID("log-prev").disabled = !eventPage;
    byID("log-next").disabled = end >= entries.length;
    byID("log-export").disabled = !entries.length;
    if (!entries.length) {
      byID("log-entries").replaceChildren(empty(eventState.entries.length ?
        "No protection events match these filters. Clear filters to widen the view." :
        "No protection events recorded since startup. Traffic totals include forwarded requests; this log records protection activity."));
      return;
    }
    const body = table("log-entries", ["Time", "Severity", "Source", "Action", "Event", "Route", "Evidence"]);
    for (const e of entries.slice(start, end)) {
      const title = element("div");
      title.append(element("strong", eventTitle(e.code)), element("code", e.code, "event-code"));
      const open = expandedEvents.has(e.id);
      const button = element("button", open ? "Hide" : "Details");
      button.setAttribute("aria-expanded", String(open));
      const time = element("time", stamp(e.at));
      time.dateTime = e.at;
      row(body, [time, element("span", e.severity, "badge severity-" + e.severity),
        sourceNames[e.source] || "Unknown", element("span", actionNames[e.action] || e.action, "badge " +
          (e.action === "blocked" ? "alert" : e.action === "observed" ? "warn" : "")), title, e.route || "Site-wide", button]);
      const detail = body.insertRow();
      detail.hidden = !open;
      const cell = detail.insertCell();
      cell.className = "detail";
      cell.colSpan = 7;
      cell.append(element("p", eventNotes[e.code] || (e.action === "blocked" ?
        "Aegis refused a request under this rule. Inspect the route counters and nearby events for context." :
        e.action === "observed" ? "A policy match was observed. This event did not itself block the request." :
        "Aegis recorded a detection or monitor signal. A signal alone does not establish malicious intent.")));
      cell.append(element("p", "Event #" + e.id + " · " + e.code + " · " + (e.route ? "Route " + e.route : "Site-wide") +
        ". Request paths, IP addresses, headers and bodies are omitted."));
      if (e.source === "ai") {
        const link = element("a", "Inspect AI decisions");
        link.href = "#reviews";
        cell.append(link);
      }
      button.onclick = () => {
        detail.hidden = !detail.hidden;
        button.setAttribute("aria-expanded", String(!detail.hidden));
        button.textContent = detail.hidden ? "Details" : "Hide";
        if (detail.hidden) expandedEvents.delete(e.id);
        else expandedEvents.add(e.id);
      };
    }
  }
  function resetLogFilters() {
    byID("log-search").value = "";
    for (const id of ["log-severity", "log-source", "log-action", "log-window"]) byID(id).value = "all";
    eventPage = 0;
  }
  for (const id of ["log-severity", "log-source", "log-action", "log-window"]) {
    byID(id).onchange = () => { eventPage = 0; eventLog(); };
  }
  byID("log-search").oninput = () => { eventPage = 0; eventLog(); };
  byID("log-clear").onclick = () => { resetLogFilters(); eventLog(); };
  byID("log-prev").onclick = () => { eventPage--; eventLog(); };
  byID("log-next").onclick = () => { eventPage++; eventLog(); };
  byID("log-export").onclick = () => {
    const entries = filteredEvents();
    if (!entries.length) return;
    const data = {exportedAt: new Date().toISOString(), site: siteOrigin, filters: logFilters(),
      retention: {capacity: eventState.capacity, total: eventState.total, retained: eventState.entries.length}, events: entries};
    downloadJSON("aegis-protection-events.json", data);
  };
  function downloadJSON(name, data) {
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], {type: "application/json"}));
    const link = element("a");
    link.href = url;
    link.download = name;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  function protectionEvents(data, now) {
    const next = data || {entries: [], capacity: 256, total: 0};
    const changed = JSON.stringify(eventState) !== JSON.stringify(next);
    eventState = next;
    eventNow = Date.parse(now);
    const retained = new Set(eventState.entries.map(e => e.id));
    for (const id of expandedEvents) if (!retained.has(id)) expandedEvents.delete(id);
    if (changed || byID("log-window").value !== "all" || !byID("log-entries").hasChildNodes()) eventLog();
  }

  function warnings(data) {
    const items = [], ai = data.ai || {}, r = data.repository, m = data.metrics;
    const add = (severity, title, note, target, action, filters) => items.push({severity, title, note, target, action, filters});
    if (data.sandbox?.saveFailed) add("medium", "Sandbox history could not be saved",
      "The dashboard is still collecting counts in memory. Check the configured history file.", "sandbox", "Review history");
    if (data.sandbox?.active) add("high", "Sandbox mode is active",
      "Aegis is forwarding public policy matches until " + stamp(data.sandbox.until) + " local time. Review projected blocks or restore enforcement now.", "sandbox", "Review sandbox");
    else if (data.mode !== "enforce") add("high", "Policy is in observation mode",
      "Policy matches are recorded instead of blocked. Authentication and hard capacity checks still apply. Review the intended operating mode.", "rules", "Review local protections");
    if (r?.high) add("high", number(r.high) + " high-severity repository " + (r.high === 1 ? "finding" : "findings"),
      (r.changes?.newHigh ? number(r.changes.newHigh) + " new since the previous complete check. " : "") +
      "Review the latest source and server checks and confirm each finding against the deployment.", "repository", "Investigate findings");
    const defense = data.defense;
    if (r?.windowsUnverified) {
      add("medium", "Windows update status unverified",
        "The checkout or server report suggests Windows components. Confirm the deployed platform and refresh the host inventory.",
        "repository", "Review Windows updates");
    }
    const localEvents = (data.protectionEvents?.entries || []).filter(e =>
      e.action === "signal" && Date.parse(e.at) >= Date.parse(data.now) - 15 * 60000);
    const decoys = localEvents.filter(e => e.code === "agent_canary" || e.code.startsWith("agent_canary_")).length;
    const artex = localEvents.filter(e => ["artex_assessment", "artex_enrich", "artex_framework", "artex_header"].includes(e.code)).length;
    if (localEvents.some(e => e.code === "artex_canary_match")) add("high", "ARTEX and decoy in one session",
      eventNotes.artex_canary_match, "protection-log", "Inspect session matches", {search: "artex_canary_match", window: "15", source: "local"});
    if (decoys) add("high", "Reserved decoy activity",
      number(decoys) + (decoys === 1 ? " decoy hit" : " decoy hits") + " in the retained 15-minute window. Check for unexpected automation or accidental links.",
      "protection-log", "Inspect decoy hits", {search: "agent_canary", window: "15", source: "local"});
    if (artex) add("medium", "Self-reported ARTEX activity",
      number(artex) + (artex === 1 ? " signal" : " signals") + " in the retained 15-minute window. Review authorized assessments before changing policy.",
      "protection-log", "Review ARTEX signals", {search: "artex", window: "15", source: "local"});
    if (Number.isSafeInteger(defense?.databaseExposures) && defense.databaseExposures > 0)
      add("high", "Public access blocked on a database-backed route", eventNotes.database_exposure,
        "protection-log", "Review blocked requests", {search: "database_exposure", window: "15"});
    if (Number.isSafeInteger(defense?.accessDenials) && defense.accessDenials >= 5)
      add("medium", "Repeated private access denials",
        number(defense.accessDenials) + " denials recorded in the last 5 minutes. Check sign-in issues and approved integrations. These requests may come from different visitors.",
        "protection-log", "Review access denials", {search: "authentication_required", window: "15"});
    if (defense?.sustainedPressure === true) {
      add("medium", "Sustained traffic pressure", eventNotes.sustained_pressure,
        "protection-log", "Inspect traffic pressure", {source: "local", window: "15"});
    } else if (Number.isSafeInteger(defense?.pressure) && defense.pressure >= 5)
      add("medium", "Rate or capacity limits reached",
        number(defense.pressure) + " refusals recorded in the last 5 minutes. Compare demand with site capacity and rate settings. Legitimate traffic can reach these limits.",
        "protection-log", "Review refusals", {action: "blocked", window: "15", source: "local"});
    if (r?.medium) add("medium", number(r.medium) + " medium-severity repository " + (r.medium === 1 ? "finding" : "findings"),
      "Prioritize the reported configuration and dependency findings alongside the high-severity items.", "repository", "Review findings");
    if (r && ["partial", "unavailable"].includes(r.state)) add("medium", "Repository check coverage is incomplete",
      "Some checks could not finish. Inspect skipped entries, reported issues and service access before relying on these results.", "repository", "Review check coverage");
    if (ai.action !== "off" && errors.includes(ai.health)) add(ai.health === "auth" ? "high" : "medium",
      eventTitle("ai_" + ai.health), "AI reviews are affected. Local protection remains active. Inspect provider health and the decision log.", "reviews", "Inspect AI monitor");
    if (ai.action !== "off" && ai.dailyLimit && ai.callsToday >= ai.dailyLimit) add("medium", "Daily AI call budget reached",
      "New reviews are limited until the UTC daily budget resets. Local protections continue to operate.", "reviews", "Review AI usage");
    if (m.upstreamFailures) add("medium", "Origin failures recorded",
      number(m.upstreamFailures) + " upstream failures since startup. Check application health and correlate with recent protection events.", "protection-log", "Inspect protection log");
    const recentSignals = localEvents.filter(e =>
      ["reconnaissance_like", "access_probing", "mixed_violations"].includes(e.code));
    if (recentSignals.length) add("medium", "Recent probing or input violations",
      number(recentSignals.length) + " detection signals in the retained 15-minute window. Correlate the rule evidence with nearby events and traffic before changing policy.",
      "protection-log", "Investigate detection signals", {action: "signal", window: "15", source: "local"});
    const saturated = Object.entries(m.signals || {}).filter(([code, n]) => n > 0 && (code.endsWith("_full") || code.endsWith("table_full")));
    if (saturated.length) add("medium", "Protection tracking reached capacity",
      "Some detection history or review queues reached their bounds since startup. Inspect signals and traffic load; existing protections remain in force.", "rules", "Review capacity signals");
    items.sort((a, b) => ["high", "medium", "low", "info"].indexOf(a.severity) - ["high", "medium", "low", "info"].indexOf(b.severity));
    put("warnings-count", number(items.length));
    const cards = items.map(item => {
      const card = element("article", undefined, "warning-card severity-" + item.severity);
      const heading = element("div", undefined, "warning-heading");
      heading.append(element("h3", item.title), element("span", item.severity, "badge severity-" + item.severity));
      const link = element("a", item.action, "warning-link");
      link.href = "#" + item.target;
      if (item.filters) link.onclick = () => {
        resetLogFilters();
        for (const [key, value] of Object.entries(item.filters)) byID("log-" + key).value = value;
        eventLog();
      };
      card.append(heading, element("p", item.note), link);
      return card;
    });
    byID("warnings-list").replaceChildren(...(cards.length ? cards : [empty("No current warnings from the available checks. Traffic and protection events remain available below.")]));
  }
  function operations(data) {
    siteOrigin = data.site?.origin || "";
    put("site-origin", siteOrigin || "Protected site");
    put("posture-label", modeName(data.mode));
    byID("posture-label").classList.toggle("warning", data.mode !== "enforce");
    put("restrictions-heading", data.sandbox?.active ? "Projected restrictions" : "Active restrictions");
    put("active-restrictions", number((data.ai?.activeCooldowns || 0) + (data.ai?.activePacing || 0)));
    const latest = samples.at(-1);
    put("request-rate", latest ? new Intl.NumberFormat(undefined, {maximumFractionDigits: 1}).format(latest.requests / 5) + " /s" : "—");
    const percent = data.metrics.requests ? total(data.metrics.rejected) * 100 / data.metrics.requests : 0;
    put("block-rate", new Intl.NumberFormat(undefined, {maximumFractionDigits: 1}).format(percent) + "%");
    warnings(data);
    protectionEvents(data.protectionEvents, data.now);
  }

  const siteRisk = new Map([
    ["unchecked", ["Unchecked", ""]], ["incomplete", ["Incomplete", "warn"]],
    ["findings", ["Findings to review", "warn"]], ["high_risk", ["High risk", "alert"]],
    ["no_findings", ["No findings", "good"]]
  ]);
  const trafficRisk = new Map([
    ["quiet", ["Quiet", ""]], ["access_attempts", ["Access attempts", "warn"]],
    ["pressure", ["Traffic pressure", "warn"]],
    ["sustained_pressure", ["Sustained pressure", "warn"]],
    ["suspicious", ["Suspicious activity", "warn"]], ["likely_attack", ["Likely attack", "alert"]]
  ]);
  function securityAssessment(data) {
    const available = !!data && typeof data === "object" && !Array.isArray(data);
    byID("security-assessment").hidden = !available;
    byID("assessment-note").hidden = data?.truncated !== true;
    if (!available) {
      for (const id of ["assessment-posture", "assessment-findings", "assessment-window", "assessment-traffic",
        "assessment-access", "assessment-database", "assessment-pressure", "assessment-response"]) put(id, "");
      return;
    }
    const count = (n, singular, plural = singular + "s") =>
      (Number.isSafeInteger(n) && n >= 0 ? number(n) : "—") + " " + (n === 1 ? singular : plural);
    const coverage = data.coverage === "complete" ? "Supported checks complete" :
      data.coverage === "partial" ? "Partial coverage" : "";
    badge("assessment-posture", ...(siteRisk.get(data.posture) || ["Unknown", ""]));
    put("assessment-findings", coverage ?
      [coverage, count(data.findings, "finding"), count(data.high, "high severity", "high severity")].join(" · ") :
      data.coverage === "unchecked" ? "No site checks have run." : "Check coverage unavailable.");
    put("assessment-window", data.windowSeconds === 300 ? "Access and load · Last 5 minutes" : "Access and load");
    badge("assessment-traffic", ...(trafficRisk.get(data.traffic) || ["Unknown", ""]));
    put("assessment-access", count(data.accessDenials, "access denial") + " · " + count(data.protectedRequests, "protected request"));
    put("assessment-database", count(data.databaseExposures, "public data request blocked", "public data requests blocked"));
    put("assessment-pressure", count(data.pressure, "rate or capacity refusal") +
      (data.sustainedPressure === true ? " · Sustained load" : ""));
    put("assessment-response", count(data.aiAlerts, "AI alert") + " · " + count(data.mitigations, "mitigation"));
  }

  const verdicts = {confirmed: "Confirmed", false_positive: "False positive", unreviewed: "Unreviewed"};
  const reviewButtons = {
    confirmed: byID("incident-confirm"), false_positive: byID("incident-false-positive"), unreviewed: byID("incident-reset")
  };
  const percent = rate => (100 * rate).toFixed(1) + "%";
  const minute = start => stamp(start * 1000);
  const outdatedReviews = new Map();
  let reports = [], selected, baselines, reviewReady = false, savingReview = false;
  function incidentNotice(message, error = false) {
    put("incident-notice", message);
    byID("incident-notice").classList.toggle("warning", error);
  }
  function reviewControls(ready = reviewReady) {
    reviewReady = ready;
    for (const [verdict, button] of Object.entries(reviewButtons)) {
      button.disabled = !ready || paused || savingReview || !selected ||
        !Number.isSafeInteger(selected.revision) || selected.revision < 1 ||
        outdatedReviews.get(selected.id) === selected.revision || selected.review === verdict;
    }
    byID("incident-export").disabled = !selected || savingReview;
  }
  function trafficBaselines(rows) {
    if (!rows.length) {
      byID("intel-baselines").replaceChildren(empty("Waiting for the first complete minute of traffic."));
      return;
    }
    const labels = ["Route", "Samples", "Average / min", "Refusal rate", "Last minute", "Requests", "Refusals", "Alerts"];
    const body = table("intel-baselines", labels);
    for (const b of rows) {
      const last = b.last?.start ? b.last : null;
      const tr = row(body, [b.route || b.scope || "Site", b.samples < 5 ? number(b.samples) + " · learning" : number(b.samples),
        b.samples ? b.requestsPerMinute.toFixed(1) : "—", b.samples ? percent(b.refusalRate) : "—",
        last ? minute(last.start) : "—", last ? number(last.requests) : "—", last ? number(last.refusals) : "—",
        b.deviations ? element("span", number(b.deviations), "badge warn") : "0"]);
      labels.forEach((label, i) => { tr.cells[i].dataset.label = label; });
    }
  }
  function incidentList() {
    const list = byID("incident-list");
    if (!reports.length) {
      list.replaceChildren(empty("No incidents recorded."));
      return;
    }
    const focused = list.contains(document.activeElement) && document.activeElement.dataset.id;
    const buttons = reports.map(r => {
      const button = element("button");
      button.dataset.id = r.id;
      button.setAttribute("aria-controls", "incident-detail");
      button.setAttribute("aria-pressed", String(r === selected));
      button.title = r.id;
      const title = element("span", undefined, "heading");
      title.append(element("span", r.priority, "badge severity-" + r.priority), element("small", verdicts[r.review]));
      button.append(title, element("strong", eventTitle(r.trigger)), element("small", r.scope + " · " + stamp(r.last)));
      button.onclick = () => selectIncident(r);
      return button;
    });
    list.replaceChildren(...buttons);
    if (focused) buttons.find(button => button.dataset.id === focused)?.focus({preventScroll: true});
  }
  function selectIncident(report) {
    if (savingReview || selected === report) return;
    selected = report;
    incidentNotice("");
    for (const button of byID("incident-list").children) {
      button.setAttribute("aria-pressed", String(button.dataset.id === report.id));
    }
    incidentDetail();
    reviewControls();
  }
  function incidentDetail() {
    const r = selected;
    byID("incident-detail").hidden = !r;
    if (!r) {
      for (const id of ["priority", "title", "id", "span", "summary", "anomaly", "step", "advice", "timeline",
        "omitted", "related", "review", "history"]) byID("incident-" + id).replaceChildren();
      return;
    }
    badge("incident-priority", r.priority + " priority", "severity-" + r.priority);
    put("incident-title", eventTitle(r.trigger));
    put("incident-id", r.id);
    put("incident-span", stamp(r.first) + " – " + stamp(r.last) + " · " + readable(r.status) +
      " · " + readable(r.reason) + " · revision " + number(r.revision));
    put("incident-summary", r.summary);
    const a = r.anomaly;
    put("incident-anomaly", a ? "At " + minute(a.actual.start) + " · " + number(a.actual.requests) +
      " requests and " + number(a.actual.refusals) + " refusals. Expected " + a.expectedRequests.toFixed(1) +
      " requests per minute and " + percent(a.expectedRefusalRate) + " refusals across " + number(a.samples) + " samples." : "");
    put("incident-step", r.nextStep);
    const job = r.investigation, advice = job?.advice;
    put("incident-advice", advice ? "AI advice · " + readable(advice.disposition) + " · " + advice.priority +
      " priority · " + readable(advice.nextStep) + " · " + number(advice.confidence) + "% confidence from the model" :
      job ? "AI review · " + readable(job.state) : "");
    byID("incident-timeline").replaceChildren(...(r.traces || []).map(trace => {
      const item = element("li");
      item.append(element("strong", eventTitle(trace.code) + " × " + number(trace.count)),
        element("p", [trace.instance || "Traffic aggregate", trace.route, readable(trace.action)].filter(Boolean).join(" · ")),
        element("time", stamp(trace.first) + (trace.first === trace.last ? "" : " – " + stamp(trace.last))));
      return item;
    }));
    put("incident-omitted", r.omitted ? number(r.omitted) + " additional events omitted from the timeline." : "");
    const related = byID("incident-related");
    related.replaceChildren();
    for (const id of r.related || []) {
      const other = reports.find(report => report.id === id);
      if (!other) {
        related.append(element("code", id + " · no longer retained"));
        continue;
      }
      const button = element("button", id);
      button.onclick = () => {
        selectIncident(other);
        byID("incident-detail").scrollIntoView({block: "start"});
      };
      related.append(button);
    }
    if (!related.hasChildNodes()) related.append(element("small", "None recorded"));
    put("incident-review", verdicts[r.review]);
    byID("incident-history").replaceChildren(...(r.feedback || []).map(entry =>
      element("p", stamp(entry.at) + " · " + verdicts[entry.verdict] + " · " + entry.instance)));
  }
  function intelligence(data) {
    byID("intelligence-nav").hidden = byID("intelligence").hidden = !data;
    if (!data) {
      reports = [];
      outdatedReviews.clear();
      baselines = selected = undefined;
      savingReview = false;
      reviewControls(false);
      incidentDetail();
      incidentNotice("");
      for (const id of ["intel-health", "intel-instance", "intel-sync", "intel-instances", "intel-drift",
        "intel-sharing", "intel-losses", "intel-policy", "intel-baselines", "incident-list", "incident-count"]) put(id, "");
      return;
    }
    badge("intel-health", "Sync · " + data.health, data.health === "ready" ? "good" : "warn");
    put("intel-instance", data.instance);
    put("intel-sync", data.lastSync ? "Last sync · " + stamp(data.lastSync) : "Awaiting first sync");
    put("intel-drift", data.policyDrift ? "Policy drift detected" : "No policy drift detected");
    byID("intel-drift").classList.toggle("warning", data.policyDrift);
    put("intel-instances", "Active instances · " + ((data.activeInstances || []).join(", ") || "none"));
    put("intel-sharing", data.sharedChallenges ? "Shared challenges" : "Local challenges");
    put("intel-losses", number(data.dropped) + " dropped · " + number(data.lateRequests) + " late requests · " +
      number(data.evicted) + " evicted");
    put("intel-policy", "Policy · " + data.policy);
    const rows = data.baselines || [];
    if (JSON.stringify(baselines) !== JSON.stringify(rows)) trafficBaselines(rows);
    baselines = rows;
    const next = data.incidents || [];
    if (!byID("incident-list").hasChildNodes() || JSON.stringify(reports) !== JSON.stringify(next)) {
      const previous = selected;
      // Never silently redirect a review to a different case after eviction.
      selected = previous ? next.find(r => r.id === previous.id) : reports.length ? undefined : next[0];
      reports = next;
      for (const [id, revision] of outdatedReviews) {
        if (!reports.some(r => r.id === id && r.revision === revision)) outdatedReviews.delete(id);
      }
      if (!previous && selected) incidentNotice("");
      if (previous && !selected) incidentNotice("This incident is no longer retained. Select another incident.", true);
      put("incident-count", number(reports.length) + " retained");
      incidentList();
      incidentDetail();
    }
    reviewControls(data.health === "ready");
  }
  byID("incident-export").onclick = () => {
    if (!selected || !csrfToken || Date.now() >= sessionDeadline) return;
    // Whitelist report fields at every depth. Exclude leases, credentials,
    // connection state and any future server-only metadata by default.
    const fields = ["id", "revision", "policy", "scope", "trigger", "first", "last", "routes", "instances", "evidence",
      "events", "durationSeconds", "accessDenials", "policyViolations", "pressure", "collection", "mitigations",
      "recoveries", "highFindings", "priorConfirmed", "priorFalsePositives", "baselineAlerts", "traces", "instance",
      "route", "code", "action", "count", "omitted", "related", "review", "feedback", "at", "verdict", "investigation",
      "state", "started", "input", "advice", "disposition", "priority", "nextStep", "confidence", "anomaly", "actual",
      "start", "requests", "refusals", "expectedRequests", "expectedRefusalRate", "samples", "reason", "status", "summary"];
    const report = JSON.parse(JSON.stringify(selected, fields));
    report.codes = Object.fromEntries(Object.entries(selected.codes || {}).filter(([code, count]) =>
      /^[a-z][a-z0-9_]{0,63}$/.test(code) && Number.isSafeInteger(count)));
    downloadJSON("aegis-incident.json", report);
  };

  const challengeButton = byID("challenge-toggle");
  const localChallengeHelp = byID("challenge-help").textContent;
  let challengesEnabled, sharedChallenges;
  function challengeNotice(message, error = false) {
    put("challenge-notice", message);
    byID("challenge-notice").classList.toggle("warning", error);
  }
  function protection(policy, intel) {
    const available = policy?.level === "strong" && policy.challengeAvailable === true &&
      typeof policy.challengesEnabled === "boolean";
    challengesEnabled = available ? policy.challengesEnabled : undefined;
    sharedChallenges = available && intel?.sharedChallenges === true;
    const blocked = sharedChallenges && (intel.policyDrift || intel.health !== "ready");
    put("challenge-help", !sharedChallenges ? localChallengeHelp : blocked ?
      "Shared changes are unavailable until all active instances have matching policies and sync is ready." :
      "Ask readers to confirm rapid page visits without signing in. Changes persist and sync across instances using the same policy.");
    byID("challenge-panel").hidden = !available;
    challengeButton.disabled = !available || paused || blocked;
    challengeButton.setAttribute("aria-checked", String(challengesEnabled === true));
    put("challenge-state", available ? (challengesEnabled ? "On" : "Off") : "");
    if (!available) challengeNotice("");
  }

  const decoyNames = {
    agent_canary_archive: "Archive", agent_canary_notes: "Notes", agent_canary_export: "Export",
    agent_canary_drip: "Download", agent_canary_verify: "Verification", agent_canary: "Passive path",
    agent_canary_directory: "Other paths"
  };
  const clientNames = {artex: "ARTEX", norma: "Norma", other_ai: "Other AI", unlabelled: "Unlabelled"};
  const adviceNotes = {
    baseline: "Start with a baseline and review the first visits.",
    activity: "Recent decoy visits informed this recommendation.",
    probing: "Aegis has seen repeated probing on this instance.",
    capacity: "Some decoy requests reached capacity."
  };
  const decoyForm = byID("decoy-controls"), decoyEnable = byID("decoy-enable");
  const decoyPrefix = byID("decoy-prefix"), decoyLevel = byID("decoy-level"), decoyIntensity = byID("decoy-intensity");
  let decoyState;
  function decoyNotice(message, error = false) {
    put("decoy-notice", message);
    byID("decoy-notice").classList.toggle("warning", error);
  }
  function decoyDraft() {
    return {revision: decoyState.settings.revision, enabled: decoyEnable.checked,
      prefix: decoyPrefix.value.trim(), level: decoyLevel.value, intensity: decoyIntensity.value};
  }
  function decoyPreview() {
    if (!decoyState) return;
    const level = decoyLevel.value, monitor = level === "monitor";
    byID("decoy-custom").hidden = !decoyState.customAvailable || level !== "interactive";
    if (byID("decoy-custom").hidden && decoyIntensity.value === "custom") decoyIntensity.value = "medium";
    decoyIntensity.disabled = monitor;
    const draft = decoyDraft(), s = decoyState.settings;
    const changed = Object.keys(draft).some(k => draft[k] !== s[k]);
    byID("decoy-apply").disabled = !changed || !draft.prefix || (!draft.enabled && !s.prefix);
    let note = monitor ? "Record visits and return a local 404. Intensity applies to interactive and guarded levels." :
      "Serve synthetic pages and challenges. Higher intensity adds work and longer delays within server limits.";
    if (level === "guarded") {
      const {distinct, pause, session} = decoyState.limits[draft.intensity];
      note = "Interactive plus a " + session + "s session cooldown. After " + distinct +
        " distinct missing or denied public paths in 60s, all visitors sharing that IP can be limited for " + pause + "s.";
    } else {
      if (decoyState.cooldownSeconds) note += " The server’s " + decoyState.cooldownSeconds + "s session cooldown stays in effect.";
      if (!decoyState.canGuard) note += " Guarded requires HTTPS and enforcement.";
    }
    if (!draft.enabled && s.enabled) note = "Applying will switch off the decoy responses. The directory will keep returning local 404s.";
    put("decoy-impact", note);
    byID("decoy-impact").classList.toggle("warning", level === "guarded" && draft.enabled);
  }
  decoyForm.oninput = () => { decoyNotice(""); decoyPreview(); };
  function decoyReport() {
    if (!decoyState) return;
    const report = decoyState.analytics;
    const filter = byID("decoy-filter").value;
    const group = report[filter];
    const values = [["Decoy requests", number(group.hits)], ["Solved / answers", number(group.solved) + " / " + number(group.attempts)],
      ["Highest stage", group.maxStage ? number(group.maxStage) : "—"], ["Capacity limits", number(group.limited)]];
    byID("decoy-numbers").replaceChildren(...values.map(([title, value]) => {
      const pair = element("div");
      pair.append(element("dt", title), element("dd", value));
      return pair;
    }));
    const bars = [];
    for (const [key, label] of Object.entries(decoyNames)) {
      const count = group.endpoints?.[key] || 0;
      if (!count && !decoyLabels[key]) continue;
      const line = element("div"), bar = element("progress");
      bar.max = Math.max(1, group.hits);
      bar.value = count;
      bar.setAttribute("aria-label", label + " share of visits");
      line.append(element("span", label), bar, element("strong", number(count)));
      bars.push(line);
    }
    byID("decoy-chart").replaceChildren(...bars);
    put("decoy-agents", number(report.artex) + " ARTEX · " + number(report.norma) + " Norma" +
      (report.otherAI ? " · " + number(report.otherAI) + " other AI" : "") +
      (filter === "all" ? " · " + number(report.all.hits - report.agents.hits) + " unlabelled" : ""));
    const entries = (report.recent || []).filter(e => filter === "all" || e.family !== "unlabelled").slice(0, 8);
    if (!entries.length) {
      byID("decoy-recent").replaceChildren(empty(group.hits ? "No matches in the latest 48 visits." : "No matching visits in the last 15 minutes."));
      return;
    }
    const body = table("decoy-recent", ["Time", "Client signal", "Method", "Endpoint", "Outcome", "Stage", "HTTP"]);
    for (const e of entries) {
      const tone = e.outcome === "solved" ? "good" : ["rejected", "limited", "refused"].includes(e.outcome) ? "warn" : "";
      row(body, [clock(e.at), clientNames[e.family], e.method, decoyNames[e.endpoint],
        element("span", e.outcome, "badge " + tone), e.stage || "—", e.status]);
    }
  }
  byID("decoy-filter").onchange = decoyReport;
  function renderDecoys(data) {
    const state = data.decoys;
    byID("decoys").hidden = byID("decoy-nav").hidden = !state || !state.managed;
    if (!state?.managed) return;
    const s = state.settings, previous = decoyState?.settings;
    decoyState = state;
    if (!previous || previous.revision !== s.revision) {
      decoyEnable.checked = s.enabled;
      decoyPrefix.value = s.prefix;
      decoyLevel.value = s.level;
      decoyIntensity.value = s.intensity;
      if (previous) decoyNotice("Settings changed in another session. The current values are shown.", true);
    }
    badge("decoy-state", s.enabled ? "On · " + s.level + (s.level === "monitor" ? "" : " · " + s.intensity) : "Off", s.enabled ? "good" : "");
    decoyForm.disabled = paused;
    decoyPrefix.readOnly = Boolean(s.prefix);
    byID("decoy-guarded").disabled = !state.canGuard;
    put("decoy-directory", s.prefix ? "This directory stays reserved when switched off." :
      "Choose an unused directory. Aegis will intercept every path under it, even after you switch decoys off.");
    put("decoy-storage", state.persistent ? "Settings are saved on this instance." :
      "Changes expire on restart. Configure dashboard.decoyFile to keep them.");
    const connected = data.providerSettings?.connected;
    byID("decoy-suggest").disabled = !connected && !data.providerSettings?.managed;
    put("decoy-suggest", connected || !data.providerSettings?.managed ? "Ask AI for settings" : "Connect AI provider");
    put("decoy-provider", connected ? "AI uses one shared provider call with aggregate counts. Review the draft before applying." :
      "Connect an AI provider in the dashboard for setup advice.");
    put("decoy-fallback", number(data.metrics.signals?.decoy_probe_blocked) +
      " public requests limited by Guarded since startup. This check works without a decoy visit.");
    decoyPreview();
    decoyReport();
  }
  function clearDecoys() {
    decoyState = undefined;
    decoyForm.disabled = true;
    decoyEnable.checked = false;
    decoyPrefix.value = "";
    decoyLevel.value = "interactive";
    decoyIntensity.value = "medium";
    byID("decoy-filter").value = "all";
    for (const id of ["state", "numbers", "chart", "agents", "fallback", "recent", "notice", "directory", "impact", "storage", "provider"]) put("decoy-" + id, "");
  }
  async function updateDecoys(suggest) {
    if (!csrfToken || paused || !decoyState || decoyForm.disabled) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    const draft = decoyDraft();
    stop();
    const controller = new AbortController();
    pending = controller;
    challengeButton.disabled = checkButton.disabled = byID("pause").disabled = true;
    reviewControls(false);
    decoyNotice(suggest ? "Requesting a recommendation…" : "Saving changes…");
    const timeout = setTimeout(() => controller.abort(), suggest ? 20000 : 7000);
    try {
      const headers = {"X-Aegis-CSRF-Token": csrfToken};
      if (!suggest) headers["Content-Type"] = "application/json";
      const response = await fetch(suggest ? "/api/decoys/suggest" : "/api/decoys", {
        ...requestOptions, method: "POST", headers, signal: controller.signal, body: suggest ? undefined : JSON.stringify(draft)
      });
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) return signout("Your session was rejected. Sign in again.");
      if (!response.ok) {
        const error = await response.json();
        if (pending === controller) decoyNotice(error.error || "Check your settings and try again.", true);
      } else if (suggest) {
        const advice = await response.json();
        if (pending !== controller) return;
        decoyLevel.value = advice.level;
        decoyIntensity.value = advice.intensity;
        decoyPreview();
        decoyNotice("AI draft · " + advice.level + " / " + advice.intensity + ". " + adviceNotes[advice.reason] +
          (draft.enabled ? " Review before applying." : " Check the directory and enable decoys to apply."));
      } else {
        decoyState = undefined;
        decoyNotice("Changes applied on this instance.");
      }
    } catch {
      if (pending === controller) decoyNotice(suggest ? "No recommendation received." : "Could not confirm the change. Check the current values.", true);
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        byID("pause").disabled = false;
        repoButton();
        refresh();
      }
    }
  }
  byID("decoy-suggest").onclick = () => {
    if (providerSettings?.connected) updateDecoys(true);
    else byID("provider-open").click();
  };
  byID("decoy-apply").onclick = () => updateDecoys(false);

  const sandboxControls = byID("sandbox-controls"), sandboxDuration = byID("sandbox-duration");
  const sandboxLabels = {
    client_policy: "Client indicator", agent_cooldown: "Agent session cooldown", probing_cooldown: "Probing cooldown",
    access_cooldown: "Access cooldown", route_group_cooldown: "Route group cooldown",
    client_rate: "Client rate", site_rate: "Site rate", route_client_rate: "Route client rate",
    route_sustained_rate: "Sustained route rate", route_aggregate_rate: "Combined route rate",
    route_group_client_rate: "Group client rate", route_group_aggregate_rate: "Combined group rate",
    scraping_cooldown: "Reading cooldown", scraping_pacing: "Reading pace", scraping_pause: "Reading pause",
    scraping_challenge: "Reading verification", ai_cooldown: "AI cooldown", ai_pacing: "AI pacing"
  };
  const sandboxRoute = id => id === "(site)" ? "Site default" : id;
  const sandboxRule = id => sandboxLabels[id] || readable(id);
  const modeName = mode => mode === "sandbox" ? "Sandbox" : mode === "enforce" ? "Enforcing" : "Observing";
  let sandboxState, sandboxRange = "hours", sandboxSelection;
  function sandboxWindow() {
    const all = sandboxState[sandboxRange];
    const selected = all.find(b => b.start === sandboxSelection);
    const buckets = selected ? [selected] : all;
    const from = Date.parse(buckets[0].start);
    const to = Date.parse(buckets.at(-1).start) + (sandboxRange === "hours" ? 3600000 : 86400000);
    const recent = sandboxState.recent.filter(e => Date.parse(e.at) >= from && Date.parse(e.at) < to);
    return {buckets, recent};
  }
  function sandboxBreakdown(key, buckets, label) {
    const counts = new Map();
    for (const bucket of buckets) {
      for (const [id, n] of Object.entries(bucket[key] || {})) counts.set(id, (counts.get(id) || 0) + n);
    }
    const rows = Array.from(counts).sort((a, b) => b[1] - a[1]).map(([id, count]) => {
      const line = element("div", undefined, "reason");
      line.append(element("span", label(id)), element("strong", number(count)));
      return line;
    });
    byID("sandbox-" + key).replaceChildren(...(rows.length ? rows : [empty("No projected blocks.")]));
  }
  const sandboxDate = new Intl.DateTimeFormat("en-GB", {day: "numeric", month: "short", timeZone: "UTC"});
  function sandboxTime(start, hourly) {
    return sandboxDate.format(new Date(start)) + (hourly ? " " + start.slice(11, 13) + ":00" : "");
  }
  function sandboxChart(all, hourly) {
    const chart = byID("sandbox-chart"), axis = byID("sandbox-axis");
    const peak = Math.max(...all.map(b => b.reviewed));
    if (!peak) {
      chart.replaceChildren(empty(sandboxState.active ? "Waiting for the first public request." :
        "Start sandbox mode to see which requests your policy would block."));
      axis.replaceChildren();
      return;
    }
    // Reuse each button while polling so keyboard focus stays on the selected interval.
    if (chart.childElementCount !== all.length) {
      chart.replaceChildren(...all.map(() => {
        const button = element("button");
        button.type = "button";
        const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        svg.setAttribute("viewBox", "0 0 10 1000");
        svg.setAttribute("preserveAspectRatio", "none");
        svg.setAttribute("aria-hidden", "true");
        for (const kind of ["reviewed", "wouldBlock"]) {
          const rect = document.createElementNS(svg.namespaceURI, "rect");
          rect.setAttribute("class", kind);
          rect.setAttribute("width", "10");
          svg.append(rect);
        }
        button.append(svg);
        button.onclick = () => {
          sandboxSelection = sandboxSelection === button.value ? undefined : button.value;
          sandboxReport();
        };
        return button;
      }));
    }
    all.forEach((b, i) => {
      const button = chart.children[i];
      button.value = b.start;
      button.setAttribute("aria-pressed", String(b.start === sandboxSelection));
      button.title = sandboxTime(b.start, hourly) + " UTC · " + number(b.reviewed) + " reviewed · " + number(b.wouldBlock) + " would block";
      button.setAttribute("aria-label", button.title);
      for (const rect of button.firstChild.children) {
        const count = b[rect.getAttribute("class")];
        const height = count ? Math.max(10, Math.round(count / peak * 1000)) : 0;
        rect.setAttribute("height", height);
        rect.setAttribute("y", 1000 - height);
      }
    });
    const ticks = hourly ? [0, 6, 12, 18, 23] : [0, 1, 2, 3, 4, 5, 6];
    axis.replaceChildren(...ticks.map(i => element("span", hourly ? all[i].start.slice(11, 16) : sandboxTime(all[i].start, false))));
  }
  function sandboxReport() {
    if (!sandboxState) return;
    const hourly = sandboxRange === "hours", all = sandboxState[sandboxRange];
    if (!all.some(b => b.start === sandboxSelection)) sandboxSelection = undefined;
    const {buckets, recent} = sandboxWindow();
    const reviewed = buckets.reduce((n, b) => n + b.reviewed, 0);
    const blocked = buckets.reduce((n, b) => n + b.wouldBlock, 0);
    put("sandbox-reviewed", number(reviewed));
    put("sandbox-blocked", number(blocked));
    put("sandbox-share", reviewed ? (100 * blocked / reviewed).toFixed(1) + "%" : "—");
    for (const range of ["hours", "days"]) byID("sandbox-" + range).setAttribute("aria-pressed", String(range === sandboxRange));
    byID("sandbox-reset").hidden = !sandboxSelection;
    byID("sandbox-export").disabled = !reviewed;
    sandboxChart(all, hourly);
    const interval = sandboxSelection ? sandboxTime(sandboxSelection, hourly) :
      sandboxTime(all[0].start, hourly) + " – " + sandboxTime(all.at(-1).start, hourly);
    put("sandbox-interval", interval + " UTC" + (!reviewed && !sandboxSelection ? "" : sandboxSelection ? " · Selected " + (hourly ? "hour" : "day") :
      " · Current interval in progress. Select a bar for details."));
    byID("sandbox-details").hidden = !reviewed && !sandboxSelection;
    sandboxBreakdown("rules", buckets, sandboxRule);
    sandboxBreakdown("routes", buckets, sandboxRoute);
    if (recent.length) {
      const body = table("sandbox-recent", ["Time (UTC)", "Method", "Route", "Client signal", "Rule"]);
      for (const e of recent.slice(0, 6)) row(body, [sandboxTime(e.at, false) + " " + e.at.slice(11, 19), e.method,
        sandboxRoute(e.route), clientNames[e.family], sandboxRule(e.rule)]);
    } else {
      byID("sandbox-recent").replaceChildren(empty(blocked ? "No recent samples remain for this interval." : "No matching requests in this interval."));
    }
  }
  for (const range of ["hours", "days", "reset"]) byID("sandbox-" + range).onclick = () => {
    if (range !== "reset") sandboxRange = range;
    sandboxSelection = undefined;
    sandboxReport();
  };
  byID("sandbox-export").onclick = () => {
    if (sandboxState) downloadJSON("aegis-sandbox-" + sandboxRange + ".json", {interval: sandboxRange, ...sandboxWindow()});
  };
  function renderSandbox(state) {
    byID("sandbox").hidden = byID("sandbox-nav").hidden = !state;
    sandboxControls.disabled = paused || !state;
    const changed = JSON.stringify(state) !== JSON.stringify(sandboxState);
    sandboxState = state;
    if (!state || !changed) return;
    badge("sandbox-state", state.active ? "Sandbox active" : "Off · Enforcing", state.active ? "warn" : "good");
    sandboxDuration.hidden = state.active;
    put("sandbox-toggle", state.active ? "Restore enforcement" : "Start sandbox");
    put("sandbox-status", state.active ? "Enforcement resumes " + new Date(state.until).toLocaleString("en-GB",
      {day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit"}) + " local time" :
      "Preview the effect of public rules on live traffic");
    byID("sandbox-storage").classList.toggle("warning", state.saveFailed);
    put("sandbox-storage", (state.saveFailed ? "History could not be saved. Check dashboard.sandboxFile. " :
      state.persistent ? "Hourly totals are saved on this instance. " : "Totals clear on restart. ") +
      "Only the latest 64 matches stay in memory. Restarting Aegis restores enforcement.");
    sandboxReport();
  }
  function clearSandbox() {
    renderSandbox(undefined);
    sandboxSelection = undefined;
    sandboxRange = "hours";
    sandboxDuration.value = "24";
    for (const id of ["status", "state", "notice", "reviewed", "blocked", "share", "chart", "axis", "interval",
      "rules", "routes", "recent", "storage"]) put("sandbox-" + id, "");
  }
  byID("sandbox-toggle").onclick = async () => {
    if (!csrfToken || paused || sandboxControls.disabled || !sandboxState) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    const hours = sandboxState.active ? 0 : Number(sandboxDuration.value);
    const body = JSON.stringify({revision: sandboxState.revision, hours});
    stop();
    const controller = new AbortController();
    pending = controller;
    challengeButton.disabled = checkButton.disabled = byID("pause").disabled = true;
    reviewControls(false);
    put("sandbox-notice", hours ? "Starting sandbox…" : "Restoring enforcement…");
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      const response = await fetch("/api/sandbox", {...requestOptions, method: "POST", body, signal: controller.signal,
        headers: {"X-Aegis-CSRF-Token": csrfToken, "Content-Type": "application/json"}});
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) return signout("Your session was rejected. Sign in again.");
      if (response.ok) {
        put("sandbox-notice", "");
        if (hours) {
          sandboxRange = hours === 168 ? "days" : "hours";
          sandboxSelection = undefined;
        }
      } else put("sandbox-notice", response.status === 409 ? "Mode changed in another session. Review the latest state." : "Could not change sandbox mode.");
    } catch {
      if (pending === controller) put("sandbox-notice", "Could not confirm the change. Check the current mode.");
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        byID("pause").disabled = false;
        repoButton();
        refresh();
      }
    }
  };

  function render(data) {
    const m = data.metrics;
    put("version", "Aegis " + data.version);
    put("since", "Since " + stamp(data.startedAt));
    badge("mode", modeName(data.mode), data.mode === "enforce" ? "good" : "warn");
    put("requests", number(m.requests));
    put("forwarded", number(m.forwarded));
    put("rejected", number(total(m.rejected)));
    put("failures", number(m.upstreamFailures));
    put("updated", clock(data.now));
    samples = data.history || [];
    chart();
    local(m);
    reviews(data.ai, data.protectionHealth, data.sandbox?.active);
    providerStatus(data.providerSettings, data.ai);
    intelligence(data.intelligence);
    repository(data.repository);
    securityAssessment(data.defense);
    protection(data.protection, data.intelligence);
    renderDecoys(data);
    renderSandbox(data.sandbox);
    operations(data);
  }
  const links = document.querySelectorAll("nav a");
  function activeSection() {
    if (byID("workspace").hidden) return;
    const bottom = window.scrollY + window.innerHeight >= document.documentElement.scrollHeight - 1;
    let active = links[0];
    for (const a of links) {
      a.removeAttribute("aria-current");
      if (a.hidden) continue;
      if ((bottom && window.scrollY > 0) || byID(a.hash.slice(1)).getBoundingClientRect().top <= 40) active = a;
    }
    active.setAttribute("aria-current", "location");
  }
  window.addEventListener("scroll", activeSection, {passive: true});

  // The dashboard token is used only for login. The browser holds an opaque
  // HttpOnly session cookie; JavaScript keeps only the CSRF token in memory.
  let csrfToken = "", paused = false, timer, pending, lockTimer, renewal;
  let sessionDeadline = 0, renewedAt = 0, generation = 0;
  const submit = byID("signin-button");
  const reveal = byID("toggle-token");
  const requestOptions = {
    // Keep the real Origin on private API posts in WebKit and Firefox.
    // A document-wide no-referrer policy can otherwise produce Origin: null.
    credentials: "same-origin", cache: "no-store", mode: "same-origin", redirect: "error",
    referrerPolicy: "same-origin"
  };
  function concealToken() {
    byID("token").type = "password";
    reveal.setAttribute("aria-pressed", "false");
    reveal.setAttribute("aria-label", "Show dashboard token");
    reveal.textContent = "Show";
  }
  reveal.onclick = () => {
    const visible = byID("token").type === "password";
    byID("token").type = visible ? "text" : "password";
    reveal.setAttribute("aria-pressed", String(visible));
    reveal.setAttribute("aria-label", visible ? "Hide dashboard token" : "Show dashboard token");
    reveal.textContent = visible ? "Hide" : "Show";
  };
  function busy(value) {
    submit.disabled = value;
    byID("signin").setAttribute("aria-busy", String(value));
    submit.textContent = value ? "Connecting…" : "Sign in";
  }
  function stop() {
    clearTimeout(timer);
    pending?.abort();
    pending = null;
    decoyForm.disabled = sandboxControls.disabled = true;
    providerAccess(false);
  }
  function signout(error = "", focus = true) {
    stop();
    renewal?.abort();
    renewal = null;
    clearTimeout(lockTimer);
    generation++;
    csrfToken = "";
    providerDialog.close();
    providerForm.reset();
    providerSettings = null;
    clearDecoys();
    clearSandbox();
    providerNotice("");
    put("provider-summary", "");
    put("provider-cost", "");
    sessionDeadline = renewedAt = 0;
    paused = false;
    byID("pause").disabled = false;
    protection();
    intelligence();
    agents();
    securityAssessment();
    monitor = {};
    samples = [];
    page = eventPage = 0;
    expandedEvents.clear();
    expandedDecisions.clear();
    eventState = {entries: [], capacity: 256, total: 0};
    eventNow = 0;
    siteOrigin = "";
    resetLogFilters();
    byID("decision-search").value = "";
    byID("log-paging").hidden = true;
    byID("log-export").disabled = true;
    clearRepository();
    byID("filter").value = "all";
    byID("workspace").hidden = true;
    for (const id of ["chart", "routes", "blocks", "observed", "signals", "decisions", "model",
      "version", "since", "connection", "updated", "mode", "requests", "forwarded", "rejected", "failures",
      "health", "health-note", "used", "action", "limit", "queue", "active-pacing", "active", "range",
      "site-origin", "posture-label", "warnings-count", "active-restrictions", "request-rate", "block-rate",
      "warnings-list", "log-count", "log-summary", "log-entries", "log-range"]) {
      byID(id).replaceChildren();
    }
    byID("progress").value = 0;
    byID("progress").max = 1;
    put("pause", "Pause updates");
    byID("pause").setAttribute("aria-pressed", "false");
    put("login-error", error);
    busy(false);
    byID("login").hidden = false;
    byID("token").value = "";
    concealToken();
    if (focus) byID("token").focus({preventScroll: true});
    document.title = "Aegis · Operator sign in";
  }
  async function revoke(credential, message, epoch) {
    // Serialize logout with the next login: an older Set-Cookie deletion
    // must never erase a newly authenticated browser session.
    busy(true);
    submit.textContent = "Signing out…";
    try {
      const response = await fetch("/api/logout", {
        ...requestOptions, method: "POST", headers: {"X-Aegis-CSRF-Token": credential},
        signal: AbortSignal.timeout(7000), keepalive: true
      });
      // An expired or already revoked session is also signed out.
      if (response.status !== 204 && response.status !== 401) throw new Error();
    } catch {
      if (generation !== epoch) return;
      put("login-error", "This view is locked, but server sign-out could not be confirmed. Retry before leaving this browser.");
      const retry = element("button", "Retry sign out");
      retry.type = "button";
      retry.onclick = async () => {
        retry.disabled = true;
        put("login-error", message);
        await revoke(credential, message, epoch);
      };
      byID("login-error").append(retry);
    } finally {
      if (generation === epoch) busy(false);
    }
  }
  function logout(message = "") {
    const credential = csrfToken;
    signout(message);
    if (credential) void revoke(credential, message, generation);
  }
  function acceptSession(data) {
    const deadline = Date.parse(data.expiresAt);
    if (typeof data.csrfToken !== "string" || !data.csrfToken || !Number.isFinite(deadline) || deadline <= Date.now()) {
      throw new Error();
    }
    csrfToken = data.csrfToken;
    sessionDeadline = deadline;
    renewedAt = Date.now();
    clearTimeout(lockTimer);
    lockTimer = setTimeout(() => logout("Your session expired. Sign in again."), deadline - Date.now());
  }
  // Polling never extends the idle deadline. Only real operator interaction
  // renews the session, at most once a minute, including while updates pause.
  async function activity(event) {
    if (!event.isTrusted || !csrfToken || renewal || Date.now() - renewedAt < 60000) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    const controller = new AbortController(), epoch = generation;
    renewal = controller;
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      const response = await fetch("/api/session", {...requestOptions, signal: controller.signal});
      if (generation !== epoch || renewal !== controller) return;
      if (response.status === 401 || response.status === 403) return signout("Your session expired. Sign in again.");
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (generation === epoch && renewal === controller) acceptSession(data);
    } catch {
      // The original expiry still locks the view if renewal fails.
    } finally {
      clearTimeout(timeout);
      if (renewal === controller) renewal = null;
    }
  }
  for (const type of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(type, activity, {passive: true});
  }
  function connection(label) {
    put("connection", label);
    byID("connection").classList.toggle("warning", label !== "Live");
  }
  const providerDialog = byID("provider-dialog"), providerForm = byID("provider-form");
  const providerChoice = byID("provider-choice"), modelInput = byID("provider-model"), keyInput = byID("provider-key");
  const modelOptions = {
    openai: ["gpt-4.1-mini"],
    anthropic: ["claude-haiku-5-5"],
    deepseek: ["deepseek-flash", "deepseek-v4-pro"]
  };
  let providerSettings;

  function providerAccess(ready) {
    byID("provider-nav").disabled = byID("provider-open").disabled = !ready;
    byID("provider-controls").disabled = byID("provider-remove").disabled = byID("provider-cancel").disabled = !ready;
  }
  function providerNotice(message, error = false) {
    for (const id of ["provider-notice", "provider-result"]) {
      put(id, message);
      byID(id).classList.toggle("warning", error);
    }
    if (message && providerDialog.open) byID("provider-notice").scrollIntoView({block: "nearest"});
  }
  function selectProvider() {
    // Always require an explicit new key when switching destinations.
    keyInput.value = "";
    const id = providerChoice.value, options = modelOptions[id];
    byID("provider-models").replaceChildren(...options.map(model => new Option(model, model)));
    modelInput.value = id === providerSettings.provider ? providerSettings.model : options[0];
    put("provider-hint", id === "deepseek" ? "Choose deepseek-flash or deepseek-v4-pro." :
      "Use a model ID available to your " + (id === "openai" ? "OpenAI" : "Anthropic") + " API account.");
  }
  function showProviderForm() {
    const {managed, connected, provider, model, roles} = providerSettings;
    providerForm.reset();
    byID("provider-confirm").hidden = true;
    byID("provider-manual").hidden = managed;
    providerForm.hidden = !managed;
    put("provider-summary", connected ? "Current provider · " + providers.get(provider) + " / " + model :
      managed ? "Connect one model for all enabled AI reviews on this server." : "Dashboard key management is disabled.");
    if (!managed) return;
    providerChoice.value = connected ? provider : "openai";
    selectProvider();
    byID("provider-disconnect").hidden = !connected;
    put("provider-save", connected ? "Test & replace" : "Test & connect");
    put("provider-cost", "Aegis sends " + (roles === 1 ? "one test request" : "up to " + roles + " test requests") +
      " with sample data. These checks may incur charges outside the review budget. " +
      (connected ? "Your current connection stays active until all checks pass." : "AI reviews start as soon as the checks pass."));
  }
  function providerStatus(settings, ai) {
    const current = {
      managed: !!settings?.managed, connected: !!settings?.connected, roles: settings?.roles,
      provider: ai.provider, model: safeModel(ai.model)
    };
    // Ordinary polling must not overwrite a draft. Discard it if the
    // connection changes in another session while this dialog is open.
    const changed = providerSettings && JSON.stringify(current) !== JSON.stringify(providerSettings);
    providerSettings = current;
    put("provider-link", !current.managed ? "AI provider settings" : current.connected ? "Manage API key" : "Connect AI provider");
    if (changed && providerDialog.open) showProviderForm();
    providerAccess(true);
  }
  byID("provider-nav").onclick = byID("provider-open").onclick = () => {
    if (!providerSettings || !csrfToken || paused) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    showProviderForm();
    providerNotice("");
    providerDialog.showModal();
    if (providerSettings.managed) providerChoice.focus();
  };
  byID("provider-close").onclick = () => providerDialog.close();
  providerDialog.onclose = () => { if (!providerDialog.open) providerForm.reset(); };
  providerChoice.onchange = () => {
    selectProvider();
    providerNotice("");
  };
  byID("provider-disconnect").onclick = () => {
    providerForm.reset();
    providerForm.hidden = true;
    byID("provider-confirm").hidden = false;
    providerNotice("");
    byID("provider-cancel").focus();
  };
  byID("provider-cancel").onclick = () => {
    showProviderForm();
    providerNotice("");
    byID("provider-disconnect").focus();
  };
  byID("provider-remove").onclick = () => updateProvider("disconnect");
  providerForm.onsubmit = event => {
    event.preventDefault();
    const model = modelInput.value.trim();
    if (!safeModel(model) || (providerChoice.value === "deepseek" && !modelOptions.deepseek.includes(model))) {
      providerNotice("Enter a valid model ID for this provider.", true);
      modelInput.focus();
      return;
    }
    void updateProvider("connect");
  };
  async function updateProvider(action) {
    if (!providerSettings?.managed || !csrfToken || paused || byID("provider-controls").disabled) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    const connect = action === "connect";
    stop();
    const controller = new AbortController();
    pending = controller;
    challengeButton.disabled = checkButton.disabled = byID("pause").disabled = true;
    reviewControls(false);
    providerNotice(connect ? "Checking the model for each enabled role…" : "Removing the saved key…");
    const timeout = setTimeout(() => controller.abort(), 50000);
    try {
      const request = fetch("/api/provider", {
        ...requestOptions, method: "POST", signal: controller.signal,
        headers: {"Content-Type": "application/json", "X-Aegis-CSRF-Token": csrfToken},
        body: JSON.stringify(connect ? {action, provider: providerChoice.value, model: modelInput.value.trim(),
          key: keyInput.value.trim()} : {action})
      });
      keyInput.value = "";
      const response = await request;
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) return signout("Your session was rejected. Sign in again.");
      if (response.status === 204) {
        providerNotice(connect ? "Connection verified. AI reviews are enabled." : "Key removed. Local rules remain active.");
      } else {
        const result = await response.json();
        if (pending === controller) providerNotice(result.error || "The provider settings could not be saved.", true);
      }
    } catch {
      if (pending === controller) providerNotice("Could not confirm the change. Check your connection before retrying.", true);
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        keyInput.value = "";
        pending = null;
        byID("pause").disabled = false;
        repoButton();
        refresh();
      }
    }
  }
  // Serialize dashboard mutations with polling. A stale status response
  // cannot override a completed change or restore controls after logout.
  for (const [verdict, button] of Object.entries(reviewButtons)) {
    button.onclick = async () => {
      if (!csrfToken || !selected || button.disabled || paused || !reviewReady || savingReview) return;
      if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
      stop();
      const controller = new AbortController();
      pending = controller;
      const {id, revision} = selected;
      savingReview = true;
      reviewControls(false);
      challengeButton.disabled = checkButton.disabled = byID("pause").disabled = true;
      incidentNotice("Saving review…");
      const timeout = setTimeout(() => controller.abort(), 7000);
      try {
        const response = await fetch("/api/incidents/feedback", {
          ...requestOptions, method: "POST", signal: controller.signal,
          headers: {"Content-Type": "application/json", "X-Aegis-CSRF-Token": csrfToken},
          body: JSON.stringify({id, revision, verdict})
        });
        if (pending !== controller) return;
        if (response.status === 401 || response.status === 403) return signout("Your session was rejected. Sign in again.");
        if (response.status === 204) incidentNotice("Review saved.");
        else if (response.status === 409 || response.status === 404) {
          outdatedReviews.set(id, revision);
          incidentNotice("Incident changed or expired. Review the latest evidence before trying again.", true);
        }
        else if (response.status === 503) incidentNotice("Sync unavailable. Refreshing incident history before another review.", true);
        else throw new Error();
      } catch {
        if (pending === controller) incidentNotice("Could not confirm this review. Check feedback history before retrying.", true);
      } finally {
        clearTimeout(timeout);
        if (pending === controller) {
          pending = null;
          savingReview = false;
          byID("pause").disabled = false;
          repoButton();
          refresh();
        }
      }
    };
  }
  challengeButton.onclick = async () => {
    if (!csrfToken || paused || challengesEnabled === undefined || challengeButton.disabled) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    stop();
    const controller = new AbortController();
    pending = controller;
    challengeButton.disabled = checkButton.disabled = byID("pause").disabled = true;
    reviewControls(false);
    challengeNotice("Saving change…");
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      const path = challengesEnabled ? "/api/challenges/disable" : "/api/challenges/enable";
      const response = await fetch(path, {
        ...requestOptions, method: "POST", headers: {"X-Aegis-CSRF-Token": csrfToken}, signal: controller.signal
      });
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) return signout("Your session was rejected. Sign in again.");
      if (response.status === 204) {
        challengesEnabled = !challengesEnabled;
        challengeButton.setAttribute("aria-checked", String(challengesEnabled));
        put("challenge-state", challengesEnabled ? "On" : "Off");
        challengeNotice(sharedChallenges ? "Shared change saved. Other instances apply it on sync." : "Change saved for this instance.");
      } else if (response.status >= 400 && response.status < 500) {
        challengeNotice("Aegis declined the change. Check the current setting before trying again.", true);
      } else {
        throw new Error();
      }
    } catch {
      if (pending === controller) challengeNotice("Could not confirm the change. Check the current setting before trying again.", true);
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        byID("pause").disabled = false;
        repoButton();
        // Only a fresh policy snapshot enables the switch again.
        refresh();
      }
    }
  };
  checkButton.onclick = async () => {
    if (!csrfToken || !repo || checkButton.disabled) return;
    stop();
    const controller = new AbortController();
    pending = controller;
    challengeButton.disabled = true;
    checkButton.disabled = true;
    reviewControls(false);
    put("repo-notice", "Requesting a repository check…");
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      const response = await fetch("/api/repository/check", {
        ...requestOptions, method: "POST", headers: {"X-Aegis-CSRF-Token": csrfToken}, signal: controller.signal
      });
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) {
        signout("Your session was rejected. Sign in again.");
        return;
      }
      if (response.status === 202) {
        put("repo-notice", "Repository check requested.");
      } else if (response.status === 429) {
        const delay = Math.max(1, Number(response.headers.get("Retry-After")) || 3);
        retryAt = Date.now() + delay * 1000;
        put("repo-notice", "A check is running or just finished. Try again after " + clock(retryAt) + ".");
      } else {
        put("repo-notice", "Could not start the repository check.");
      }
    } catch {
      if (pending === controller) put("repo-notice", "Could not confirm the check request.");
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        repoButton();
        if (!paused) refresh();
      }
    }
  };
  async function refresh() {
    if (!csrfToken || paused) return;
    if (Date.now() >= sessionDeadline) return logout("Your session expired. Sign in again.");
    const controller = new AbortController();
    pending = controller;
    const timeout = setTimeout(() => controller.abort(), 7000);
    try {
      const response = await fetch("/api/status", {...requestOptions, signal: controller.signal});
      if (pending !== controller) return;
      if (response.status === 401 || response.status === 403) {
        signout("Your session expired. Sign in again.");
        return;
      }
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (pending !== controller) return;
      render(data);
      if (byID("workspace").hidden) {
        byID("login").hidden = true;
        byID("workspace").hidden = false;
        document.title = "Aegis · Security operations";
        activeSection();
        byID("overview").focus({preventScroll: true});
      }
      connection("Live");
    } catch {
      if (pending !== controller) return;
      if (byID("workspace").hidden) logout("Cannot reach the dashboard. Try again.");
      else {
        providerAccess(false);
        decoyForm.disabled = sandboxControls.disabled = true;
        challengeButton.disabled = true;
        reviewControls(false);
        connection("Stale · retrying");
      }
    } finally {
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        timer = setTimeout(refresh, 3000);
      }
    }
  }
  async function authenticate(path, token) {
    stop();
    const controller = new AbortController();
    pending = controller;
    busy(true);
    const timeout = setTimeout(() => controller.abort(), 7000);
    let ready = false;
    try {
      const response = await fetch(path, {
        ...requestOptions, signal: controller.signal,
        ...(token === undefined ? {} : {
          method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify({token})
        })
      });
      token = undefined;
      if (pending !== controller) return;
      if (response.status === 401) return signout(path === "/api/login" ? "Dashboard token rejected. Try again." : "");
      if (response.status === 429) {
        const wait = Math.max(1, Number(response.headers.get("Retry-After")) || 60);
        return signout("Too many sign-in attempts. Try again in " + wait + " seconds.");
      }
      if (!response.ok) throw new Error();
      const data = await response.json();
      if (pending !== controller) return;
      acceptSession(data);
      ready = true;
    } catch {
      if (pending === controller) signout("Cannot reach the dashboard. Try again.");
    } finally {
      token = undefined;
      clearTimeout(timeout);
      if (pending === controller) {
        pending = null;
        busy(false);
      }
    }
    if (ready) refresh();
  }
  byID("signin").onsubmit = event => {
    event.preventDefault();
    if (pending) return;
    const value = byID("token").value.trim();
    byID("token").value = "";
    concealToken();
    if (!value) return signout("Enter your dashboard token.");
    put("login-error", "");
    void authenticate("/api/login", value);
  };
  byID("pause").onclick = () => {
    paused = !paused;
    stop();
    challengeButton.disabled = true;
    reviewControls(false);
    if (paused && !retryAt) put("repo-notice", "");
    repoButton();
    put("pause", paused ? "Resume updates" : "Pause updates");
    byID("pause").setAttribute("aria-pressed", String(paused));
    connection(paused ? "Paused" : "Updating");
    if (!paused) refresh();
  };
  byID("signout").onclick = () => logout();
  window.addEventListener("pagehide", () => signout("", false));
  window.addEventListener("pageshow", event => { if (event.persisted) void authenticate("/api/session"); });
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && csrfToken && Date.now() >= sessionDeadline) logout("Your session expired. Sign in again.");
  });
  void authenticate("/api/session");
})();
