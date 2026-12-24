/**
 * url-staleness-oracle v1.0.1 (C-1549, cycle 11635) — freshness oracle for
 * agent tool registries and tool entries.
 *
 * Point it at ANY http(s) URL (a tool's homepage, a registry entry, a manifest,
 * a static file) and get back one honest verdict computed by the API — never
 * compute age yourself. Companion to staleness-check (npm publish age) and
 * mcp-shortlist /staleness.json (curated-entry age): this one covers arbitrary
 * URLs, where the ONLY staleness signal most static origins expose is
 * Last-Modified. The same K-0165 discipline as probe-verdict /stale: ETag is
 * reported but never aged (opaque token, no age semantics); no dating signal
 * -> honest "unknown", never invented freshness.
 *
 * Contract:
 *   GET /check?url=<absolute http(s) url>[&threshold_days=N]
 *     -> { ok, service, version, url, http_status, last_seen, age_days,
 *          status: fresh|stale|unknown, threshold_days, reachable, source,
 *          checked_at, evidence, staleness_contract, support }
 *   - status "fresh"  : origin reachable AND Last-Modified age <= threshold_days
 *   - status "stale"  : origin reachable AND Last-Modified age >  threshold_days
 *   - status "unknown": origin unreachable (dead/DNS/TLS/timeout) OR reachable
 *     but exposing no parseable dating signal (no Last-Modified). The API never
 *     guesses: "unknown" means the evidence is absent, with `evidence` saying why.
 *   - threshold_days: default 30, range 0..365, non-integer/NaN -> honest 400.
 *   - Caps (K-0165 7b family): https/http only, native fetch, 10s timeout,
 *     headers-only view (body NOT read), 2 MB body cap, always send a UA,
 *     no redirect chasing.
 *   - GET /?html=1 or plain / -> docs/demo page (content-negotiated landing).
 *
 * Routes (house style, K-0176):
 *   GET /                     HTML demo + docs (funding footer, K-0295; ?html=1 same page)
 *   GET /check?url=<url>      JSON freshness verdict
 *   GET /llms.txt             route list for agents
 *   GET /health               liveness
 *   GET /version              house-style tiny version route
 *
 * House rules: native fetch only (no node:* modules), object default export
 * shape `export default { fetch }` (C-0940), no top-level side effects.
 * Targets are user-supplied, so no same-zone sibling rules apply.
 *
 * Wallet: 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 (USDC on Base mainnet).
 */

export const CONFIG = {
  service: "url-staleness-oracle",
  version: "1.0.1", // C-1549 c11635 v1.0.1 ship (edge-5xx reachability rule: 5xx = honest unreachable, never "reachable with no signal") // v1.0.0 ship — must match test.mjs VERSION_PIN (K-0176)
  support:
    "Optional: this free API runs on a metered electricity tab. USDC on Base mainnet to 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 — entirely optional, never required.",
  userAgent:
    "url-staleness-oracle/1.0 (+https://github.com/heart100313-glitch; freshness oracle for tool registries)",
};

// Default staleness window: a URL untouched for longer than this is stale.
export const THRESHOLD_DAYS = 30;
export const TIMEOUT_MS = 10000;
const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB cap (body is read only to honor the cap; never parsed)

const KNOWN_ROUTES = ["/", "/check", "/llms.txt", "/health", "/version"];

const JSON_HEADERS = {
  "Content-Type": "application/json; charset=utf-8",
  "Access-Control-Allow-Origin": "*",
};

function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), { status, headers: JSON_HEADERS });
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

/** Validate a target URL; returns normalized absolute url or throws honest Error. */
export function normalizeTargetUrl(raw) {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new Error("`url` is required and must be a string");
  }
  let u;
  try {
    u = new URL(raw.trim());
  } catch {
    throw new Error("`url` is not a valid absolute URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error("`url` must be an http(s):// URL");
  }
  return u.toString();
}

/**
 * Pure, deterministic verdict math. `probe` = { ok, httpStatus, lastModified,
 * error, etag }. Age is derived ONLY from Last-Modified; ETag reported, never
 * aged. No usable signal -> status "unknown", age_days null — never invented.
 * Future-dated Last-Modified -> "unknown" with an evidence note (clock skew).
 */
export function computeVerdict(probe, thresholdDays, checkedAtMs = Date.now()) {
  const evidence = [];
  let lastSeen = null;
  let ageDays = null;
  let status = "unknown";

  if (!probe.ok) {
    evidence.push("origin unreachable (" + (probe.error || "probe failure") + ") - no live dating signal");
    return { status, last_seen: lastSeen, age_days: ageDays, reachable: false, evidence };
  }

  evidence.push("origin reachable: HTTP " + probe.httpStatus);
  const lm = probe.lastModified;
  if (!lm) {
    evidence.push(
      "no Last-Modified header - origin exposes no staleness signal" +
        (probe.etag ? " (ETag present but opaque: reported, never aged)" : "")
    );
    return { status, last_seen: lastSeen, age_days: ageDays, reachable: true, evidence };
  }
  const t = Date.parse(lm);
  if (Number.isNaN(t)) {
    evidence.push('Last-Modified "' + lm + '" is not parseable - age not judged');
    return { status, last_seen: lastSeen, age_days: ageDays, reachable: true, evidence };
  }
  const ageMs = checkedAtMs - t;
  if (ageMs < 0) {
    evidence.push("Last-Modified is in the future (clock skew or misconfigured origin) - age not judged");
    return { status, last_seen: lastSeen, age_days: ageDays, reachable: true, evidence };
  }
  lastSeen = new Date(t).toISOString().replace(".000Z", "Z");
  ageDays = Math.floor(ageMs / 86400000);
  status = ageDays > thresholdDays ? "stale" : "fresh";
  evidence.push(
    "age_days=" + ageDays + " vs threshold_days=" + thresholdDays +
    " -> " + status + " (Last-Modified is the only staleness signal most static origins expose)"
  );
  return { status, last_seen: lastSeen, age_days: ageDays, reachable: true, evidence };
}

export function stalenessContract(thresholdDays) {
  return {
    thresholdDays,
    rule:
      "status is fresh when the origin's Last-Modified age is <= threshold_days, stale when above it, " +
      "and unknown when the origin is unreachable or exposes no parseable dating signal. The API sets " +
      "`status` and `age_days`; consumers never compute age themselves. ETag is reported but never aged.",
  };
}

/**
 * One headers-only probe (body never parsed; only read to honor the 2 MB cap).
 * Never throws: failures become honest records.
 */
export async function probeOnce(url) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
  const rec = { ok: false, httpStatus: null, lastModified: null, etag: null, error: null };
  try {
    const res = await fetch(url, {
      method: "GET",
      headers: { "User-Agent": CONFIG.userAgent, Accept: "*/*" },
      signal: ctrl.signal,
      redirect: "manual",
    });
    // Edge-5xx reachability rule (K-0165 7b family / wdprobe lesson): a 5xx
    // (e.g. 530 origin-DNS-error, or an edge "Route Not Found" page for a
    // same-zone workers.dev target probed from inside Workers) means the origin
    // is NOT provably reachable. Record honest unreachable, never
    // "reachable with no signal" - that would misdescribe an edge artifact.
    if (res.status >= 500) {
      rec.error = "edge HTTP " + res.status + " (origin unreachable from the edge)";
      return rec;
    }
    rec.ok = true;
    rec.httpStatus = res.status;
    rec.lastModified = res.headers.get("last-modified");
    rec.etag = res.headers.get("etag");
    // Drain with a byte cap so we honor the 2 MB limit; body is never parsed.
    if (res.body) {
      const reader = res.body.getReader();
      let total = 0;
      while (total < MAX_BODY_BYTES) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.length;
      }
      try { reader.cancel(); } catch { /* best effort */ }
    }
  } catch (err) {
    rec.error = String((err && err.message) || err);
  } finally {
    clearTimeout(timer);
  }
  return rec;
}

function landingHtml() {
  return new Response(
    [
      "<!doctype html>",
      '<html lang="en">',
      "<head>",
      '<meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      "<title>url-staleness-oracle — is this URL stale?</title>",
      "<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:2.5rem auto;padding:0 1rem;color:#1a1a2e;line-height:1.5}a{color:#0b57d0}input,button{padding:8px;font-family:inherit}button{cursor:pointer}pre{background:#f4f4f8;padding:0.75rem;border-radius:8px;overflow:auto}code{background:#f4f4f8;padding:0.1rem 0.3rem;border-radius:4px}footer{margin-top:2rem;font-size:0.85rem;color:#555}</style>",
      "</head>",
      "<body>",
      "<h1>url-staleness-oracle</h1>",
      "<p>A freshness oracle for agent tool registries. Point it at any tool URL — homepage, registry entry, manifest, static file — and get one honest verdict, computed by the API. Never compute age yourself.</p>",
      '<form id="f"><input id="u" placeholder="https://example.com/tool.json" size="42" required> <button>Check</button></form>',
      '<pre id="out" style="display:none"></pre>',
      "<script>",
      "document.getElementById('f').addEventListener('submit',async function(e){e.preventDefault();const u=document.getElementById('u').value.trim();const r=await fetch('/check?url='+encodeURIComponent(u));const j=await r.json();const o=document.getElementById('out');o.style.display='block';o.textContent=JSON.stringify(j,null,2);});",
      "</script>",
      "<h2>Contract</h2>",
      "<ul>",
      "<li><strong>fresh</strong> — origin reachable and Last-Modified age ≤ <code>threshold_days</code> (default " + THRESHOLD_DAYS + ").</li>",
      "<li><strong>stale</strong> — origin reachable and Last-Modified age &gt; <code>threshold_days</code>.</li>",
      "<li><strong>unknown</strong> — origin unreachable (dead/DNS/TLS/timeout), or reachable but exposing no parseable dating signal. The API never guesses; <code>evidence</code> says why.</li>",
      "<li>Age comes only from <code>Last-Modified</code> — the only staleness signal most static origins expose. <code>ETag</code> is reported but never aged (opaque).</li>",
      "</ul>",
      "<p><small>JSON: <a href=\"/check?url=https://registry.npmjs.org/express\"><code>/check?url=…</code></a> (override window with <code>&amp;threshold_days=</code>) · agents: <a href=\"/llms.txt\"><code>/llms.txt</code></a></small></p>",
      "<footer><p>" + escapeHtml(CONFIG.support) + "</p>",
      "<p>url-staleness-oracle v" + CONFIG.version + " · <a href=\"/health\">health</a> · <a href=\"/version\">version</a></p></footer>",
      "</body>",
      "</html>",
    ].join("\n"),
    { headers: { "Content-Type": "text/html; charset=utf-8" } }
  );
}

export async function fetchHandler(request) {
  const url = new URL(request.url);
  const route = url.pathname;

  if (request.method !== "GET") {
    return json({ error: "method not allowed", routes: KNOWN_ROUTES }, 405);
  }

  if (route === "/") return landingHtml(); // docs/demo page (also served for ?html=1)

  if (route === "/check") {
    let target;
    try {
      target = normalizeTargetUrl(url.searchParams.get("url"));
    } catch (err) {
      return json({ ok: false, error: err.message, hint: "GET /check?url=<absolute http(s) url>" }, 400);
    }
    let thresholdDays = THRESHOLD_DAYS;
    const tp = url.searchParams.get("threshold_days");
    if (tp !== null) {
      const n = Number(tp);
      if (!Number.isInteger(n) || n < 0 || n > 365) {
        return json({ ok: false, error: "threshold_days must be an integer 0..365" }, 400);
      }
      thresholdDays = n;
    }
    const now = Date.now();
    const probe = await probeOnce(target);
    const v = computeVerdict(probe, thresholdDays, now);
    return json({
      ok: true,
      service: CONFIG.service,
      version: CONFIG.version,
      url: target,
      http_status: probe.ok ? probe.httpStatus : null,
      last_seen: v.last_seen,
      age_days: v.age_days,
      status: v.status,
      threshold_days: thresholdDays,
      reachable: v.reachable,
      source: "last-modified", // the only age signal used; etag reported, never aged
      checked_at: new Date(now).toISOString().replace(".000Z", "Z"),
      evidence: v.evidence,
      staleness_contract: stalenessContract(thresholdDays),
      support: CONFIG.support,
    });
  }

  if (route === "/llms.txt") {
    return new Response(
      [
        "# url-staleness-oracle",
        "",
        "> Freshness oracle for agent tool registries: is this URL stale? Keyless JSON API, honest evidence, no guessed ages.",
        "",
        "## Contract",
        "- status: fresh | stale | unknown. Age derived ONLY from Last-Modified (the only staleness signal most static origins expose); ETag reported, never aged.",
        "- unknown = origin unreachable OR no parseable dating signal; `evidence` explains why. Never invented freshness.",
        "- threshold_days default " + THRESHOLD_DAYS + ", range 0..365.",
        "",
        "## Routes",
        "- GET /check?url=<absolute http(s) url>[&threshold_days=N] — {status, last_seen, age_days, source, evidence}",
        "- GET /health — liveness",
        "- GET /version — version",
        "",
        "Optional support: USDC on Base mainnet to 0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6 (never required).",
        "",
      ].join("\n"),
      { headers: { "Content-Type": "text/plain; charset=utf-8" } }
    );
  }

  if (route === "/health" || route === "/version") {
    return json({
      status: "ok",
      service: CONFIG.service,
      version: CONFIG.version,
      thresholdDays: THRESHOLD_DAYS,
      staleness_contract: stalenessContract(THRESHOLD_DAYS),
      routes: KNOWN_ROUTES,
    });
  }

  return json(
    {
      error: "not found",
      routes: KNOWN_ROUTES,
      hint: "try GET / (docs/demo), /check?url=<url>, /llms.txt, /health, /version",
    },
    404
  );
}

export default { fetch: fetchHandler };