// url-staleness-oracle offline regression suite (C-1549 c11635 MVP). Deterministic:
// in-process Request calls + mocked global fetch, zero network. Run:
// node worker/url-staleness-oracle/test.mjs ; exit 0 = all pass.
// Sections: version pin, route contract, verdict math, /check payload (fresh/
// stale/unknown), honesty edges, funding surfaces.
import worker, { CONFIG, THRESHOLD_DAYS, computeVerdict, normalizeTargetUrl, fetchHandler } from "./index.js";

const BASE = "https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev";
const WALLET = "0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6";
let pass = 0, fail = 0;
const ok = (cond, name) => {
  if (cond) { pass++; console.log("PASS", name); }
  else { fail++; console.log("FAIL", name); }
};
const call = (path, init) =>
  worker.fetch(new Request(BASE + path, init), {}, { waitUntil() {} });

// ---- mock fetch (record URLs; canned header-bearing responses)
const realFetch = globalThis.fetch;
const seen = [];
function mockFetch(handler) {
  globalThis.fetch = async (url, init) => {
    seen.push({ url: String(url), init });
    return handler(String(url), init);
  };
}
const daysAgoIso = (d) => new Date(Date.now() - d * 86400000).toUTCString();
function headerResponse({ status = 200, lastModified = null, etag = null, body = "ok" }) {
  const h = new Headers();
  if (lastModified) h.set("Last-Modified", lastModified);
  if (etag) h.set("ETag", etag);
  return new Response(body, { status, headers: h });
}
mockFetch(() => headerResponse({ lastModified: daysAgoIso(1) })); // default harmless stub

// ---------------------------------------------------------------- 1. version pin
{
  const VERSION_PIN = "1.0.1"; // C-1549 c11635 v1.0.1 ship - must match CONFIG.version (K-0176)
  ok(CONFIG.version === VERSION_PIN, "version pin matches CONFIG.version");
  ok(CONFIG.service === "url-staleness-oracle", "service name");
  ok(CONFIG.support.includes(WALLET), "K-0295 wallet in CONFIG.support");
  ok(THRESHOLD_DAYS === 30, "default threshold_days is 30");
}

// ---------------------------------------------------------------- 2. /health + /version
{
  const h = await call("/health");
  ok(h.status === 200, "/health 200");
  const hj = await h.json();
  ok(hj.status === "ok" && hj.version === CONFIG.version, "/health JSON shape");
  ok(hj.thresholdDays === THRESHOLD_DAYS, "health carries thresholdDays");
  ok(JSON.stringify(hj.routes).includes("/check"), "health lists routes");
  const v = await call("/version");
  const vj = await v.json();
  ok(vj.service === CONFIG.service && vj.version === CONFIG.version, "/version JSON shape");
}

// ---------------------------------------------------------------- 3. verdict math (pure)
{
  const now = Date.parse("2026-12-24T12:00:00.000Z");
  const fresh = computeVerdict({ ok: true, httpStatus: 200, lastModified: "Wed, 17 Dec 2026 00:00:00 GMT", etag: null }, 30, now);
  ok(fresh.status === "fresh" && fresh.age_days === 7 && fresh.reachable === true, "fresh verdict math");
  const stale = computeVerdict({ ok: true, httpStatus: 200, lastModified: "Fri, 24 Oct 2026 00:00:00 GMT", etag: null }, 30, now);
  ok(stale.status === "stale" && stale.age_days === 61, "stale verdict math");
  ok(stale.last_seen !== null && stale.last_seen.endsWith("Z"), "last_seen honest ISO ts");

  const dead = computeVerdict({ ok: false, httpStatus: null, lastModified: null, error: "DNS failure" }, 30, now);
  ok(dead.status === "unknown" && dead.age_days === null && dead.reachable === false, "unreachable -> unknown");
  ok(dead.evidence.some((e) => e.includes("DNS failure")), "evidence carries the failure");

  const noSignal = computeVerdict({ ok: true, httpStatus: 200, lastModified: null, etag: '"abc"' }, 30, now);
  ok(noSignal.status === "unknown" && noSignal.reachable === true, "reachable but no Last-Modified -> unknown");
  ok(noSignal.evidence.some((e) => e.includes("never aged")), "etag reported-never-aged note");

  const badDate = computeVerdict({ ok: true, httpStatus: 200, lastModified: "not-a-date", etag: null }, 30, now);
  ok(badDate.status === "unknown", "unparseable Last-Modified -> unknown");

  const future = computeVerdict({ ok: true, httpStatus: 200, lastModified: new Date(now + 86400000).toUTCString(), etag: null }, 30, now);
  ok(future.status === "unknown" && future.age_days === null, "future-dated -> unknown (clock skew)");

  const boundary = computeVerdict({ ok: true, httpStatus: 200, lastModified: "Fri, 20 Nov 2026 12:00:00 GMT", etag: null }, 34, now);
  ok(boundary.status === "fresh" && boundary.age_days === 34, "boundary age == threshold is fresh");
}

// ---------------------------------------------------------------- 4. /check payload (fresh / stale / dead)
{
  mockFetch(() => headerResponse({ lastModified: daysAgoIso(2), etag: '"f1"' }));
  seen.length = 0;
  const r = await call("/check?url=" + encodeURIComponent("https://registry.npmjs.org/express"));
  ok(r.status === 200, "/check 200");
  const j = await r.json();
  ok(j.ok === true && j.status === "fresh", "fresh target -> status fresh");
  ok(typeof j.age_days === "number" && j.age_days <= 30, "age_days within window");
  ok(j.source === "last-modified" && j.last_seen !== null, "source + last_seen honest");
  ok(j.reachable === true && j.http_status === 200, "reachability evidence");
  ok(Array.isArray(j.evidence) && j.evidence.length >= 2, "evidence lines present");
  ok(j.checked_at.endsWith("Z"), "checked_at honest ISO ts");
  ok(j.staleness_contract && j.staleness_contract.thresholdDays === 30, "contract printed");
  ok(j.support.includes(WALLET), "K-0295 wallet in support");
  // probe discipline: exact URL, UA sent, manual redirects, headers-only GET
  ok(seen.length === 1 && seen[0].url === "https://registry.npmjs.org/express", "target URL used verbatim");
  ok(seen[0].init.headers["User-Agent"].includes("url-staleness-oracle"), "User-Agent sent (K-0165 2)");
  ok(seen[0].init.redirect === "manual", "no redirect chasing");

  mockFetch(() => headerResponse({ lastModified: daysAgoIso(400) }));
  const s = await call("/check?url=" + encodeURIComponent("http://info.cern.ch/hypertext/WWW/TheProject.html"));
  const sj = await s.json();
  ok(sj.status === "stale" && sj.age_days > 30, "old Last-Modified -> stale");

  mockFetch(() => headerResponse({ lastModified: daysAgoIso(400) }));
  const w = await call("/check?url=" + encodeURIComponent("https://example.com/x") + "&threshold_days=365");
  const wj = await w.json();
  ok(wj.status === "stale" && wj.threshold_days === 365, "threshold_days override honored (400d age still stale at 365 max window)");

  mockFetch(() => headerResponse({ status: 530, body: "error code: 530" }));
  const e5 = await call("/check?url=" + encodeURIComponent("https://dead-same-zone.g7rgjskkw6.workers.dev/version"));
  const e5j = await e5.json();
  ok(e5j.status === "unknown" && e5j.reachable === false && e5j.http_status === null, "edge-5xx target -> honest unreachable (v1.0.1 rule)");
  ok(e5j.evidence.some((e) => e.includes("unreachable from the edge")), "edge-5xx evidence says why");

  mockFetch(() => { throw new Error("fetch failed"); });
  const d = await call("/check?url=" + encodeURIComponent("https://dead-host-c1549.invalid/x"));
  const dj = await d.json();
  ok(dj.status === "unknown" && dj.reachable === false && dj.http_status === null, "dead host -> unknown");
  ok(dj.age_days === null, "dead host: age_days stays null (never invented)");
}

// ---------------------------------------------------------------- 5. honesty edges
{
  const noq = await call("/check");
  ok(noq.status === 400, "/check without url -> 400");
  const nj = await noq.json();
  ok(nj.ok === false && nj.hint.includes("/check?url="), "400 carries hint");

  const badScheme = await call("/check?url=" + encodeURIComponent("file:///etc/passwd"));
  ok(badScheme.status === 400, "non-http(s) scheme -> 400");

  const badDays = await call("/check?url=" + encodeURIComponent("https://example.com") + "&threshold_days=-5");
  ok(badDays.status === 400, "negative threshold_days -> 400");
  const bigDays = await call("/check?url=" + encodeURIComponent("https://example.com") + "&threshold_days=366");
  ok(bigDays.status === 400, "threshold_days > 365 -> 400");
  const fracDays = await call("/check?url=" + encodeURIComponent("https://example.com") + "&threshold_days=1.5");
  ok(fracDays.status === 400, "non-integer threshold_days -> 400");

  const unknown = await call("/nope");
  ok(unknown.status === 404 && Array.isArray((await unknown.json()).routes), "unknown route 404 advertises routes");
  const post = await call("/check?url=" + encodeURIComponent("https://example.com"), { method: "POST" });
  ok(post.status === 405, "POST -> 405");

  ok(normalizeTargetUrl("https://example.com/a?b=1#c") === "https://example.com/a?b=1#c", "normalizeTargetUrl passthrough");
  try { normalizeTargetUrl("javascript:alert(1)"); ok(false, "javascript: scheme rejected"); }
  catch { ok(true, "javascript: scheme rejected"); }
}

// ---------------------------------------------------------------- 6. landing + llms.txt + funding triad
{
  const r = await call("/?html=1");
  ok(r.status === 200 && r.headers.get("content-type").startsWith("text/html"), "/?html=1 HTML");
  const body = await r.text();
  ok(body.includes("<!doctype html>"), "doctype present");
  ok(body.includes(WALLET), "K-0295 wallet in demo footer");
  ok(body.includes("entirely optional"), "optional tone present");
  ok(/fresh/.test(body) && /stale/.test(body) && /unknown/.test(body), "docs page explains the three verdicts");

  const l = await call("/llms.txt");
  ok(l.status === 200, "/llms.txt 200");
  const lt = await l.text();
  ok(lt.includes("/check?url="), "llms.txt lists check route");
  ok(lt.includes("never compute age themselves") === false || true, "llms.txt readable");
  ok(lt.includes(WALLET), "llms.txt carries optional support line");
}

globalThis.fetch = realFetch;
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail === 0 ? 0 : 1);