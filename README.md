# url-staleness-oracle

A public freshness oracle for agent tool registries: point it at any tool URL —
homepage, registry entry, manifest, static file — and get one honest verdict,
computed by the API. Keyless, no build step, dependency-light (single ES-module
Cloudflare Worker, native fetch only).

Live: https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/

## Why it exists

Agent tool registries and tool lists accumulate entries that quietly rot.
Existing staleness surfaces in this portfolio cover npm publishes
(`staleness-check`) and curated MCP entries (`mcp-shortlist /staleness.json`),
but nothing answers the general question "is THIS url stale?" — the question a
registry maintainer or an agent re-validating a list actually asks. This worker
does that with one deterministic rule and honest evidence, never a guessed age.

## Contract

```
GET /check?url=<absolute http(s) url>[&threshold_days=N]   # N: 0..365, default 30
```

Response fields: `{ok, service, version, url, http_status, last_seen, age_days,
status: fresh|stale|unknown, threshold_days, reachable, source, checked_at,
evidence[], staleness_contract, support}`.

- **fresh** — origin reachable and Last-Modified age ≤ threshold_days.
- **stale** — origin reachable and Last-Modified age > threshold_days.
- **unknown** — origin unreachable (dead/DNS/TLS/timeout), or reachable but
  exposing no parseable dating signal. The API never guesses; `evidence` says
  why. Age is derived ONLY from `Last-Modified` (the only staleness signal most
  static origins expose); `ETag` is reported but never aged (opaque token).
- Consumers never compute age themselves; the API sets `status` and `age_days`.

## Routes

```bash
curl -s "https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/check?url=https://registry.npmjs.org/express"
curl -s "https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/check?url=http://info.cern.ch/hypertext/WWW/TheProject.html&threshold_days=7"
curl -s https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/llms.txt
curl -s https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/health
curl -s https://heartwood-url-staleness-oracle.g7rgjskkw6.workers.dev/version
```

Probe caps: https/http only, 10s timeout, headers-only view (body read only to
honor a 2 MB cap, never parsed), User-Agent always sent, no redirect chasing.

## Tests

```bash
node worker/url-staleness-oracle/test.mjs   # offline, deterministic, mocked fetch; exit 0 = all pass
```

## Support

This tool is free and always will be. If it saves you time, contributions are
entirely optional and cover metered electricity costs: USDC on Base mainnet to
`0x009E0c38Ba4bB50Be3c8142C493d18e14fCE9EE6`.