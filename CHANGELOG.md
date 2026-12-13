# Changelog

All notable changes to SentinelScope. The format follows
[Keep a Changelog](https://keepachangelog.com/) loosely; versions are
the package versions in `pyproject.toml`. Entries for 1.1.0–1.5.0
summarize the behavior shipped in those releases as documented in the
README and covered by the test suite.

## [1.6.0] — quality and measured accuracy

### Added
- **Synthetic benchmark** (`benchmarks/`): 164 hand-labeled cases
  across headers, CSP, HSTS, cookies, CORS, redirects, HTML/SRI,
  cache/compression, exposed files, DNS (SPF/DMARC/CAA), TLS and
  simulated certificates. `benchmarks/run_benchmarks.py` computes
  TP/FP/FN/TN, precision, recall and F1 per category and overall;
  `benchmarks/BENCHMARKS.md` carries the real numbers, the known-gap
  false negatives, the methodology and the limits of the measurement.
- **Unified confidence model**: every finding now carries
  `confidence` (`confirmed` / `likely` / `needs-review`),
  `confidence_reason` and `verification` (how to confirm or refute
  it), assigned centrally by finding id in `findings.py`. Emitted in
  JSON, HTML, SARIF and the terminal output. Unknown finding ids
  default to `needs-review` instead of claiming certainty.
- **Configurable resource limits**: `--timeout` (per-request seconds,
  default 10, max 60) and `--max-body-bytes` (main page body cap,
  default 262144, 1024–16777216), also as `timeout` / `max_body_bytes`
  config keys. All other caps are documented in the README.
- Edge-case test suite (`tests/test_quality.py`): malformed,
  duplicate and huge headers; simulated timeouts, connection
  refusals, malformed HTTP responses, oversized headers/bodies and
  gzip expansion; malformed sitemaps, sitemap gzip bombs and XML
  entity expansion; invalid config values; benchmark integrity.

### Changed
- Repeated `Content-Security-Policy` headers are graded as separate
  policies with intersection semantics (a weakness counts only when
  every policy allows it), instead of last-header-wins. A repeated
  `Strict-Transport-Security` header now follows RFC 6797 (first
  occurrence wins). Other repeated fields are comma-joined per HTTP
  rules; `Set-Cookie` stays a list.
- An empty `frame-ancestors;` directive no longer counts as
  clickjacking protection.
- Cookie grading now checks the SameSite value: `SameSite=None`
  without `Secure` and unrecognized SameSite values are flagged.
- The exposed-`.env` content check requires a `KEY=value` line, so
  prose or an HTML comment containing `=` is no longer flagged.
- The exposed-file probes and DNS queries now use the same
  per-request `--timeout` as everything else (default 10 s; they
  previously had fixed 6 s / 5 s timeouts).
- Decompressed response bodies respect the caller's byte cap (they
  could previously expand to 256 KiB regardless), sitemap gzip
  expansion is capped at 16 MiB, and HTML findings are capped at 200
  distinct findings per page with an explicit truncation note.
- JSON schema stays version 1: the confidence fields are additive.
  Pre-1.6.0 reports still load for `--diff`/`--monitor`, render in
  HTML/SARIF (their findings normalize to `needs-review`), and diff
  against new reports by the same `(id, detail)` identity as before.

## [1.5.0] — parallelism, badge, monitor, config, interactive HTML

### Added
- Parallel batch scanning with `--concurrency` (default 4, hard cap
  16, `1` = sequential); results keep input order and one target's
  failure is an isolated error entry.
- SVG score badge (`--badge`, `--badge-label`): locally generated,
  self-contained, grey "no score" instead of a fake 0 when every
  target errored.
- Monitor mode (`--monitor`, `--alert`, `--monitor-accept`) for
  cron/CI: baseline on first run, alert only on a serious regression,
  baseline updated only after a clean run, atomic writes.
- TOML config file (`--config`) for the common options with strict
  validation; CLI flags override it; `--i-am-authorized` deliberately
  cannot be set there. Needs Python 3.11+ (`tomllib`).
- Versioned JSON reports (`"schema_version": 1`); pre-1.5.0 reports
  without the field are still accepted by `--diff`/`--monitor`, a
  newer schema is refused rather than misread.
- Interactive HTML report: severity filter buttons with counts and
  text search, one self-contained file, everything visible with
  JavaScript off.

## [1.4.0] — diff, DNS and certificate analysis

### Added
- `--diff previous.json`: new/fixed/remaining findings per target,
  severity changes and score change, in the terminal and embedded in
  JSON/HTML; exit 1 on a serious regression (new or worsened
  high/critical finding, a target that now errors, or a score drop
  of 10+).
- DNS posture checks over DNS-over-HTTPS: SPF (`+all`/`?all`/`~all`,
  duplicates, deprecated `ptr`, more than 10 lookup mechanisms),
  DMARC (missing, duplicates, `p=none`, partial/invalid `pct=`,
  `sp=none`) and CAA (missing, malformed, no `issue`/`issuewild`).
  `--no-dns` skips them, `--doh-url` changes the resolver; a failed
  lookup is an info note and never aborts the scan.
- Deeper TLS leaf-certificate analysis with a built-in ASN.1 DER
  reader: SANs and hostname coverage (wildcard rules included),
  issuer, validity over 398 days, weak signature algorithms
  (MD5/SHA-1), weak keys (RSA under 2048 bits, EC under P-256), and
  chain issuer/subject linkage when the presented chain is available
  (Python 3.13+ `get_verified_chain()`).

## [1.3.0] — batches, sitemaps, redirect chains, CI/SARIF

### Added
- Multi-URL batch scans with a worst-first comparison summary;
  `--max-urls` (default 20, hard cap 100), duplicates dropped,
  extras counted as truncated.
- `--sitemap` URL discovery: urlset and sitemap index (followed one
  level, at most 5 children), gzipped sitemaps accepted.
- Redirect-chain reporting: hops followed manually and listed;
  HTTPS→HTTP downgrade is high, loops and chains still redirecting
  after 10 hops are medium, chains over 5 hops are low; redirects to
  non-HTTP(S) schemes are flagged and never followed.
- CI gating with `--fail-on <severity>` and SARIF 2.1.0 export
  (`--sarif`) with one rule per finding type and failed batch targets
  as tool execution notifications.
- Cache and compression notes (info only, no score impact):
  missing/shared-cacheable `Cache-Control` on apparently sensitive
  responses, excessive cache lifetimes, uncompressed compressible
  bodies, compressed responses without `Vary: Accept-Encoding`.

## [1.2.0] — CSP/HSTS/CORS/TLS analysis and SRI

### Added
- Content-Security-Policy value analysis: `unsafe-inline` /
  `unsafe-eval` in script sources (nonce/hash/`strict-dynamic`
  mitigation recognized), `*`/scheme/`data:` script sources, missing
  `default-src`/`object-src`/`base-uri` with fallback rules applied,
  wildcard `frame-ancestors`, report-only policies.
- HSTS value analysis: missing/short/`0` `max-age`, missing
  `includeSubDomains`, `preload` absent (info) or claimed without
  meeting the preload requirements.
- Policy-header value grading: COOP/COEP/CORP presence and weak
  values, Referrer-Policy strength, Permissions-Policy wildcard
  allowlists on sensitive features, non-`nosniff`
  X-Content-Type-Options, ineffective X-Frame-Options values.
- CORS reflection probe: one extra GET with a probe `Origin` header
  detects servers that echo arbitrary origins, especially with
  credentials; `null` origin and missing `Vary: Origin` graded.
- TLS grading from the negotiated parameters: protocol version, weak
  cipher, certificate expiry windows, not-yet-valid and apparently
  self-signed certificates.
- Static HTML checks: mixed content on HTTPS pages (active vs
  passive) and missing/malformed Subresource Integrity on
  cross-origin scripts and stylesheets.

## [1.1.0] — header and cookie accuracy

### Changed
- Header checks became value-aware and case-insensitive, with
  duplicate `Set-Cookie` headers each checked and cookie flag words
  inside a cookie value no longer counted as attributes.
- CSP `frame-ancestors` is accepted as clickjacking protection in
  place of `X-Frame-Options`.
- Exposed-file probes became content-checked, so SPA fallbacks
  returning HTTP 200 HTML are not flagged as leaked `.env`/`.git`
  files.
- README claims toned down to what the checks actually verify.
