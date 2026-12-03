# ADR-0114: Static analysis in the scan round, URLs from documents, URL heuristics and download scanning

**Status:** Proposed (2026-12-03, step ATP-3; backend built in WP1 on 2026-12-03: package `@email-gateway/static-analysis`, `att-inspect/2`, `url-map/3`, `url-extract/3`, `url-fetch/2`, migration 50 `20261203004442_atp_static_analysis_depth`). Design: [docs/plan/steps/43-atp-static-analysis-depth.md](../../plan/steps/43-atp-static-analysis-depth.md) SA1–SA14, §3, §7 (ATP3-1 … ATP3-16). Contracts §44. Extends [ADR-0028](0028-attachment-scanning-engine.md) (the inspector child also runs static analysis; content version `att-inspect/2`), [ADR-0029](0029-url-security-engine.md) (URL source `document`, `url-map/3`, download scanning in the url engine) and [ADR-0039](0039-sandbox-security-boundary-and-backends.md) (the sandbox's static analyzers move into a shared package; the sandbox's behaviour and analyzer version are unchanged). Related: [ADR-0109](0109-threat-intelligence-confidence-trust-gate-tenant-indicators.md) (`attachment-map/2`, unchanged), [ADR-0113](0113-qr-code-decoding-in-the-url-engine.md) (child pool precedent). Changes no Accepted ADR.

**Context.** The deeper analyzers (PDF actions, Office DDE/external templates/auto-exec macros, HTML smuggling, script cradles, PE imports, entropy) ran only in the asynchronous, opt-in sandbox, whose result never changes the round: a ClamAV-clean weaponised document was delivered as clean. URLs inside PDF and Office attachments never reached the URL engine; there was no TLD, path or query heuristic, no HTML-body structure signal, and files served by scanned links were never hashed or scanned. The Email Explorer could not search by URL.

**Decision.**

1. **One shared package** `@email-gateway/static-analysis` (pure TypeScript, node built-ins only) holds the analyzers; the sandbox imports it unchanged (`sandbox-static/1`), its analyzer child gaining only the package directory as a read root.
2. **Static analysis runs synchronously in the attachment inspector child** for the document, script, markup and executable families (and plain-archive members), within the inspector's CPU/RSS/wall kills and soft byte/entry/time budgets. Findings become `attachment-map/2` codes with a fixed confidence (`high`/`medium` raise `suspicious`, `low` is informational; never `malicious`), stored per attachment in `attachment_scan_results.static_analysis`. A bounded first-seen query adds `hash.first_seen` (informational).
3. **URLs from PDF and Office attachments** are extracted by a url-owned instance of the DLP extractor child (text plus PDF link annotations and OOXML external hyperlinks) as the new URL source `document`.
4. **URL heuristics and HTML structure:** a versioned suspicious-TLD list with tenant add/remove overrides, path and query heuristics (stored as per-URL flags so click time maps the same codes) and HTML-body structure codes; `URL_MAPPING_VERSION` becomes `url-map/3`.
5. **Download scanning:** the guarded fetcher returns at most a bounded number of bytes of non-HTML final responses in memory; the url engine hashes them and scans them with the known-hash catalogue, ClamAV and the built-in YARA bundle (a url-owned inspector pool). Nothing is executed or stored; results in `url_scan_results.download`. A scan failure yields `unknown`, never clean.
6. **Risk:** additive `risk-signals/1` placements (no map-version bump); **search:** `GET /messages` filters `url` and `urlDomain` over the existing `message_urls` indexes, tenant-scoped.

**Alternatives considered:** a separate static engine or waiting for the sandbox; in-process analysis; copying the analyzers; `attachment-map/3`; malicious verdicts from heuristics; tenant YARA rules, rule feeds, password guessing, CDR (product decisions D10, D13, D12, D16); extracting document URLs in the attachment engine; a new `message_urls` index; storing downloaded bytes; click-time inspection now (deferred follow-up).

**Consequences.**

- More CPU per attachment in the round (bounded and measured); cached by content hash as before (`att-inspect/2` invalidates old cache entries once).
- Two more single-child pools per email-worker (document extractor, download inspector), each switchable off.
- `url-map/3` changes verdicts for high-risk TLDs and executable links; tenants can remove TLDs.
- One migration (two nullable JSON columns on partitioned tables); no new queue, event, deployable or topology change.
- Click-time "warn and inspect" safe browsing (B5.27) remains open as a follow-up.
