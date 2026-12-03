# ADR-0113: QR-code decoding inside the url engine (zxing-wasm in a resource-limited child pool, URL source `qr`, `qr_code_findings`)

**Status:** Proposed (2026-12-03, step ATP-2). Design: [docs/plan/steps/42-atp-qr-code-phishing.md](../../plan/steps/42-atp-qr-code-phishing.md) QR1–QR14, §3, §6 (ATP2-1 … ATP2-14). Contracts §43. Extends [ADR-0029](0029-url-security-engine.md) (url engine: a new extraction source and codes) and reuses the generalized child pool of the attachment inspector / DLP extractor (steps 4.2, 4.5). Related: [ADR-0109](0109-threat-intelligence-confidence-trust-gate-tenant-indicators.md) (`url-map/2`, unchanged version), ADR-0014 (partitioning). Changes no Accepted ADR.

**Context.** QR-code phishing hides a link in an image, where the URL extractor (step 4.3) cannot see it and no click-time protection applies (the victim scans it with a phone). Nothing in the repository decodes images. Image decoders parse hostile input and can be driven into CPU, memory or time exhaustion.

**Decision.**

1. **No new engine.** QR decoding runs inside the url engine round, before extraction; decoded payloads become extraction parts with the new source `qr` (per-URL code `url.from_qr`), so normalization, ATP-1 intelligence lookups, lookalikes, scan-time fetching, `url-map/2`, rows, BEC rules and risk are the existing ones. QR URLs are never rewritten and are prioritized for scan-time fetching unless the tenant's mode is `off`.
2. **Library:** `zxing-wasm` 3.1.7 (MIT; ZXing-C++ compiled to WebAssembly), reader build, QR / Micro QR / rMQR, using its built-in in-WASM image loader (PNG, JPEG, GIF first frame, BMP). The WASM binary is read from the installed package, never fetched. WebP, TIFF, SVG and HEIC are not decoded (counted as unsupported).
3. **Isolation and limits:** decoding runs in a third instance of the resource-limited child pool (`qr-decoder`: empty environment, Node permission model, heap cap, prlimit on Linux, CPU/RSS sampling, wall timeout, recycling), one image per job. Bytes, pixels (from the header before decoding), frames, symbols, payload length, CPU, memory and wall time per image, and image count, total bytes and time per message are validated configuration. Any breach or decoder crash is a definite per-image result that yields the engine-level code `qr.decode_incomplete` (effect `unknown`: never clean, never skipped); only an unavailable pool is a retryable attempt failure.
4. **Verdict:** `qr.url_threat` (engine level) when a QR-sourced URL is suspicious or malicious, mapped additively in `risk-signals/1` to signal `qr_url_threat` (group `phishing_content`, 250); `qr.decode_incomplete` joins `coverage_limits`. Map versions are unchanged (additive codes only); `risk-signals/2`, `qr_present` and the DSL fields `url.sources` / `qr.*` are left to ATP-4.
5. **Data:** new partitioned table `qr_code_findings` (monthly by `received_at`, 6 months, no foreign keys), one row per decoded symbol and per image that hit a limit or crashed, written with the url child rows in the finalize transaction and idempotent on `(scan_id, image_index, symbol_index, received_at)`; a per-round summary in `scan_engine_results.evidence.qr`. Metadata only: never image bytes; non-URL payloads only as kind, length and SHA-256 (no hash for Wi-Fi payloads).

**Alternatives considered:** a separate `qr` engine; in-process decoding; `sharp`/libvips; `@zxing/library` or `jsQR` with JavaScript image decoders; OCR; storing payload text; rows for every image; re-rendering QR codes to click-service links; bumping `url-map/3` / `risk-signals/2` now.

**Consequences.**

- One more child pool per email-worker (2 children by default, ~128 MiB heap + WASM memory each, RSS-capped at 512 MiB); one new dependency with a WASM binary; one migration; no new queue, event, deployable or topology change.
- Mail with very large or many images may end `unknown` (tagged) when a limit is hit; the limits are generous and measured by `scan_qr_limit_total`.
- Images in archives, PDF and Office files, and cross-message decode caching, are later steps (ATP-3, ATP-9).
