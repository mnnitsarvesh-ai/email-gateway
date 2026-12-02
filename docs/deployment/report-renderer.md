# report-renderer: assistant report PDF (step AI-7b)

The `report-renderer` deployable turns a stored AI assistant report (the byte-identical HTML that **Download HTML** serves) into a PDF for **Download PDF**. Design: [note 41](../plan/steps/41-assistant-report-pdf.md) (I32–I35, D1, D2, §4.1, §4.6), decision record [ADR-0112](../architecture/adr/0112-assistant-report-pdf-isolated-renderer.md), runbook [assistant.md → Report PDF](../runbooks/assistant.md#report-pdf), alerts [`report-renderer.rules.yml`](../../infrastructure/monitoring/rules/report-renderer.rules.yml).

The api calls it lazily on the first PDF download of a report and caches the result next to the HTML object in the mail bucket (design D2); report generation, viewing, Download HTML and report e-mails never depend on it. While it is down the PDF route answers `503 assistant_report_pdf_unavailable`.

## Isolation model (I33)

| Control            | How                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No data credential | At start the process refuses (exit, `ConfigValidationError` naming only the keys) any non-empty `DATABASE_URL`, `DATABASE_READ_URL`, `REDIS_URL`, `CLICK_DATABASE_URL` or key with the prefix `S3_`, `RABBITMQ_`, `ASSISTANT_`, `AUTH_`, `MYSQL_`, `ARCHIVE_`, `URL_TOKEN_`, `URL_CACHE_`, including each `<KEY>_FILE`. Its only secret is the bearer token, which protects its CPU and grants no data.                                                                                                     |
| JavaScript off     | Every render runs in a fresh incognito context with `javaScriptEnabled: false`, `acceptDownloads: false`, `serviceWorkers: 'block'`, no permissions, `bypassCSP: false`, A4 viewport 794 × 1123, `en-US`, UTC, light, reduced motion. The context is always closed.                                                                                                                                                                                                                                         |
| No network         | The context router fulfils only the first navigation to `https://report-render.invalid/report.html` from memory with the verified bytes and aborts every other request (counted, `x-report-render-blocked-requests`). Chromium flags: `--host-resolver-rules=MAP * ~NOTFOUND`, `--proxy-server=http://127.0.0.1:9`, `--proxy-bypass-list=<-loopback>`, QUIC/background/component/sync/domain-reliability/breakpad/pings off, no non-proxied WebRTC UDP.                                                     |
| Network peer = api | Compose: the internal network `report-render`, whose only other member is the `api` service; no published port. Kubernetes: a NetworkPolicy with ingress from the `api` and `api-assistant` pods (and Prometheus) on 3095 and **no egress at all** (not even DNS).                                                                                                                                                                                                                                          |
| Process            | Non-root (1000), read-only root, `/tmp` tmpfs / memory emptyDir (Chromium's profile), all capabilities dropped, no new privileges, seccomp RuntimeDefault (Kubernetes), 1 CPU / 1 GiB, pids 128. Chromium's own sandbox is used when the kernel allows unprivileged user namespaces (probed at the first launch, reported in readiness as `chromiumSandbox`), else `chromiumSandbox: false` with these container controls. Chromium's environment: `PATH`, `HOME=/tmp`, `TMPDIR=/tmp`, `LANG=C.UTF-8` only. |
| Logs and metrics   | Logs carry the request id, outcome code, HTML and PDF byte sizes, pages, duration, blocked-request count and browser restarts — never HTML, header text, the token or PDF bytes. Metrics have no organization label.                                                                                                                                                                                                                                                                                        |

The renderer shares only the url-browser-worker's **image recipe** (one Chromium stack, the same pinned headless shell); it shares no process, container, network, broker user or configuration with url-browser-worker or the sandbox runners.

## Contract `report-render/1` (summary)

Normative text: design [§4.1](../plan/steps/41-assistant-report-pdf.md#41-renderer-http-contract-report-render1). `POST /v1/render/pdf` with `Authorization: Bearer <REPORT_RENDER_TOKEN>` (compared in constant time), `Content-Type: application/json`, optional `x-request-id` (≤ 128 of `[A-Za-z0-9._:-]`), strict body `{ v: 1, htmlBase64, sourceSha256, header: { title ≤ 200, period ≤ 200, generated ≤ 64 } }`. The decoded bytes must be valid UTF-8 and hash to `sourceSha256`.

- `200 application/pdf` with `x-report-render-version: report-render/1`, `x-report-render-pages`, `x-report-render-source-sha256` (the echo the api checks), `x-report-render-blocked-requests`, `x-report-render-chromium`.
- Errors `{ code, message }` (fixed messages, no request data): `400 render_invalid_request`, `401 render_unauthorized`, `413 render_html_too_large | render_pdf_too_large | render_too_many_pages`, `422 render_source_mismatch`, `503 render_busy` (`Retry-After: 5`) | `render_not_ready`, `504 render_timeout`, `500 render_failed`.
- Output: A4, print media, backgrounds, margins 18/16/12/12 mm, tagged, no outline; header "title … period", footer "Generated … · Page x of y" (8 px system font, `#52514e`, sanitized and escaped values, no image, no URL). Chromium fills the page numbers with JavaScript disabled (verified by the integration test).
- Other routes: `/health/live`, `/health/ready` (ready after the first successful browser launch; details `chromiumSandbox`, `browserVersion`, `rendersSinceLaunch`), `/metrics`.

## Configuration keys

| Key                                     | Service       | Default    | Rule                                                                                                          |
| --------------------------------------- | ------------- | ---------- | ------------------------------------------------------------------------------------------------------------- |
| `ASSISTANT_REPORT_PDF_ENABLED`          | api           | `true`     | boolean; with an empty `REPORT_RENDER_URL` the feature is off                                                 |
| `REPORT_RENDER_URL`                     | api           | `''`       | `http(s)://host[:port]`; `.env` `http://127.0.0.1:3095`, Compose and Kubernetes `http://report-renderer:3095` |
| `REPORT_RENDER_TOKEN`                   | api, renderer | —          | secret, ≥ 32 characters (`<KEY>_FILE` supported); `.env.example` `__GENERATE__`                               |
| `REPORT_RENDER_TIMEOUT_MS`              | api           | `35000`    | 5 000–120 000, above the renderer's job timeout                                                               |
| `ASSISTANT_REPORT_PDF_MAX_BYTES`        | api           | `20971520` | 1 MiB–50 MiB                                                                                                  |
| `REPORT_RENDER_HTTP_PORT`               | renderer      | `3095`     | port                                                                                                          |
| `REPORT_RENDER_CONCURRENCY`             | renderer      | `2`        | 1–8 renders at once                                                                                           |
| `REPORT_RENDER_QUEUE_MAX`               | renderer      | `8`        | 0–64 waiting (FIFO); beyond: `503 render_busy`                                                                |
| `REPORT_RENDER_JOB_TIMEOUT_MS`          | renderer      | `30000`    | 5 000–110 000, navigation + PDF; past it `504 render_timeout` and a browser restart                           |
| `REPORT_RENDER_MAX_HTML_BYTES`          | renderer      | `2097152`  | 64 KiB–4 MiB decoded; the HTTP body limit of this route is ⌈× 4/3⌉ + 16 KiB                                   |
| `REPORT_RENDER_MAX_PDF_BYTES`           | renderer      | `20971520` | 1 MiB–50 MiB                                                                                                  |
| `REPORT_RENDER_MAX_PAGES`               | renderer      | `200`      | 1–1000                                                                                                        |
| `REPORT_RENDER_MAX_RENDERS_PER_BROWSER` | renderer      | `100`      | 1–10 000; then the browser restarts between renders                                                           |

The renderer also reads `NODE_ENV`, `APP_ENV`, `LOG_LEVEL`, `SERVICE_VERSION` and `HTTP_HOST` (default `127.0.0.1`; containers set `0.0.0.0`). Existing `.env` files: append the step AI-7b block of `.env.example` and generate the token once (`node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"` written straight into `.env`, never printed elsewhere). `pnpm env:init` generates it for new files.

## Docker Compose

Service `report-renderer` in profile `apps`, image `email-gateway/report-renderer:local` built from `infrastructure/docker/url-browser-worker.Dockerfile` with `APP=report-renderer`. Build it **alone** (never in parallel with another image, never together with the analytics/observability profiles):

```bash
docker compose --profile apps build report-renderer
docker compose --profile apps up -d report-renderer
```

The `api` service joins the `report-render` network and gets `REPORT_RENDER_URL=http://report-renderer:3095`, the token and the PDF keys; it does **not** depend on the renderer. Container check (run once by WP1; kept for reuse):

```bash
# only the report-render network, no published port, read-only root, user 1000
docker inspect email-gateway-report-renderer-1 \
  --format '{{json .NetworkSettings.Networks}} {{json .HostConfig.PortBindings}} {{.HostConfig.ReadonlyRootfs}} {{.Config.User}}'
# from the api (when the api container runs on the current compose file):
docker compose exec api node -e "fetch('http://report-renderer:3095/health/ready').then(r=>r.text()).then(console.log)"
# without such an api container: a throwaway container on the same network
docker run --rm --network email-gateway_report-render node:22-bookworm-slim \
  node -e "fetch('http://report-renderer:3095/health/ready').then(r=>r.text()).then(console.log)"
# the renderer reaches nothing (internal network):
docker compose exec report-renderer node -e "fetch('https://example.com').then(()=>console.log('REACHED'),e=>console.log('blocked:',e.cause?.code??e.message))"
docker compose --profile apps stop report-renderer
```

## Host-run development

```bash
pnpm --filter @email-gateway/report-renderer dev     # tsc build, then scripts/dev.mjs
```

`scripts/dev.mjs` does **not** pass `../../.env` to the process (it holds the database, Redis, S3, broker, LLM and auth keys the renderer refuses): it reads `.env` itself, keeps only `REPORT_RENDER_*` (minus the api's `REPORT_RENDER_URL` / `REPORT_RENDER_TIMEOUT_MS`), `LOG_LEVEL`, `SERVICE_VERSION`, `NODE_ENV`, `APP_ENV` and `HTTP_HOST`, adds `PATH`, `HOME` and `PLAYWRIGHT_BROWSERS_PATH`, and starts `node --enable-source-maps dist/main.js` bound to `127.0.0.1:3095`. Chromium comes from the host Playwright cache of playwright-core 1.64.1 (`~/Library/Caches/ms-playwright/chromium_headless_shell-1248`, the cache the portal e2e uses; `node node_modules/playwright-core/cli.js install --only-shell chromium` inside `apps/report-renderer` installs it). The host-run api reaches it through `REPORT_RENDER_URL=http://127.0.0.1:3095`.

Limits (risk R4): host-run gives the in-process controls (JavaScript off, request router, caps, refused keys, Chromium flags) but **not** the network isolation, the read-only root or the resource limits; those are Compose/Kubernetes properties. Local development only.

Tests: `pnpm --filter @email-gateway/report-renderer test` (unit, fake Playwright) and `test:integration` (builds, then starts `dist/main.js` as a child process with a scrubbed environment, a random token and an ephemeral port, and renders with the host Chromium; part of the root `pnpm test:integration` chain). The report fixture `integration/fixtures/assistant-report.html.fixture` is regenerated from `@email-gateway/assistant` with `pnpm --filter @email-gateway/report-renderer run fixture:report` after a template change.

## Kubernetes

`infrastructure/kubernetes/base/report-renderer.yaml` (rendered with `kubectl kustomize` only; not applied): Deployment `report-renderer` (2 replicas, `maxUnavailable: 0`, non-root 1000, read-only root, `/tmp` memory emptyDir 256 Mi, no privilege escalation, capabilities dropped, seccomp RuntimeDefault, no service-account token, requests 250m / 512 Mi, limits 1 CPU / 1 Gi, readiness `/health/ready`, liveness and startup `/health/live`), ServiceAccount, ClusterIP Service on 3095, PDB (`minAvailable: 1`) and the NetworkPolicy above. Its explicit environment never uses the shared ConfigMap (that carries keys the renderer refuses).

| Object                                     | Keys                                                                                                              | Used by                                                                |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------- |
| Secret `email-gateway-report-render-token` | `token` (≥ 32 characters)                                                                                         | `report-renderer`, `api-assistant`, `api` (`REPORT_RENDER_TOKEN_FILE`) |
| ConfigMap `email-gateway-config`           | `ASSISTANT_REPORT_PDF_ENABLED`, `REPORT_RENDER_URL`, `REPORT_RENDER_TIMEOUT_MS`, `ASSISTANT_REPORT_PDF_MAX_BYTES` | `api`, `api-assistant` (envFrom)                                       |

The `api-assistant` NetworkPolicy allows TCP 3095 to the renderer pods (the PDF route is an assistant route and runs there). The `api` Deployment has no NetworkPolicy in the base (unrestricted egress), so it needs no change; an environment that adds one must allow TCP 3095 to `app.kubernetes.io/name: report-renderer`.

## Sizing

One render of a typical report (~70 KiB HTML, ~17 A4 pages) takes about 0.5 s on the host and 200–400 MiB of Chromium memory; a 2 MiB document with long tables can take several seconds. With `REPORT_RENDER_CONCURRENCY=2` per pod and a 1 GiB limit, two pods render 4 documents at once and queue 16; repeats are cache hits in the api and never reach the renderer. Scale replicas before raising the per-pod concurrency (memory). The image is ~1.8 GB as reported by Docker (Debian slim, Chromium headless shell with its Debian libraries and fonts; the url-browser-worker image is the same size).

## Build notes (WP1)

Recorded by WP1 on 2026-12-02 (verification and deviations; WP3 folds them into the design note's §12).

- **R2 verified: page numbers work with JavaScript disabled.** Chromium 156.0.8078.4 (headless shell of playwright-core 1.64.1) fills `<span class="pageNumber">` / `<span class="totalPages">` in `footerTemplate` with `javaScriptEnabled: false`; the integration test extracts the text with pdfjs-dist 4.10.38 and finds "Page 1 of N" on the first and "Page N of N" on the last page of the real assistant report fixture (17 pages), plus the header title and period. No pdf-lib fallback was needed; JavaScript stays off.
- **Deviation: abort code of navigation requests.** The design aborts every other request with `blockedbyclient`. For **navigation** requests (meta refresh, iframe, a second load of the document URL) Chromium then commits its own error page into the frame: a `<meta http-equiv=refresh>` replaced the whole report with `chrome-error://chromewebdata/` and the PDF printed an empty error page (found with the hostile-document probe). The router therefore aborts navigation requests with `aborted` (no error page, the document stays) and sub-resources with `blockedbyclient`. Both count as blocked; nothing is fetched either way (the hostile test's listener gets zero connections). Unit-tested in `render-job.test.ts`.
- **Deviation: the renderer NetworkPolicy also admits Prometheus on 3095.** The design names ingress from `api`/`api-assistant` only; the renderer alerts need the `/metrics` scrape, so the policy also admits the Prometheus pods of the `observability` namespace on 3095, as every other workload's policy does (a scraper cannot render without the token). Egress stays empty.
- **`api` NetworkPolicy.** The base has none for the `api` Deployment (only `api-assistant` has one), so only the `api-assistant` egress gained TCP 3095.
- **Body limit.** The route's own bounded body reader (⌈MAX_HTML × 4/3⌉ + 16 KiB) runs on the Express instance before Nest's global JSON parser, which keeps its default limit for every other route; a larger body is drained (at most 64 MiB more, then the socket is destroyed) and answered `413 render_html_too_large` with `Connection: close`.
- **Order of checks.** Token (401, before anything is parsed), body limit (413), content type / JSON / strict schema / base64 (400), decoded size (413), UTF-8 (400), SHA-256 (422), readiness (503 `render_not_ready`), admission (503 `render_busy`), render, output (`%PDF-` and at least one page → else 500, size → 413, pages ≤ max → else 413). A queued caller that disconnects leaves the queue; a running render whose caller disconnects closes its context (outcome `aborted` in logs and metrics, no response).
- **Additions.** Readiness details carry `rendersSinceLaunch`; `report_render_requests_total{outcome}` also has `aborted`; responses carry `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`; a 401 carries `WWW-Authenticate: Bearer`.
- **Page counter.** Counts `/Type /Page` not followed by a name character (`/Pages`, `/PageLabel` never count); Chromium/Skia writes uncompressed page dictionaries. Cross-checked against pdfjs `numPages` in the integration test.
- **Fixture.** The real report is a committed fixture (`integration/fixtures/assistant-report.html.fixture`, not `.html` so the formatter leaves its bytes alone), generated from `@email-gateway/assistant` with that package's synthetic fixtures by `scripts/generate-report-fixture.ts`, so the suite does not depend on the assistant package's build. It was generated while WP2 was changing the template; template v1 and v2 both render. Regenerate after WP2.
- **Image.** The Dockerfile's Prisma-generate step works unchanged for the renderer (`@email-gateway/common` brings the database package transitively); only the header comment changed. Built once, alone (`docker compose --profile apps build report-renderer`): `email-gateway/report-renderer:local`, 1.76 GB.
- **Container check (2026-12-02).** `docker compose --profile apps up -d --no-deps report-renderer` → healthy; `docker inspect`: networks `email-gateway_report-render` only, port bindings `{}`, read-only root, user `1000:1000`, `CapDrop [ALL]`, pids 128, memory 1 GiB, `no-new-privileges`; readiness `chromiumSandbox: false` (no unprivileged user namespaces under Docker's default seccomp profile; the container controls apply, as for url-browser-worker), Chromium 156.0.8078.4. The running `api` container predates this compose change (created before the api joined `report-render`) and was not recreated, so the api path was verified from a throwaway container on the same network (`docker run --rm --network email-gateway_report-render node:22-bookworm-slim …`): `/health/ready` 200, a render of the report fixture 200 `application/pdf`, 17 pages, `%PDF-`, SHA-256 echo equal, a wrong token 401. From inside the renderer `fetch('https://example.com')` fails with `EAI_AGAIN` (no route, no DNS out); writing to `/app` fails (read-only). The renderer's logs carry sizes and codes only (no title). The renderer container was stopped again; the api picks up `REPORT_RENDER_URL` and the `report-render` network at its next `docker compose --profile apps up -d api`.
