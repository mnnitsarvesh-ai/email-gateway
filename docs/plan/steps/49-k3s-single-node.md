# Step K3S-1: Single-machine k3s production deployment, backup/PITR and alert routing

**Status:** built locally on 2026-12-05 (WP1, WP2; nothing committed). Designed by the architect on 2026-12-05 on `0ec5e116` (14.1 committed). Product-owner decision 2026-12-05: **k3s single-node**. Fast lane, two work packages run in order (WP1 deploy, WP2 recover + alert). Closes the three first-production blockers of the [14.1 readiness report](../../audit/14.1-readiness-report.md) §8.1: B1 (DEP-01), B2 (DATA-04 / OPS-01), B3 (MON-01 remainder). ADRs [0121](../../architecture/adr/0121-single-node-k3s-topology.md) (topology) and [0122](../../architecture/adr/0122-single-node-backup-pitr-key-custody.md) (backup, PITR, key custody). No migration, no API contract change, no topology change (v20).

## 1. What exists (inspection at `0ec5e116`)

- `infrastructure/kubernetes/base`: 32 app Deployments plus the `db-maintenance` CronJob, written for AWS. The base has no data tier and no Postfix (Postfix on EC2, data in RDS/ElastiCache/Amazon MQ/OpenSearch, S3 through IRSA). Ingresses use `ingressClassName: nginx` and nginx annotations. NetworkPolicies allow ingress from the `ingress-nginx` namespace. Secrets come from External Secrets, mounted as files (`<KEY>_FILE`, `packages/config/src/load-config.ts`, which works for any key, so `S3_ACCESS_KEY_ID_FILE` works) and in a few places as `secretKeyRef` env. There are about 55 Secret names; `email-gateway-secrets` is mounted by 27 Deployments. Overlays `dedicated` and `saas` only change config and HPAs. The rendered `dedicated` overlay requests **20.8 CPU and 31.5 GiB** (limits 47.5 GiB) at base replica counts, which does not fit 16 cores.
- `docker-compose.yml` is the reference for the data tier and the mail edge: `mysql` + `mysql-replica` (GTID, CLONE seeding by `infrastructure/mysql/replica/setup-replica.sh`, accounts by the idempotent `infrastructure/mysql/init/01-users.sh`), `redis` (alias `redis-rspamd`), `redis-dkim` (ACL users, **no persistence by design**, refilled from MySQL by the api publisher), `rabbitmq` (+ `rabbitmq-init` = `node infrastructure/rabbitmq/init.mjs --users`), `rspamd`, `rspamd-outbound` (config directories rendered by their entrypoints), `clamav`, `opensearch` (profile `search`; required by the archive-worker `index`/`ediscovery` roles and the api archive search), `postfix` (inbound 25), `postfix-outbound` (587 submission, 25 connector relay, 10026/10027 reinjection; writes the maillog the delivery-worker tails), `postfix-notify` (local discard relay), and `db-migrate` (`migrations/cli.js check && prisma migrate deploy && partitioning/cli.js apply`) + `mysql-grants`.
- Monitoring: `infrastructure/monitoring/prometheus.yml` (Compose targets, 27 rule files, promtool tests in `infrastructure/monitoring/tests/`). Since ATP-9 there are a redis exporter and two mysqld exporters (`datastores.rules.yml`). Since 14.1 there are mail-path rules. There is no Alertmanager, no host, Postfix-queue or redis-dkim monitoring, and no backup.
- Existing tests read `infrastructure/kubernetes/**`: `apps/sandbox-controller/src/deployment/network-policy.test.ts` (fail-closed controller policy in every overlay file) and `apps/api/test/public-boundary.e2e.test.ts` (base Ingress paths). Both must stay green.

## 2. Decisions

### D1 Layout: one overlay, applied in phases

`infrastructure/kubernetes/overlays/single-node/` reuses `../../base` unchanged (patches only, no forked manifests) and adds new resources for the data tier and the mail edge. Sub-kustomizations are applied in this order by `scripts/deploy.sh`, each phase waiting for readiness before the next:

| Phase        | Directory     | Content                                                                                                                                                                                                                                                                                                                                                                  |
| ------------ | ------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `cluster`    | `cluster/`    | Namespaces `email-gateway` and `eg-monitoring`. k3s `HelmChartConfig` for Traefik: redirect web→websecure; `service.spec.externalTrafficPolicy: Local` so client IPs are kept. k3s `HelmChart` for cert-manager (pinned chart version, CRDs on). `ClusterIssuer` `letsencrypt-http01` (ACME email from `site.env`).                                                      |
| `data`       | `data/`       | StatefulSets: `mysql`, `mysql-replica`, `redis`, `redis-dkim`, `rabbitmq`, `opensearch`, `postfix`, `postfix-outbound`. Deployments: `rspamd`, `rspamd-outbound` (clamav comes from base). Services (plus `redis-rspamd` as an alias Service). Jobs: `mysql-replica-setup` and `rabbitmq-init`. Config files come from `infrastructure/**` through `configMapGenerator`. |
| `migrate`    | `migrate/`    | Job `db-migrate` (the Compose command, `email-gateway/db-migrate` image, migrator account), then Job `mysql-grants` (`01-users.sh` re-run, so the click/intel table grants exist).                                                                                                                                                                                       |
| `apps`       | `.` (root)    | `../../base` plus patches, `images:`, the config merge from `site.env`, Traefik Ingress patches, S3 static-key mounts, the namespace ingress NetworkPolicies, and the TLS component.                                                                                                                                                                                     |
| `monitoring` | `monitoring/` | WP2: Prometheus, Alertmanager, node-exporter, kube-state-metrics, blackbox-exporter, mysqld-exporter ×2, redis-exporter ×2.                                                                                                                                                                                                                                              |
| `backup`     | `backup/`     | WP2: CronJob `mysql-backup` and Deployment `binlog-shipper`.                                                                                                                                                                                                                                                                                                             |

- **Rendering:** `kubectl kustomize --load-restrictor LoadRestrictionsNone <dir>`, because the generators read the existing files under `infrastructure/{mysql,rabbitmq,rspamd,rspamd-outbound,redis-dkim,postfix*,monitoring}`. The alternative was to copy those files into the overlay, which forks them. `scripts/deploy.sh` pipes the render into `kubectl apply -f -` (`kubectl apply -k` cannot pass the flag).
- **Migrations before apps:** every install and upgrade runs `migrate` and waits for the Job to complete before `apps` is applied. On an upgrade, the Job is deleted and recreated with the new image tag. A failed Job stops the script, and the old app pods keep running. Rollback means re-applying the previous tag. Migrations are forward-only, so a rollback past a migration needs a restore (documented).
- **Rspamd config directories:** one ConfigMap per subdirectory (`local.d`, `override.d`, `maps`) plus the entrypoint, mounted at `/opt/rspamd/<dir>`. This works because the files in each directory are flat. No new image is needed.
- **Images:** a kustomize `images:` entry for every `email-gateway/*` image and every upstream image. The placeholders are `newName: registry.replace-per-environment.invalid/email-gateway/<name>` and `newTag: replace-with-release-tag`. Upstream images are pinned to the same tags as Compose (`mysql:8.4`, `redis:7.4-alpine`, `rabbitmq:4.1-management-alpine`, `rspamd/rspamd:3.12`, `opensearchproject/opensearch:2.19.3`, `clamav/clamav-debian:1.4`), with digests recommended in the guide. This addresses K8S-02. The check script fails on `:latest` in the render.

### D2 Data tier on one node

- **MySQL 8.4 writer + GTID replica**, two StatefulSets with local-path PVCs. The read/write split stays: `DATABASE_READ_URL` points at `mysql-replica`. Config is `infrastructure/mysql/conf.d/gateway.cnf` + `{primary,replica}/role.cnf`, plus a new overlay file `zz-production.cnf` loaded last:

  | Setting                          | Writer | Replica |
  | -------------------------------- | ------ | ------- |
  | `innodb_buffer_pool_size`        | 8G     | 4G      |
  | `max_connections`                | 400    | 200     |
  | `binlog_expire_logs_seconds`     | 604800 | –       |
  | `sync_binlog`                    | 1      | –       |
  | `innodb_flush_log_at_trx_commit` | 1      | –       |

  The replica keeps `super_read_only`. `binlog_expire_logs_seconds = 604800` (7 days) covers the 24 h full-backup gap plus shipper outages (D8). Seeding uses the existing `setup-replica.sh` as a Job: the replica container exits with 3707 after CLONE and Kubernetes restarts it, the same behaviour Docker relies on. Accounts come from `01-users.sh` (root and the per-account passwords come from the Secret `email-gateway-mysql`, and the replication password must be 32 characters or fewer).

- **DB connection budget (DATA-09):** each URL in the generated Secret carries `?connection_limit=N`:

  | Account                 | Limit |
  | ----------------------- | ----- |
  | api                     | 10    |
  | api-assistant           | 5     |
  | every other app account | 4     |
  | migrator                | 2     |

  The implementer checks how each app builds its pool. Where an app uses mysql2 directly (for example click-service), the equivalent pool key is set in that Deployment. The design note records the sum, which must stay at or below 60 % of `max_connections`.

- **Redis** (cache, rate limits, windows; AOF off, `maxmemory 1gb`, `allkeys-lru` only where Compose uses it) and **redis-dkim** (the existing entrypoint, no persistence). Neither holds state that needs a backup (D9).
- **RabbitMQ** single node with the rabbitmq.conf of the repo. Topology is declared by the apps and `init.mjs --users` (Job). Classic queues and quorum queues behave as in Compose.
- **OpenSearch** single node (required: the archive-worker `index` role and the api archive search). Heap 1 g, limit 2.5 Gi, `node.store.allow_mmap: false` (no host sysctl needed), security plugin disabled. Access is limited to api, api-assistant, archive-worker and archive-jobs by NetworkPolicy. This is a documented residual risk: in SaaS, Amazon OpenSearch FGAC replaces it. The base `ARCHIVE_SEARCH_*` password Secrets are still generated, and OpenSearch ignores them.
- **Not deployed:** ClickHouse (analytics profile, no app needs it), otel-collector (`OTEL_EXPORTER_OTLP_ENDPOINT` set empty; tracing belongs to step 10.3), MinIO (customer S3), and `postfix-notify` (D5).

### D3 Mail edge

- **Inbound `postfix`** StatefulSet (spool PVC) with **`hostPort: 25`**. hostPort through the k3s portmap CNI keeps the client source IP, which postscreen, rate limits and the policy service need. ServiceLB adds a DNAT pod hop, and its source IP preservation depends on `externalTrafficPolicy`. `SMTP_ADAPTER_HOST=smtp-adapter`. TLS uses the cert-manager or BYO certificate of `mx` (D4), mounted at the `POSTFIX_TLS_*` paths. This addresses TLS-01, with no snakeoil.
- **`postfix-outbound`** StatefulSet with `hostPort: 587` (submission). The connector relay listener (25, IP-authorized) cannot share the host's single port 25. It is exposed as **hostPort 2525** by default (customers point their connector at `mx-host:2525`), and the guide documents a second public IP bound to 25 as the alternative. Reinjection 10026/10027 is reachable only from `delivery-worker` pods (NetworkPolicy, DEP-02). `POSTFIX_REINJECT_NETWORKS` is narrowed to the pod CIDR `10.42.0.0/16`, because the NetworkPolicy is the actual enforcement. The maillog PVC (`postfix-outbound-log`, RWO local-path) is mounted read-only by the delivery-worker. Both pods are on the one node, so RWO allows it. The overlay sets `DELIVERY_STATUS_LOG_ENABLED=true` and the path. Outbound mail leaves through the host IP (SNAT), so the PTR of the host IP must match `POSTFIX_OUTBOUND_MYHOSTNAME`.
- **`rspamd`** (inbound milter + `/checkv2`) and **`rspamd-outbound`** (DKIM signer, reads redis-dkim) are Deployments with replicas 1. `RSPAMD_DNS_SERVERS` is the cluster DNS. The guide notes that DNSBLs often refuse public resolvers and that a local unbound is a growth item. `RSPAMD_RBL_PROFILE`, `RSPAMD_PHISH_FEEDS` and the other values take the production values of `docs/deployment/rspamd.md`.
- Every Postfix/Rspamd environment value that Compose sets to a test value (test CA, `*.test` journal domain, `host.docker.internal`, snakeoil) is set from `site.env` or left at its production default. The check script fails on `host.docker.internal`, `.test`, `snakeoil`, `test-ca`, `minio` or `APP_ENV=local` in the shipped render.

### D4 HTTPS ingress and TLS

- The bundled **Traefik** replaces ingress-nginx. Base Ingresses are patched to `ingressClassName: traefik`, the nginx annotations are removed (JSON patch), and these are added: `traefik.ingress.kubernetes.io/router.entrypoints: websecure`, `router.tls: "true"`, and a `Middleware` chain (security headers; request-body limit 1 MiB through the `buffering` middleware **on the non-SSE routes only**, because response buffering breaks the assistant/portal SSE routes; for those, the app-level body limits remain the bound). Hosts come from `site.env` through kustomize `replacements`: `PORTAL_HOST`, `API_HOST`, `CLICK_HOST`, `MX_HOST`. Base NetworkPolicies that allow the `ingress-nginx` namespace are patched to allow `kube-system` pods labelled `app.kubernetes.io/name: traefik`. `HTTP_TRUST_PROXY=1` and `PORTAL_TRUST_PROXY_HOPS=1` (one Traefik hop, real client IP from `externalTrafficPolicy: Local`).
- **TLS, two components:** `components/tls-letsencrypt` (the default: cert-manager `Certificate`s for portal/api/click/mx with the `letsencrypt-http01` ClusterIssuer, solved by Traefik on port 80) and `components/tls-byo` (no Certificates; the operator creates the `kubernetes.io/tls` Secrets `admin-portal-tls`, `api-tls`, `click-service-tls` and `mx-tls`, as documented). The `mx` certificate is also mounted into both Postfix StatefulSets. On renewal, a Secret volume update is picked up by new smtpd processes. The runbook `smtp-tls-cert-rotation.md` gains a k3s note: `postfix reload` through `kubectl exec`.

### D5 Notification relay

Apps (api, notification-worker) and Alertmanager use the **customer's relay directly**: `NOTIFY_SMTP_HOST`/`PORT 587`/`SECURE starttls`/`USER` from `site.env`, password as a secret file (the base design). **postfix-notify is not deployed.** In production it would need a TLS listener (apps refuse `NOTIFY_SMTP_SECURE=none` outside local/ci), which means an image change and an internal CA for little gain at this volume. MAIL-06 is met by "`NOTIFY_SMTP_HOST` set and tested from the cluster (guide step), no discard relay in the path". Alternative kept for growth: postfix-notify with a TLS listener as a spooling relay.

### D6 Secrets (decision (c) of the owner)

- `overlays/single-node/scripts/generate-secrets.mjs` (Node 22, no dependencies) writes `overlays/single-node/generated/secrets.yaml` (git-ignored, mode 0600, `kind: Secret` documents for every Secret name and key the rendered overlay references) and `generated/alertmanager.yml` (WP2).
  - **Random values** (`crypto.randomBytes`, in the format each consumer validates: 64-hex keys, base64 where required, length bounds such as replication 32 characters or fewer) for everything the platform owns: DB/RabbitMQ/Redis passwords and URLs, `DATA_ENCRYPTION_KEY`, `ARCHIVE_ROOT_KEY`, `AUTH_*`, HMAC/token keys, redis-dkim ACL passwords, and the archive export signing key pair (generated with `crypto.generateKeyPairSync`).
  - **Owner inputs** come from a git-ignored `generated/owner-inputs.env` that the script creates on first run with placeholders of the form `REPLACE_ME_S3_APP_ACCESS_KEY` (never secret-shaped): S3 keys, relay user/password, provider/webhook/TI/LLM keys where used.
  - The script refuses to write `secrets.yaml` while any `REPLACE_ME_` remains, unless `--allow-placeholders` is passed (used by the smoke). It never prints a value. Re-running keeps existing generated values (`--rotate <name>` is out of scope).
- **S3 static keys:** a new Secret `email-gateway-s3-app` (`access-key-id`, `secret-access-key`), mounted only by the Deployments that use S3 (the implementer derives the list from the base and Compose `S3_*` usage). `S3_ACCESS_KEY_ID_FILE` / `S3_SECRET_ACCESS_KEY_FILE` are set there. `archive-jobs` gets `email-gateway-s3-archive-jobs` (adds `s3:DeleteObjectVersion` for disposal). WP2's backup gets `email-gateway-s3-backup` (write-only). IAM policy templates for the three keys, plus the offline restore key, are in the guide.
- **Coverage check:** `scripts/check-overlay.mjs` renders every phase and compares every `secretName`, `secretKeyRef` and projected `items[].key` with the generator's template. A missing name or key fails the check.
- k3s runs with `--secrets-encryption`. The encryption config and the server token are part of the key-custody bundle (D10).
- **Files, not environment values, in the data tier too** (review 2026-12-05): MySQL, its Jobs, Redis, redis-dkim, rspamd-outbound and RabbitMQ read their credentials from mounted Secret files (`*_FILE`, Redis config on stdin, RabbitMQ `conf.d`). The remaining environment values (`mysqld`'s root password as exported by the image entrypoint, `TI_CACHE_HMAC_KEY` per the base convention, `rabbitmq-init`, the two exporter images) are recorded as exceptions in ADR-0121.

### D7 Sizing (16 cores, 64 GiB, about 1,000 mails/day)

- **Replicas:** 1 for every app Deployment, including leader-elected roles.
- **HPAs:** deleted (`$patch: delete`).
- **PDBs:** patched to `maxUnavailable: 1` so drains work (K8S-01). click-service's zone `DoNotSchedule` is relaxed to `ScheduleAnyway` (K8S-01).
- **CPU:** requests are lowered for idle-heavy workers (100m) and kept at 250m–1 for the scan engines. There are no CPU limits (base convention), so engines can burst.
- **Budget**, enforced by `check-overlay.mjs` on the full render:
  - total **requests ≤ 12 CPU and ≤ 40 GiB**;
  - total **memory limits ≤ 54 GiB**, which leaves at least 10 GiB for the OS, k3s, Traefik and the page cache.
- **Growth notes in the guide:**
  - Beyond about 20k mails/day, or sustained CPU above 60 %: raise email-worker/scan-engine replicas first, then smtp-adapter.
  - Beyond about 100k/day, or when the DB exceeds about 50 GB: move to xtrabackup (D8) and plan a second node or the AWS target (10.1).

### D8 Backups: logical full + continuous binlogs (ADR-0122)

- **Full backup:** CronJob `mysql-backup`, 02:15 UTC (after `db-maintenance` at 01:30), against **the replica**.
  1. Check that both replication threads run and the replica is less than 60 s behind.
  2. `STOP REPLICA SQL_THREAD`, record `@@gtid_executed`.
  3. Dump: `mysqldump --single-transaction --set-gtid-purged=ON --routines --triggers --events --hex-blob --databases email_gateway | zstd -T2 | age -r <recipients> | rclone rcat s3:<bucket>/<prefix>/mysql/full/<UTC ts>/email_gateway.sql.zst.age`.
  4. `START REPLICA SQL_THREAD` (in a `trap`, so it also runs on failure).
  5. Upload `manifest.json` last: GTID set, byte counts, SHA-256 of the ciphertext, tool versions. The manifest's presence is what marks a complete backup.

  **Why mysqldump and not xtrabackup:** the database is small at this volume (metadata only; bodies are in S3), a logical dump restores across 8.4 minor versions and into any fresh MySQL, and it needs no extra tool or physical-format coupling. Stopping the SQL thread gives an exact GTID set for the snapshot. That sidesteps the known gap between `--single-transaction` and `gtid_executed` on a busy replica, and avoids the global read lock that `--source-data` would take on the primary. The revisit trigger (DB larger than about 50 GB, or a restore drill above 1 h) is recorded.

- **Continuous binlogs (RPO 5 min):** Deployment `binlog-shipper` (1 replica, 10 Gi staging PVC) against **the primary**.
  1. `mysqlbinlog --read-from-remote-server --raw --stop-never --result-file=/staging/` from the last local file (or the oldest server binlog on an empty PVC).
  2. Every `BINLOG_ROTATE_SECONDS=300`: `FLUSH BINARY LOGS`, so a complete file exists at least every 5 minutes. Without it, a 1 GB binlog stays open for days at this volume.
  3. Every closed file without a `.shipped` marker is age-encrypted and uploaded to `<prefix>/mysql/binlog/<server_uuid>/<file>.age`, then marked.
  4. Shipped files older than 2 days are pruned locally. A `mysqlbinlog` exit restarts the stream.

  Credentials go in a `--defaults-extra-file` on tmpfs, never on argv or in env.

- **Accounts:** new optional account `MYSQL_BACKUP_USER` in `01-users.sh` (skipped when unset, like the exporter):

  | Scope      | Privileges                                                                             |
  | ---------- | -------------------------------------------------------------------------------------- |
  | the schema | `SELECT, SHOW VIEW, TRIGGER, EVENT, LOCK TABLES`                                       |
  | `*.*`      | `RELOAD, REPLICATION CLIENT, REPLICATION SLAVE, REPLICATION_SLAVE_ADMIN, SHOW_ROUTINE` |

- **Encryption and access:** age, with the recipient public key(s) in `site.env` (`BACKUP_AGE_RECIPIENTS`). The private key is generated offline and never enters the cluster. S3: the `email-gateway-s3-backup` key can only `PutObject` under the prefix (no Get/Delete; rclone runs with `--s3-no-check-bucket --s3-no-head`). The backups bucket has versioning, Object Lock default retention of 35 days and a lifecycle rule that expires objects after 35 days and noncurrent versions after 1 day. This gives a PITR window of 35 days.
- **Image:** new `infrastructure/backup/Dockerfile`, based on `mysql:8.4` (mysqldump/mysqlbinlog 8.4), `microdnf install zstd`, with `age` and `rclone` copied from a `debian:bookworm-slim` stage that apt-installs them (distro packages, no ad-hoc downloads). Scripts live in `infrastructure/backup/scripts/`: `mysql-full-backup.sh`, `binlog-shipper.sh`, `restore-full.sh`, `pitr-replay.sh`, `lib.sh`.
- **Metrics:** written through the node-exporter textfile collector (D11): `eg_backup_last_success_timestamp_seconds{kind="mysql_full"}`, `eg_backup_last_size_bytes`, `eg_backup_last_duration_seconds`, `eg_binlog_last_shipped_timestamp_seconds`, `eg_binlog_pending_files`, `eg_binlog_stream_up`.
- **RPO 5 minutes, RTO 4 hours.** Recovery means restoring the full backup into a fresh primary, then replaying the binlogs. mysqlbinlog output piped to mysql auto-skips the GTIDs already in `gtid_purged`, and stops before the bad transaction (`--exclude-gtids` / `--stop-datetime`). Then the replica is re-seeded by CLONE and S3 consistency is checked (the existing `backup-restore.md` section).

### D9 What is not backed up, and why

- **redis-dkim:** no persistence by design; refilled from MySQL ciphertext by the api publisher.
- **redis:** caches, rate limits, windows.
- **RabbitMQ:** topology is declared by the apps and `init.mjs`; the outbox replays unpublished events after a restore.
- **OpenSearch:** rebuilt by the archive reindex CLI.
- **Postfix spools:** transient. Drain them before maintenance (runbook). A disk loss can lose mail that was queued but not yet handed off, which is documented.
- **k3s state:** reproducible from git, `generated/secrets.yaml` and the key bundle.
- **Mail and archive objects:** live in the customer S3 (versioning; Object Lock on archive). Their durability is the customer's S3.

### D10 Key custody (OPS-01)

`overlays/single-node/scripts/export-key-bundle.sh`:

1. Reads, through kubectl, a fixed list of key-bearing Secrets (`DATA_ENCRYPTION_KEY`, `ARCHIVE_ROOT_KEY` with its id, `AUTH_TOKEN_PEPPER`, `AUTH_JWT_SECRET`, DLP evidence, webhook/provider/TI/assistant credential keys, URL token keys, the archive export signing key, DB root and replication passwords) plus the k3s `cred/encryption-config.json` and the server token. The k3s files are passed in by path; the operator runs the script on the host.
2. Writes a tar with a `manifest.json` (SHA-256 per item), encrypted **twice in sequence**: age to custodian A, then age to custodian B. Decryption needs both custodians, which is the dual-control requirement. Encrypting to both recipients in one pass would let either custodian decrypt alone.
3. Writes two copies on offline media, never in the backups bucket.

`verify-key-bundle.sh` is the canary check: both custodians decrypt, and the script compares the manifest hashes with the live Secrets. It runs at every key rotation and quarterly. The backup age **private** key is itself held by the custodians under the same procedure.

Review fixes (2026-12-05, see §8 "Review findings"): the bundle (format `eg-key-bundle/2`) also carries every rotation key the apps still read when it is present (previous keys and key ids; absent ones are listed in the manifest) and the sandbox artifact public key; `import-key-bundle.sh` restores the bundle into `generated/secrets.yaml` on a replacement machine (`generate-secrets.mjs --import`); `check-live-keys.sh`, run by `deploy.sh data`, refuses key-bearing values that differ from the live Secrets unless `--allow-key-change`.

### D11 Monitoring and alert routing (MON-01 remainder)

Namespace `eg-monitoring`:

- **Prometheus** v3.6.0: PVC 20 Gi, retention 15 d, RBAC for kubernetes_sd. Scrape config for one node. App pods are discovered by pod role with a relabel that maps the Deployment name to the Compose `job` names the existing rules use (`email-worker-*` → `email-worker`; `quarantine-worker` and `campaign-correlator` → `policy-engine`; `ato-*` → `ato-worker`; `webhook-*` → `webhook-worker`; `archive-*` → `archive-worker`; `api-assistant` → `api`; and so on). The `rules/*.rules.yml` files are mounted from `infrastructure/monitoring/rules` (generator, all files) plus the new `single-node.rules.yml`.
- **Exporters:** node-exporter (DaemonSet, hostPID/hostNetwork off, rootfs read-only mount, textfile collector on hostPath `/var/lib/eg-node-exporter/textfile`), kube-state-metrics (Job/CronJob/pod state), blackbox-exporter (HTTPS probes of the portal/api/click hosts and an SMTP STARTTLS probe of `postfix:25` and `postfix-outbound:587`; `probe_ssl_earliest_cert_expiry` covers both cert-manager and BYO certificates), mysqld-exporter ×2, redis-exporter ×2 (`redis` and `redis-dkim`).
- **redis-dkim exporter user:** `infrastructure/redis-dkim/entrypoint.sh` gains an optional `dkim-monitor` user (`REDIS_DKIM_MONITOR_PASSWORD`; only `+ping +info +client|list +config|get +latency` and no key access; skipped when unset, so Compose behaviour is unchanged).
- **Postfix queue metrics:** a `queue-metrics` sidecar in both Postfix StatefulSets runs the Postfix image with the new script `infrastructure/postfix/queue-metrics.sh` (POSIX sh + awk over `postqueue -j` every 30 s). It shares the spool volume and writes `postfix_queue_messages{instance_role,queue}` and `postfix_queue_oldest_age_seconds{instance_role,queue}` atomically into the textfile directory. Alternatives considered:
  - `postfix_exporter`: unmaintained upstream, and it needs showq socket access across pods.
  - An HTTP sidecar: needs an extra server in the image.
- **New rules** in `infrastructure/monitoring/rules/single-node.rules.yml`, each with a promtool firing and quiet case in `tests/single-node.rules.test.yml` and a runbook anchor in the new `docs/runbooks/single-node.md`:
  - `PostfixQueueGrowing`, `PostfixOldestDeferredOld` (both instances), `PostfixQueueMetricsMissing`
  - `RedisDkimDown` (critical: outbound signing fails closed)
  - `HostDiskFillingUp` and `HostDataDiskLow` (the local-path storage mount; local-path volumes report no kubelet volume stats, so this is the PVC-fill signal), `HostInodesLow`, `HostMemoryLow`, `HostCpuSaturated`, `HostClockSkew`
  - `CertificateExpiringSoon` (< 14 d), `CertificateExpiryCritical` (< 3 d)
  - `BackupMissing` (no success for more than 26 h), `BackupMetricsMissing`, `BinlogShippingLagging` (> 15 min), `BinlogStreamDown`
  - `KubeJobFailed` (db-maintenance, mysql-backup, migrate), `PodCrashLooping`
  - `Watchdog` (always firing)

  `mail-path.md#not-yet-covered` is updated.

- **Alertmanager** v0.28.x (single replica, PVC 1 Gi). Its config is generated by `generate-secrets.mjs` into the Secret `alertmanager-config` from `site.env` (`ALERT_EMAIL_TO`, `ALERT_EMAIL_FROM`) and owner inputs (relay credentials, optional `ALERT_WEBHOOK_URL`, optional `HEARTBEAT_WEBHOOK_URL`). Routing:
  - `severity=critical`: email immediately (`group_wait 30s`, `repeat 4h`).
  - warnings: digest (`group_wait 5m`, `group_interval 1h`, `repeat 24h`).
  - optional webhook receiver for everything.
  - `Watchdog` goes only to the heartbeat webhook, an external dead-man's switch, because a dead machine sends no alerts. The guide strongly recommends it.
  - Email goes through the customer relay (D5).
- **Grafana dashboards, Loki and tracing** stay in 10.3.

### D12 Network isolation (DEP-02, DEP-03 partly)

- **Ingress default-deny** in `email-gateway`, plus allow policies per destination:
  - mysql/replica: from the app pods that hold DB URLs, backup and exporters
  - redis: from the apps that use it and rspamd
  - redis-dkim: api, rspamd-outbound, smtp-adapter, exporter
  - rabbitmq: from the AMQP apps and the exporter
  - opensearch: per D2
  - smtp-adapter: from the Postfix pods
  - postfix 25 and postfix-outbound 587/2525: from anywhere
  - postfix-outbound 10026/10027: delivery-worker only
  - rspamd: from postfix and email-worker-scan
  - clamav: from email-worker-attachment
  - app http ports: from Traefik and the Prometheus pod of `eg-monitoring`
  - from `eg-monitoring`, always by pod name and per destination (review 2026-12-05): Prometheus to the app ports, RabbitMQ 15692 and the Rspamd controller; mysqld-exporter ×2 to MySQL; each redis-exporter to its Redis; blackbox to 25/587; nothing to OpenSearch
- **`eg-monitoring`** has its own ingress default-deny; only Prometheus reaches Alertmanager and the exporters (`monitoring/network-policies.yaml`).

  The base's own NetworkPolicies stay. Policies are additive, so these only open what the default-deny closes.

- **Egress default-deny is not in this step** (DEP-03 remainder, SaaS gate §8.3). The base egress policies (sandbox, url-browser, report-renderer, bec, dlp, archive, assistant, ato, integration, intel) apply unchanged. The `sandbox-controller` fail-closed test keeps covering the overlay.

### D13 .dockerignore (SEC-01)

Add `secrets/`, `**/secrets/`, `.local/`, `**/generated/`, `*.pem`, `*.key`, `*.age`, `**/owner-inputs.env`. Before adding a pattern, check that no app Dockerfile COPYs a matching path (the infra images build from their own contexts).

## 3. §8.2 checklist mapping (first production)

| Item                                     | Handled by                                                                                                   |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| APP_ENV=production everywhere (CFG-01)   | ConfigMap merge plus a check-script assertion on every rendered pod (envFrom or env)                         |
| Real TLS for MX/submission (TLS-01)      | D3/D4 `mx` certificate                                                                                       |
| Notification relay (MAIL-06)             | D5, plus a guide step that tests it                                                                          |
| S3 expiry ≥ MAIL_OBJECT_EXPIRY_DAYS      | Guide bucket section: lifecycle 100 d = `MAIL_OBJECT_EXPIRY_DAYS` (site.env), validated by the apps at start |
| Partition maintenance (DATA-05)          | Base `db-maintenance` CronJob plus the `KubeJobFailed` alert                                                 |
| DB connection limits (DATA-09)           | D2 budget                                                                                                    |
| URL deny list (CONTENT-04)               | `URL_FETCH_DENY_CIDRS` = `${HOST_PUBLIC_IPS}`, 10.42.0.0/16, 10.43.0.0/16 and the host LAN range (site.env)  |
| RECONCILE_QUEUES (MAIL-04)               | Verified against the 13 ledger queues in the event-relay manifest, patched if short                          |
| Reinjection isolation, default-deny      | D12                                                                                                          |
| .dockerignore (SEC-01)                   | D13                                                                                                          |
| K8S-01 / K8S-02                          | D7 / D1                                                                                                      |
| Lifecycle-expiry alert (MAIL-02)         | **Not in this step.** It needs an app metric; stays in 14.1F                                                 |
| ATP-6, CI, real providers, LLM, pen test | **Not in this step** (owner and external)                                                                    |

## 4. What the owner supplies at install time

- **Machine:** Linux with a public IPv4, an OS disk and a data disk mounted at `/srv/eg-data`, and outbound port 25 open with the provider.
- **DNS:** A record for `MX_HOST`, `PORTAL_HOST`, `API_HOST` and `CLICK_HOST`. MX of the customer domains pointing at `MX_HOST`. The PTR of the public IP equals `MX_HOST`/`POSTFIX_OUTBOUND_MYHOSTNAME`. SPF include record `GATEWAY_SPF_INCLUDE` listing the IP. DKIM selector records are published per domain through the portal onboarding. A DMARC record per customer domain.
- **S3:** the region, the endpoint (for non-AWS) and path-style flag, and three buckets:
  - mail: versioning optional, lifecycle 100 d;
  - archive: Object Lock + versioning, created lock-enabled;
  - backups: versioning, Object Lock 35 d, lifecycle 35 d.

  Keys: the app key, the archive-jobs key and the backup write-only key, plus the restore key kept offline. The IAM policy templates are in the guide.

- **Relay:** host, user, password, from address.
- **Alerting:** `ALERT_EMAIL_TO` and optional webhook / heartbeat URLs.
- **ACME:** the email for Let's Encrypt, or BYO certificates.
- **age keys:** the backup age recipient public key(s), and the two custodian age public keys for the key bundle.
- **Images:** the registry and the release tag.

## 5. Risks

- **One machine is a single point of failure.** RTO 4 h depends on a replacement machine and the restore drill. Accepted for first production, with the external heartbeat as mitigation.
- **Local-path PVCs report no volume stats.** Data-disk alerts stand in for them.
- **OpenSearch without its security plugin.** Mitigated by NetworkPolicy only.
- **Connector relay on 2525.** Some customer connectors may require 25, in which case they need a second IP.
- **Stopping the replica SQL thread during the dump** causes replica lag for a few minutes nightly. The api falls back to the writer above `DATABASE_READ_MAX_LAG_SECONDS`. The `MysqlReplicationLagHigh` alert is inhibited during the backup by an Alertmanager inhibit rule keyed on the `eg_backup_running` textfile metric.
- **Smoke-cluster limits:** the smoke runs on a 16 GB Docker VM with a reduced set of workloads and a MinIO stand-in. It proves wiring, not capacity.

## 6. Test plan

WP1:

- `kubectl kustomize --load-restrictor LoadRestrictionsNone` renders every phase and both TLS components.
- kubeconform (container `ghcr.io/yannh/kubeconform`, `-strict -summary`, Kubernetes schemas for the k3s version plus the datree CRD catalog for cert-manager, Traefik and k3s helm CRDs) on all renders.
- `node scripts/check-overlay.mjs`: budget, `:latest`, test-seam strings, APP_ENV, secret coverage, no MinIO, NetworkPolicy presence for every data-tier Service.
- `generate-secrets.mjs` run against a temp dir (`--allow-placeholders`), with its output validated by the check.
- Unit tests `apps/sandbox-controller` (network-policy test) and `apps/api` `test/public-boundary.e2e.test.ts`.
- shellcheck (container `koalaman/shellcheck`) on new shell scripts.
- `pnpm format:check`.
- **Smoke install** on a throwaway k3s in Docker (§7).

WP2:

- promtool `check rules` + `test rules` (all rule files, including the new `single-node.rules.test.yml`) and `check config` on the rendered in-cluster `prometheus.yml`.
- `amtool check-config` on the generated `alertmanager.yml` (placeholders filled with non-secret test values).
- kubeconform and check-overlay on the `monitoring` and `backup` phases.
- shellcheck on the backup and queue-metrics scripts. The backup image is built once (one image at a time).
- **Restore drill** on a throwaway k3s (data + backup + monitoring phases), timings recorded in §8.
- **Compose checks:** the redis-dkim entrypoint change with Compose `redis-dkim` restarted once and the api publisher refill confirmed; `01-users.sh` re-run against the local stack with the backup account unset, which must be a no-op.

No app code changes, so no app unit or integration suites beyond the two deployment tests. No Playwright spec is touched.

## 7. Smoke and drill rules (both WPs)

- **Before:** record `docker ps --format '{{.Names}}'` to a scratch file. To free memory, **stop** (never `down`, never recreate) only the running Compose containers of the `apps` and `smtp-test` profiles with `docker stop <names>`. Afterwards, `docker start` exactly that list. This keeps their config, the `secrets/assistant-openai.override.yml` override of the api, `SMTP_ADAPTER_HOST` and postfix-notify exactly as they were. Infra containers stay up. Never run `docker compose up/down/rm` on the main stack, never prune, and never delete Compose volumes.
- **k3s:** `rancher/k3s:<pinned v1.31 or v1.32 tag>` as container `eg-k3s-smoke`, privileged, in its own Docker network `eg-k3s-smoke`, with a named volume `eg-k3s-smoke-data`. Host ports only on free high ports, bound to 127.0.0.1: 26443→6443, 28080→80, 28443→443, 22525→25, 22587→587. Never 25/80/443/3000/3306/6379/6443 on the host. The kubeconfig is extracted to the scratchpad with the server rewritten to `127.0.0.1:26443`. **Every** kubectl call uses `--kubeconfig <that file>`. Never use the default context.
- **Images:** imported with `docker save <img> | docker exec -i eg-k3s-smoke ctr -n k8s.io images import -`, one at a time. Use the existing `email-gateway/*:local` images. Build a missing image only one at a time.
- **TEST-ONLY smoke overlay:** `infrastructure/kubernetes/test/single-node-smoke/<phase>/`, each layering one shipped phase. It adds:
  - an in-cluster **MinIO used only as the S3 stand-in** (buckets created lock-enabled, like `infrastructure/minio/init-buckets.sh`);
  - the mail sink (`email-gateway/mail-sink:local`);
  - a self-signed `ClusterIssuer` replacing letsencrypt (cert-manager pulled from its public chart/registry; falls back to the BYO component with an openssl self-signed cert if the pull fails, recorded);
  - `:local` images with `imagePullPolicy: Never`, reduced resources, and replicas 0 for workloads off the mail path that the smoke does not need. The minimum: SCAN_ENGINES deployments, smtp-adapter, email-worker, policy-engine, delivery-worker, event-relay, api, admin-portal, clamav, data tier.

  It is never referenced by the shipped overlay, and the check script asserts that.

- **Teardown:** `docker rm -f eg-k3s-smoke`, `docker volume rm eg-k3s-smoke-data`, `docker network rm eg-k3s-smoke`, then confirm that `docker ps -a | grep eg-k3s` is empty. Finally `docker start` the recorded list, wait until healthy, and diff `docker ps` names against the recorded list.

## 8. Verification results

(WP1 and WP2 append their results here: commands, pass/fail, smoke evidence, drill timings.)

### WP1 results (2026-12-05)

**Checks (all pass):**

| Check                                                                                                                                            | Result                                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------- |
| `scripts/render.sh cluster\|data\|migrate\|apps` and the tls-byo variant (built by `check-overlay.mjs`)                                          | all render (6 / 36 / 3 / 182 / 178 documents)                       |
| kubeconform v0.6.7 `-strict`, Kubernetes 1.32.5 + datree CRD schemas (schemas fetched on the host: the Docker VM cannot reach GitHub over HTTPS) | 449 resources valid (all phases, tls-byo, generated `secrets.yaml`) |
| `node scripts/check-overlay.mjs --secrets <tmp>/secrets.yaml` (generator run with `--allow-placeholders` into a temp dir)                        | OK; mutation run (APP_ENV=local, `:latest`, smoke reference) fails  |
| shellcheck v0.10.0 (`render.sh`, `deploy.sh`, `smoke.sh`)                                                                                        | clean                                                               |
| `prettier --check` on every new/changed file                                                                                                     | clean                                                               |
| sandbox-controller `network-policy.test.ts`; api `test/public-boundary.e2e.test.ts`                                                              | 5/5; 16/16                                                          |

**Budget (render, replicas × containers):** requests 7.83 CPU / 36.17 GiB, memory limits 49.31 GiB (limits D7: 12 / 40 / 54). WP2 has about 4.7 GiB of limit headroom for the monitoring and backup phases.

**DB connection budget:** writer pools = api 10 + api-assistant 5 + 22 other DB Deployments × 4 (URL `connection_limit=4`; ato-detect/ato-respond via `ATO_DATABASE_CONNECTION_LIMIT=4`) + intel-worker 6 (code: `TI_SYNC_CONCURRENCY + 4`) + mailbox-worker 20 (code constant, ignores the URL) + migrator 2, plus about 10 single-connection lock clients ≈ **141 ≤ 240** (60 % of 400). Replica: api 10 + api-assistant 5 + integration-worker 4 = 19 ≤ 120.

**Smoke install** (rancher/k3s v1.32.5-k3s1 in Docker, §7 rules; 33 Compose apps/smtp-test containers stopped and restarted, `docker ps` names identical before/after, 43 healthy + 5 without health check, as before): k3s up 10 s, image import 2.5 min (18 images, one at a time), `cluster` 60 s (cert-manager v1.16.2 from the public chart), `data` 230 s, `migrate` 31 s, `apps` 239 s, `upgrade` (migrate + apps) 134 s. One message `sender@smoke-sender.test → user@smoke-k3s.test` via 127.0.0.1:22525 (Postfix hostPort 25, STARTTLS offered) → smtp-adapter → scan (rspamd, attachment, url, bec, dlp) → policy → delivery-worker → postfix-outbound 10026 → mail sink in **15 s**; sink file `/var/mail/sink/smoke-k3s.test/user/new/…`, `email_messages.status=delivered (delivery_complete)`. Traefik HTTPS at 127.0.0.1:28443 with the Host names: portal `/login` 200, api `/api/v1/auth/me` 401, `http://` → 301; api `/health/ready` 200 in-cluster (mysql, mysql-reader lag 0, redis, s3 ok); STARTTLS on 22525 and 22587 with the self-signed `mx-tls`. NetworkPolicy probe: a pod labelled `email-worker-scan` cannot reach postfix-outbound:10026 or redis-dkim; one labelled `delivery-worker` reaches 10026 only. Teardown: container, volume, network and scratch files removed.

**Defects found by the smoke and fixed in the overlay** (base latent defects, the AWS overlays would hit them too; base files unchanged, recorded for 14.1F): no `GATEWAY_TRACE_SECRET` for smtp-adapter/delivery-worker; `TI_CACHE_HMAC_KEY` missing on email-worker-bec (and -sandbox); the shared `URL_FETCH_EGRESS_PROXY_URL` without a token makes the non-url email-worker roles refuse to start; clamav `/var/lock` link and `/dev/stdout` logging fail on the read-only, non-root pod; Kubernetes Service links (`CLAMAV_PORT=tcp://…`) break config parsing (`enableServiceLinks: false` everywhere). Overlay-own fixes: redis-dkim capabilities, Postfix spool permissions and TLS mount outside `/etc/postfix` (`postfix check` is strict), RabbitMQ without `fsGroup` (cookie mode), a DB wait in the migrate Jobs (kube-router admits a new pod's address a few seconds late), exec readiness probes on Postfix.

**Deviations:** Redis keeps AOF on (Rspamd Bayes/fuzzy state lives there) with `maxmemory 1536mb noeviction`; the namespace enforces PSA `privileged` (hostPort, root data images) with `restricted` warn/audit and a check-script guard; `eg-monitoring` is `privileged` too (node-exporter hostPath, WP2); api `/health` is checked in-cluster (the public Ingress routes only `/api/v1/`), the portal page is `/login`; the smoke runs without OpenSearch (off the mail path) and with smoke-sized MySQL; `email-gateway/db-migrate:local` was stale (2026-11-20, without the December migrations) and was rebuilt once, which also exercised the new `.dockerignore`; the first smoke message, scanned before that, stays `scanning` in the throwaway cluster; api-assistant S3/LLM egress stays limited to `assistant-llm-egress` (patch its ranges when the assistant is used). Not run: a real ACME issuance, DNS or S3.

### WP2 results (2026-12-05)

**Checks (all pass, on the final files):**

| Check                                                                                                                                                                                                              | Result                                                                                                                                                                                                                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| promtool v3.6.0 (`--network none`) `check rules` on every `infrastructure/monitoring/rules/*.rules.yml`                                                                                                            | 28/28 files (242 rules, 21 new in `single-node.rules.yml`)                                                                                                                                                                                                                                                                                  |
| promtool `test rules` on every `tests/*.rules.test.yml`, including the new `single-node.rules.test.yml` (a firing and a quiet case per alert, the Compose case with no node-exporter target; Watchdog firing only) | 28/28                                                                                                                                                                                                                                                                                                                                       |
| promtool `check config` on the in-cluster `prometheus.yml` extracted from the render (rules mounted at `/etc/prometheus/rules`)                                                                                    | SUCCESS, 28 rule files                                                                                                                                                                                                                                                                                                                      |
| amtool v0.28.1 `check-config` on `generated/alertmanager.yml` with non-secret test values, with and without the webhook/heartbeat inputs; `config routes test`                                                     | SUCCESS ×2; critical → webhook + email-critical, warning → webhook + email-digest, Watchdog → heartbeat (or null), BackupInProgress → null                                                                                                                                                                                                  |
| `node scripts/check-overlay.mjs --secrets <tmp>/secrets.yaml` (all six phases + tls-byo)                                                                                                                           | OK; budget **8.38 CPU / 37.59 GiB requests, 52.53 GiB limits** (≤ 12 / 40 / 54) with monitoring and backup. New checks: every rule file mounted, every `job` label of a rule expression scraped (mutation: renaming the `redis-dkim` job fails), backup on the replica / shipper on the primary, no restore credentials in the backup phase |
| kubeconform v0.6.7 `-strict`, Kubernetes 1.32.5 + datree CRDs (schema cache; the first pass had 20 schema download errors from the Docker VM's DNS, retried)                                                       | 445/445 resources valid (seven renders) + 49 generated Secrets                                                                                                                                                                                                                                                                              |
| shellcheck v0.10.0 (`infrastructure/backup/scripts/*`, overlay scripts incl. the key-bundle scripts, `smoke.sh`, `queue-metrics.sh`, `redis-dkim/entrypoint.sh`, `01-users.sh`)                                    | clean                                                                                                                                                                                                                                                                                                                                       |
| `pnpm format:check`                                                                                                                                                                                                | clean                                                                                                                                                                                                                                                                                                                                       |
| sandbox-controller `network-policy.test.ts`; api `test/public-boundary.e2e.test.ts` (both read the overlay)                                                                                                        | 5/5; 16/16                                                                                                                                                                                                                                                                                                                                  |
| Backup image `email-gateway/backup:local` (built one at a time; rebuilt after each drill fix)                                                                                                                      | mysqldump/mysqlbinlog 8.4.13, zstd 1.5.5, age 1.1.1, rclone 1.60.1, uid 10001                                                                                                                                                                                                                                                               |
| `queue-metrics.sh --once` against the running Compose postfix and postfix-outbound (piped, nothing installed) and against a fake `postqueue` (sender text containing `"queue_name"`)                               | correct counts and oldest ages; atomic `.prom`                                                                                                                                                                                                                                                                                              |
| redis-dkim entrypoint in a throwaway `redis:7.4-alpine` (`--network none`)                                                                                                                                         | with the monitor password: PING/INFO/CONFIG GET/CLIENT LIST allowed, HGET/CONFIG SET/KEYS refused (NOPERM); without it: notice, other users work; a short password: refuses to start (64)                                                                                                                                                   |

**Compose checks.** (a) `docker compose run --rm --no-deps mysql-grants` without `MYSQL_BACKUP_*`: the notice `backup account skipped`, no `gateway_backup` account, `mysql.user`/`db`/`global_grants` checksums and the table/column privilege content unchanged (12 accounts; only the `Timestamp` column of `tables_priv` moves on every re-GRANT, as before). (b) `docker restart email-gateway-redis-dkim-1` once: the changed entrypoint starts without the monitor password (notice logged, `Ready to accept connections`); afterwards the api publisher logged no sync failure, smtp-adapter `/health/ready` 200 (dkim-probe user) and rspamd-outbound healthy (dkim-reader user). The local database has no active outbound DKIM key, so both hashes were empty before and after the restart (nothing to refill).

**Restore drill** (rancher/k3s v1.32.5-k3s1 via `smoke.sh up`, then the new TEST-ONLY commands `drill-images`, `drill-deploy`, `drill`, `drill-keys`; phases cluster, data, migrate, backup, monitoring; apps off; §7 rules: 48 running Compose names recorded, the 33 apps/smtp-test containers stopped with `docker stop` and started again, `docker ps` names identical afterwards, 43 healthy + 5 without a health check as before):

- `drill-deploy` 1042 s: cluster 88 s, data 106 s, migrate 42 s, backup 48 s, monitoring 480 s (inflated: node-exporter could not start until the `mountPropagation` fix below). MinIO backups bucket created with Object Lock (versioning enabled), 35-day governance default retention and the lifecycle rule; a MinIO user with only PutObject/AbortMultipartUpload under the prefix (the backup key) and one with Get/List (the restore key); a per-run age key pair (private key only in the scratch directory). The binlog shipper uploaded every closed binlog with the write-only key into the locked bucket.
- `drill` (07:07:29 → 07:13:55, **386 s**):
  1. Full backup via `kubectl create job --from=cronjob/mysql-backup`: **8 s** for the Job (dump 3 s; 492 kB SQL → 48 kB ciphertext), `manifest.json` present.
  2. As root: `CREATE TABLE k3s_drill_marker (id PK, note)` + one row; `FLUSH BINARY LOGS`; shipped within 7 s.
  3. `DROP DATABASE email_gateway`; its GTID recorded from `gtid_executed` (`…:1068`); shipped within 26 s.
  4. Restore pod (restore key + age private key from a temporary Secret): `pitr-replay.sh --decode-to` found the DROP's `GTID_NEXT` = the recorded GTID.
  5. Fresh primary data directory (scale 0, delete PVC, scale 1; new `server_uuid`): **37 s**. `restore-full.sh`: download + SHA-256 check < 1 s, load **5 s** (211 tables). `pitr-replay.sh --apply --exclude-gtids …:1068`: **5 s** (decrypt 1 s, apply 4 s).
  6. Marker row back; tables 211 → 212, migrations 56 → 56; `deploy.sh migrate` (db-migrate no-op, mysql-grants) ok; replica re-seeded by CLONE in **8 s**, marker present on the replica. Second backup after the restore ok.
  7. Prometheus: `postfix_queue_*` of both sidecars (postqueue → showq across containers works), `eg_backup_last_success_timestamp_seconds`, `eg_binlog_stream_up 1`, binlog lag 22 s; every scrape target up (apps, mysql ×2, redis ×2 incl. redis-dkim via `dkim-monitor`, rabbitmq ×2, rspamd, node-exporter, kube-state-metrics, cert-manager, Traefik, Alertmanager); 242 rules loaded; `BackupMissing`, `BackupMetricsMissing`, `BinlogShippingLagging`, `BinlogStreamDown`, `PostfixQueueMetricsMissing`, `RedisDkimDown` quiet. Firing as expected in this environment: `WorkQueueNoConsumer`/`OutboxRelayNoShardOwner` (apps off), `HostClockSkew` (the linuxkit VM reports the clock unsynchronised), and the 587 STARTTLS probe failed correctly (submission's EHLO waits on the SASL backend smtp-adapter, which is off).
- `drill-keys`: `export-key-bundle.sh` (23 items: 19 Secret keys, the archive root key id, the k3s encryption config and token, the backup age key) → nested age A then B; custodian A alone cannot decrypt; `verify-key-bundle.sh` with both: 22 items match the live values; a changed live value → MISMATCH and exit 1; swapped identities → refused.
- Teardown per §7: container, volume, network and scratch directory removed (`docker ps -a | grep eg-k3s` empty); the 33 containers started again.

**Defects found by the drill and fixed:**

- The official `mysql:8.4` image is server-minimal (no `mysqlbinlog`): the backup image copies `mysqlbinlog` from the vendor's signed MySQL 8.4 repository (an `oraclelinux:9-slim` stage with the image's `RPM-GPG-KEY-mysql`; same 8.4.13).
- rclone `copyto` HEADs the destination first, which a write-only key may not (403): `--no-check-dest` for every upload.
- The tmpfs mount is root-owned with the pod's fsGroup, so `chmod` failed: the scripts now create a private `run.XXXXXX` directory inside it (removed on exit).
- Multi-UUID GTID sets come back from `mysql --batch` with an escaped `\n`: every GTID query strips `CHAR(10)` (a manifest from a re-seeded replica would have failed validation).
- **A replica that reconnects to a restored primary diverges**: the dump load is not binlogged, so `mysql-replica-setup` reported "Replication resumed" with an empty schema on the replica (SQL error on the next transaction). The restore procedure (backup-restore.md, `smoke.sh drill`) now runs `STOP REPLICA; RESET REPLICA ALL` on the replica before `deploy.sh data`, which then clones.
- A NetworkPolicy of the backup phase selecting the MySQL pods isolated them whenever the apps phase (with `allow-mysql-clients`) was not applied (blocked db-migrate and the replica in the drill, about 100 s of the migrate step): removed; `mysql-restore` added to `allow-mysql-clients` instead.
- node-exporter `mountPropagation: HostToContainer` needs a shared host root mount (not on the k3s-in-Docker node, nor guaranteed elsewhere): removed (a disk mounted later needs a pod restart).
- macOS bash 3.2 (operator workstation): the key-bundle scripts no longer use `mapfile` or associative arrays; `export-key-bundle.sh` no longer logs hash prefixes (a hash of a short id reveals it).

**Deviations from the package text:**

- Files outside the WP2 list, changed minimally: `network-policies.yaml` (`mysql-restore` in `allow-mysql-clients`), `migrate/mysql-grants.yaml` (the `MYSQL_BACKUP_*` env), `components/images` (the backup image pin), `docs/architecture/adr/0121-single-node-k3s-topology.md` (one sentence: ADR-0122 link instead of "planned").
- Two alerts beyond D11: `BackupInProgress` (severity none, routed nowhere; source of the inhibit rule, bounded to 2 h) and `BackupStuck` (running > 2 h). The inhibit rule also covers `MysqlReplicationStopped`, which the stopped SQL thread would otherwise page after 2 minutes.
- The backup image is `FROM mysql:8.4` as specified, plus the `mysqlbinlog` stage above; age and rclone come from Debian bookworm packages, linked against libc only (needing at most GLIBC_2.34 = the base's), not statically.
- Blackbox HTTPS probes discover the Ingress hosts (Prometheus `role: ingress`) instead of reading `site.env`; the SMTP probes skip name verification (in-cluster Service names; expiry is still measured).
- The drill used the `smoke.sh` additions instead of hand-typed commands, so it is repeatable; the timings above are from that run.

**Not run:** a real machine, S3, DNS, ACME, a real relay (no alert email was sent: Alertmanager's SMTP target is a placeholder), a live inhibit test (the inhibit rule is validated by amtool only), the apps phase together with monitoring (WP1 covered the apps).

### Review findings (2026-12-05) and fixes

| Finding                                                                                       | Verdict   | Fix                                                                                                                                                                                                                                                                                                                                                                                                       |
| --------------------------------------------------------------------------------------------- | --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| High: no import of the key bundle on a replacement machine; the install regenerates keys      | confirmed | `import-key-bundle.sh` (dual control, checks the manifest and the archive root key id, then `generate-secrets.mjs --import`); `check-live-keys.sh` in `deploy.sh data` (refuses differing key values, `--allow-key-change`); first-run warning of `generate-secrets.mjs`; runbook "Machine loss"; RTO claim narrowed to the same machine until a second-machine drill (pre-launch item)                   |
| Medium: rotation `previous` keys not in the bundle                                            | confirmed | `KEY_BUNDLE_OPTIONAL` (11 previous keys/ids): exported when present, `absent` list otherwise, verified both ways; `generate-secrets.mjs` keeps such keys from `secrets.yaml` and imports them; the sandbox artifact public key joins the bundle (an imported private key with a regenerated public key would not match)                                                                                   |
| Medium: `allow-monitoring` admits every `eg-monitoring` pod to all datastore ports incl. 9200 | confirmed | split into `allow-prometheus-scrape`, `allow-prometheus-to-rabbitmq-metrics`, `allow-prometheus-to-rspamd-controller`, `allow-mysqld-exporter`, `allow-redis-exporter`, `allow-redis-dkim-exporter`, `allow-blackbox-to-mail-edge`; no 9200; `check-overlay.mjs` fails on an `eg-monitoring` rule without podSelector or with 9200                                                                        |
| Medium: `eg-monitoring` has no NetworkPolicy (Alertmanager/Prometheus open to the cluster)    | confirmed | `monitoring/network-policies.yaml`: default-deny ingress + Prometheus-only allow to Alertmanager and the exporters; `check-overlay.mjs` requires the default-deny and Prometheus as Alertmanager's only client. Basic auth on Alertmanager not added (no network path left)                                                                                                                               |
| Medium: data tier passes secrets as env (`secretKeyRef`)                                      | confirmed | `*_FILE` in `01-users.sh`, `setup-replica.sh`, the redis-dkim and rspamd-outbound entrypoints (Compose unchanged: a set variable wins); MySQL StatefulSets/Jobs, Redis (stdin config; the password was on argv), redis-dkim, rspamd-outbound and RabbitMQ (`conf.d` file, new derived key `email-gateway-rabbitmq/default-user.conf`) mount files; probes read the files. Exceptions recorded in ADR-0121 |

Verification of the fixes: [§8 results below](#review-fix-verification-2026-12-05).

### Review fix verification (2026-12-05)

- `infrastructure/kubernetes/test/key-bundle/run.sh` (new, offline: fake kubectl serving the live Secrets from a generated file, age from the backup image): 10/10. Rotation keys kept on re-run; export includes a present previous key; verify OK for present and absent rotation keys, MISMATCH for a live previous key missing from the bundle; one custodian cannot decrypt; the guard refuses a freshly generated file over live keys and allows it with `--allow-key-change`; import refuses one custodian twice and a different `ARCHIVE_ROOT_KEY_ID` (secrets.yaml untouched); import restores all 20 bundle keys + the rotation keys, keeps values outside the bundle and the backup identity (mode 0600); guard accepts the imported file and an empty cluster; a re-run keeps imported values.
- `check-overlay.mjs`: OK (budget unchanged 8.38 CPU / 37.59 GiB / 52.53 GiB); mutation: 9200 added to an `eg-monitoring` rule and the `eg-monitoring` default-deny removed: both fail. kubeconform v0.6.7 `-strict` (1.32.5): 459/459 resources valid (seven renders). shellcheck v0.10.0: clean on every touched script. `pnpm format:check` clean.
- Throwaway containers (`--network none`): redis with the password on stdin under a read-only root (auth enforced, not on argv); redis-dkim entrypoint with plain variables (Compose) and with `*_FILE`; rspamd-outbound entrypoint both ways (password rendered, configtest passes); `01-users.sh` with plain variables (Compose path) creates the accounts.
- k3s smoke (rancher/k3s v1.32.5-k3s1; `up`, `drill-images`, `drill-deploy`, then the new `drill-netpol`, the extended `drill-keys`, `drill`): data phase with every data-tier credential as a file (MySQL primary init via `MYSQL_ROOT_PASSWORD_FILE` + `01-users.sh *_FILE`, `mysql-replica-setup` CLONE, Redis, redis-dkim, RabbitMQ `conf.d` admin, rspamd-outbound) ready in 117 s; the guard logged "no live key Secrets (new cluster)". `drill-netpol`: 50 NetworkPolicies, every scrape target up (mysql ×2, redis, redis-dkim, rabbitmq, rspamd, node-exporter, kube-state-metrics, alertmanager, blackbox-smtp); redis-exporter → Alertmanager and → MySQL refused, mysqld-exporter → Alertmanager refused, binlog-shipper → Alertmanager and → Prometheus refused; controls: redis-exporter → Redis and Prometheus → Alertmanager open. `drill-keys`: 24-item bundle (11 rotation keys recorded absent), custodian A alone refused, verify 34/34 OK; fresh replacement keys REFUSED by `check-live-keys.sh` (19 differing values), `import-key-bundle.sh` restored 20 values, then accepted. `drill` (fresh primary via the file-based init, restore, PITR excluding the DROP, migrate no-op, CLONE re-seed): backup 5 s, fresh primary 39 s, restore 5 s, replay 5 s, re-seed 16 s, total 231 s; the guard passed on `deploy.sh data` during the re-seed.
- Memory: with the Compose apps running the k3s node went NotReady once (swap full); per §7 the 33 apps/smtp-test containers were stopped with `docker stop` and started again afterwards (names identical, 43 healthy + 5 without a health check).
- Not done: a full drill on a second machine (new k3s, import, restore from S3 that outlives the first cluster); listed as a pre-launch item.

## 9. Not in scope

- AWS/EKS Terraform (10.1), DR region (10.2), Grafana dashboards/Loki/tracing (10.3), the SaaS deployment manager (8.3), multi-node HA, CI.
- Egress default-deny (DEP-03 remainder), reinjection authentication beyond network position (DEP-02 remainder: SASL/HMAC on 10026/10027).
- The lifecycle-expiry alert (MAIL-02), real S3/DNS/ACME/certificates/machine, and key rotation tooling.
- postfix-notify as a TLS spooling relay, ClickHouse, xtrabackup.
