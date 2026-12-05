# Single-node k3s deployment

How to install the gateway on one Linux machine with k3s: the first-production target of the [14.1 readiness report](../audit/14.1-readiness-report.md) (one tenant, about 1,000 mails/day, 16 cores, 64 GiB). Design and decision ids (D*n*): [docs/plan/steps/49-k3s-single-node.md](../plan/steps/49-k3s-single-node.md). Decision: [ADR-0121](../architecture/adr/0121-single-node-k3s-topology.md). Backup, point-in-time recovery, key custody and alert routing (step K3S-1 WP2): [ADR-0122](../architecture/adr/0122-single-node-backup-pitr-key-custody.md) and §14-§17 below.

Everything lives in `infrastructure/kubernetes/overlays/single-node/`:

| Path                                               | What                                                                                                    |
| -------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| `site.env`                                         | every non-secret owner input (host names, S3, relay, URL deny list, alerting, ACME); placeholders only  |
| `cluster/`                                         | namespaces, Traefik settings, cert-manager (pinned chart), the Let's Encrypt ClusterIssuer              |
| `data/`                                            | MySQL writer + GTID replica, Redis, redis-dkim, RabbitMQ, OpenSearch, Rspamd ×2, Postfix ×2, setup Jobs |
| `migrate/`                                         | Jobs `db-migrate` and `mysql-grants`                                                                    |
| `kustomization.yaml` (root)                        | the apps: base manifests plus the single-node patches, NetworkPolicies, Traefik Middlewares             |
| `monitoring/`                                      | namespace `eg-monitoring`: Prometheus, Alertmanager, node-exporter, kube-state-metrics, exporters       |
| `backup/`                                          | CronJob `mysql-backup`, Deployment `binlog-shipper` (image `infrastructure/backup`)                     |
| `components/images`                                | image pins of every phase (release registry and tag placeholders, upstream tags as Compose)             |
| `components/tls-letsencrypt`, `components/tls-byo` | TLS: cert-manager Certificates (default) or four operator-supplied Secrets                              |
| `scripts/`                                         | `generate-secrets.mjs`, `render.sh`, `deploy.sh`, `check-overlay.mjs`, `export-/verify-key-bundle.sh`   |
| `generated/` (git-ignored)                         | `secrets.yaml`, `owner-inputs.env` (secret values; never commit) and `alertmanager.yml` (no secrets)    |

## 1. Machine preparation

- **OS:** Ubuntu 24.04 LTS or Debian 12, fully updated, unattended security upgrades on. A public IPv4 address bound to the machine (no NAT for port 25 if avoidable).
- **Disks:** OS disk (≥ 50 GB) and a separate data disk (≥ 500 GB SSD, ext4 or xfs) mounted at `/srv/eg-data` (`/etc/fstab` with `nofail`). k3s keeps every PVC under `/srv/eg-data/k3s-storage` (local-path).
- **Firewall** (ufw/nftables or the provider's security group): allow inbound TCP 25 (MX), 587 (submission), 2525 (connector relay), 80 (HTTP-01 and redirect) and 443; SSH (22) only from the operators' addresses. **Deny 6443 (Kubernetes API) and 10250 (kubelet) from the Internet**; reach the API over SSH (`ssh -L 6443:127.0.0.1:6443`).
- **Port 25 egress:** many providers block outbound 25 by default. Request it to be opened before go-live; without it outbound mail stays queued.
- **Time:** `chrony` enabled and synchronised (`chronyc tracking`); DKIM, TLS, TOTP and the replication lag checks depend on it.
- **DNS records** (owner): `A` records for `MX_HOST`, `PORTAL_HOST`, `API_HOST` and `CLICK_HOST` to the public IP; **PTR** of the IP = `MX_HOST` (= `POSTFIX_OUTBOUND_MYHOSTNAME`); the SPF include record `GATEWAY_SPF_INCLUDE` (`v=spf1 ip4:<public IP> -all`); per customer domain: `MX 10 <MX_HOST>`, SPF `include:<GATEWAY_SPF_INCLUDE>`, the DKIM selector records shown by the portal's domain onboarding, and a DMARC record.

## 2. k3s

Install a pinned k3s (the version the overlay is validated against; check the release notes before a newer one):

```bash
curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION='v1.32.5+k3s1' sh -s - server \
  --secrets-encryption \
  --default-local-storage-path=/srv/eg-data/k3s-storage \
  --write-kubeconfig-mode 0600 \
  --tls-san "$(hostname -f)"
```

Keep the bundled **Traefik** (HTTPS ingress) and **ServiceLB** (it publishes Traefik on 80/443). `--secrets-encryption` encrypts Secrets at rest; `/var/lib/rancher/k3s/server/cred/encryption-config.json` and `/var/lib/rancher/k3s/server/token` belong to the key-custody bundle (§16). Copy `/etc/rancher/k3s/k3s.yaml` to the operator workstation (server rewritten to the SSH tunnel) and keep it 0600. Every script below refuses to run without `--kubeconfig` (or `KUBECONFIG`) and prints the context first.

## 3. S3 (customer-supplied)

Three buckets in one region (`S3_REGION`; for a non-AWS service also `S3_ENDPOINT` and, if required, `S3_FORCE_PATH_STYLE=true`):

| Bucket (site.env)   | Settings                                                                                                                                                                                                                                 |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `S3_BUCKET_MAIL`    | Block public access; SSE; lifecycle: expire objects after **100 days** (= `MAIL_OBJECT_EXPIRY_DAYS`, validated by the apps at start: hold + review + 7 days), objects tagged `eg-object=rewrite` / `eg-object=policy-copy` after 30 days |
| `S3_BUCKET_ARCHIVE` | **Created with Object Lock enabled** (cannot be added later) and versioning; no default retention (the archive sets retention per object); lifecycle rule expiring `exports/` after `ARCHIVE_EXPORT_TTL_HOURS`                           |
| `BACKUP_S3_BUCKET`  | **Created with Object Lock enabled**, versioning, default retention 35 days (governance or compliance), lifecycle: expire after 35 days, noncurrent after 1 day (§14)                                                                    |

IAM policy templates (replace the bucket names; one IAM user per key, access keys rotated yearly):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AppMail",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject",
        "s3:PutObject",
        "s3:DeleteObject",
        "s3:GetObjectTagging",
        "s3:PutObjectTagging",
        "s3:AbortMultipartUpload"
      ],
      "Resource": [
        "arn:aws:s3:::REPLACE_ME_MAIL_BUCKET/*",
        "arn:aws:s3:::REPLACE_ME_ARCHIVE_BUCKET/*"
      ]
    },
    {
      "Sid": "AppArchiveLock",
      "Effect": "Allow",
      "Action": [
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:GetObjectRetention",
        "s3:GetObjectLegalHold",
        "s3:GetObjectVersion"
      ],
      "Resource": "arn:aws:s3:::REPLACE_ME_ARCHIVE_BUCKET/*"
    },
    {
      "Sid": "AppList",
      "Effect": "Allow",
      "Action": [
        "s3:ListBucket",
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetLifecycleConfiguration"
      ],
      "Resource": ["arn:aws:s3:::REPLACE_ME_MAIL_BUCKET", "arn:aws:s3:::REPLACE_ME_ARCHIVE_BUCKET"]
    }
  ]
}
```

- **archive-jobs key** (`S3_ARCHIVE_JOBS_*`): the app policy plus `s3:DeleteObjectVersion`, `s3:ListBucketVersions` and `s3:BypassGovernanceRetention` on the archive bucket (disposal of expired records, docs/deployment/archive.md).
- **backup-writer key** (`S3_BACKUP_*`, §14): only `s3:PutObject` and `s3:AbortMultipartUpload` on `arn:aws:s3:::REPLACE_ME_BACKUP_BUCKET/REPLACE_ME_PREFIX/*` (no Get, List or Delete).
- **offline restore key**: `s3:GetObject`, `s3:GetObjectVersion`, `s3:ListBucket`, `s3:ListBucketVersions` on the backup bucket; kept offline with the key custodians, never in the cluster.

## 4. Generate the secrets

```bash
cd infrastructure/kubernetes/overlays/single-node
node scripts/generate-secrets.mjs            # first run creates generated/owner-inputs.env, refuses to continue
$EDITOR generated/owner-inputs.env           # S3 keys, relay password; optional keys may stay empty
node scripts/generate-secrets.mjs            # writes generated/secrets.yaml (0600)
```

Every platform-owned value is random in the format its consumer validates; the DB URLs carry the per-account `connection_limit` of the connection budget. Re-running keeps existing values (an owner input changed in `owner-inputs.env` is picked up). A value `file:<path>` in `owner-inputs.env` is read from a file (certificates, service-account JSON). The script never prints a value; secrets reach the pods as mounted files (`*_FILE`), not environment variables (the documented exceptions are in [ADR-0121](../architecture/adr/0121-single-node-k3s-topology.md)). Keep `generated/` on the install host only; never commit it. Its key-bearing values are what the key bundle (§16) preserves: **recovering on a replacement machine, do not run this section's first-run generation and apply it**, import the bundle instead ([runbook "Machine loss"](../runbooks/single-node.md#machine-loss)); the first run says so when it creates new keys. The AI assistant (`api-assistant`) needs `ASSISTANT_ANTHROPIC_API_KEY`; without it, scale the Deployment to 0 or leave the assistant off in the portal.

## 5. Fill in site.env

Edit a private copy of `site.env` (keep it with the release): host names, the URLs derived from them (`check-overlay.mjs` verifies they match), Postfix names (= `MX_HOST`), S3, the relay (`NOTIFY_SMTP_HOST`/`PORT 587`/`SECURE starttls`/`USER`/`FROM`; postfix-notify is not deployed, the apps use the relay directly), `URL_FETCH_DENY_CIDRS` (the host's public IPs, the pod and service networks `10.42.0.0/16`, `10.43.0.0/16` and the LAN), `ACME_EMAIL`, the backup settings `BACKUP_*` (bucket, prefix, region, endpoint, path style, `BACKUP_AGE_RECIPIENTS`, §14) and `ALERT_EMAIL_TO/FROM` (§15). Then:

```bash
node scripts/check-overlay.mjs --secrets generated/secrets.yaml
```

## 6. Install

Pin the release in `components/images` (registry and tag; recommended: digests via `digest:`), or pass them to `deploy.sh`:

```bash
scripts/deploy.sh --kubeconfig ~/.kube/eg.yaml --registry registry.example.net/email-gateway --tag <release> all
```

`all` runs, each waiting for the previous one:

1. `cluster`: namespaces, Traefik (`web` → `websecure` redirect, `externalTrafficPolicy: Local`), cert-manager v1.16.2, ClusterIssuer `letsencrypt-http01`.
2. `data`: applies `generated/secrets.yaml` (refused when a key-bearing value differs from the live Secret, `scripts/check-live-keys.sh`; `--allow-key-change` only for a deliberate rotation), the data tier and mail edge, re-runs `rabbitmq-init` and `mysql-replica-setup` (CLONE + GTID replication), waits for every StatefulSet. Postfix starts once the `mx-tls` certificate exists (step 4).
3. `migrate`: deletes and recreates Job `db-migrate` (history check, `prisma migrate deploy`, partition maintenance) and waits; a failure stops here. Then Job `mysql-grants`.
4. `apps`: base Deployments with the single-node patches, Ingresses on Traefik, NetworkPolicies, Certificates; waits for every Deployment and both Postfix StatefulSets. HTTP-01 needs the four A records and port 80 open.
5. `monitoring`: Prometheus, Alertmanager and the exporters in `eg-monitoring` (§15).
6. `backup`: the nightly dump and the binlog shipper (§14); refuses while `BACKUP_AGE_RECIPIENTS` is a placeholder. Run the first backup by hand right after (`kubectl -n email-gateway create job --from=cronjob/mysql-backup mysql-backup-initial`), otherwise `BackupMetricsMissing` fires.

**BYO certificates:** in the root `kustomization.yaml` replace `components/tls-letsencrypt` by `components/tls-byo` and, before `data`, create `admin-portal-tls`, `api-tls`, `click-service-tls` and `mx-tls` (`kubectl -n email-gateway create secret tls mx-tls --cert=fullchain.pem --key=privkey.pem`). Renewal: replace the Secret, then reload Postfix ([runbook](../runbooks/smtp-tls-cert-rotation.md#k3s-single-node)).

## 7. First platform administrator

The api image contains the bootstrap CLI (`apps/api` script `auth:bootstrap` → `dist/modules/auth/cli/bootstrap-admin.js`):

```bash
kubectl --kubeconfig ~/.kube/eg.yaml -n email-gateway exec -it deploy/api -- \
  node dist/modules/auth/cli/bootstrap-admin.js --email ops@customer.example --display-name "Ops"
```

It prints an invitation link (`PORTAL_PUBLIC_URL/...`) once; open it, set the password and enrol MFA.

## 8. Verification checklist

- [ ] `openssl s_client -connect <MX_HOST>:25 -starttls smtp -servername <MX_HOST>` shows the banner with `MX_HOST` and the Let's Encrypt (or BYO) chain; the same on 587 and 2525.
- [ ] `kubectl -n email-gateway exec deploy/api -- node -e "fetch('http://127.0.0.1:3000/health/ready').then(r=>console.log(r.status))"` → 200 (the public Ingress routes only `/api/v1/`).
- [ ] `https://<PORTAL_HOST>/login` loads with a valid certificate; `http://` redirects to `https://`; log in as the bootstrap admin.
- [ ] Onboard a test domain of the customer, set its destination (the customer's mail server), send a test mail from an external mailbox to a test mailbox: the message appears in the portal as delivered and in the mailbox.
- [ ] Notification relay: trigger a test notification (e.g. invite a user); it arrives through `NOTIFY_SMTP_HOST` (MAIL-06).
- [ ] `kubectl -n email-gateway create job --from=cronjob/db-maintenance db-maintenance-manual` completes (partition maintenance, DATA-05).
- [ ] Outbound: send from a customer mailbox through the connector/submission; check SPF/DKIM/DMARC pass at the receiver and the PTR matches.

## 9. Upgrade and rollback

```bash
scripts/deploy.sh --kubeconfig ~/.kube/eg.yaml --registry <registry> --tag <new release> upgrade
```

`upgrade` = `migrate` then `apps`. Migrations are **forward-only**: rolling back to an older tag is safe only if the new release added no migration; a rollback past a migration needs a database restore ([backup-restore.md](../database/backup-restore.md#full-restore)). Take a full backup by hand before an upgrade with migrations. A failed migration leaves the old pods running; fix and re-run. Read the release notes for manual steps first.

## 10. Sizing and when to grow (D7)

The render is checked against requests ≤ 12 CPU / ≤ 40 GiB and memory limits ≤ 54 GiB (`check-overlay.mjs` prints the table; about 8 CPU / 36 GiB / 49 GiB at WP1), leaving ≥ 10 GiB for the OS, k3s, Traefik and the page cache. MySQL: 8 GiB buffer pool (writer), 4 GiB (replica), `max_connections` 400/200; the per-service pools sum well below 60 % of it (design §8). Grow when:

- beyond about 20k mails/day or CPU above 60 % sustained: raise the email-worker / scan-engine replicas first, then the smtp-adapter (remove the HPA deletion patch for those Deployments or set replicas);
- beyond about 100k/day or a database above about 50 GB: move the backup to xtrabackup and plan a second node or the AWS target (step 10.1).

DNSBLs refuse public resolvers: for blocklist queries at volume run a local caching resolver (unbound on the host) and set `RSPAMD_DNS_SERVERS`, `POSTFIX_POSTSCREEN_DNSBL_SITES` accordingly.

## 11. Readiness checklist mapping (report §8.2)

| Item                                            | Handled by                                                                                                       |
| ----------------------------------------------- | ---------------------------------------------------------------------------------------------------------------- |
| APP_ENV=production everywhere (CFG-01)          | `site.env` merged into `email-gateway-config`; `check-overlay.mjs` asserts it on every Node pod                  |
| Real TLS for MX and submission (TLS-01)         | `mx-tls` (cert-manager or BYO) mounted at the Postfix TLS paths; no snakeoil in the render                       |
| Notification relay (MAIL-06)                    | `NOTIFY_SMTP_*` from `site.env`, password as secret file; no discard relay; checklist item §8                    |
| S3 expiry ≥ MAIL_OBJECT_EXPIRY_DAYS             | §3 lifecycle 100 days = `MAIL_OBJECT_EXPIRY_DAYS`                                                                |
| Partition maintenance (DATA-05)                 | base `db-maintenance` CronJob + the `KubeJobFailed` alert (§15)                                                  |
| DB connection limits (DATA-09)                  | `connection_limit` per account in the generated URLs, `ATO_DATABASE_CONNECTION_LIMIT=4`, production MySQL config |
| URL deny list (CONTENT-04)                      | `URL_FETCH_DENY_CIDRS` in `site.env` (host IPs, 10.42/16, 10.43/16, LAN); checked                                |
| RECONCILE_QUEUES (MAIL-04)                      | base event-relay lists the 13 ledger queues; checked                                                             |
| Reinjection isolation, default-deny (DEP-02/03) | NetworkPolicies: ingress default-deny, 10026/10027 from the delivery-worker only                                 |
| .dockerignore (SEC-01)                          | secrets, keys, `.local/`, `generated/`, `*.age`, `owner-inputs.env` excluded                                     |
| K8S-01 / K8S-02                                 | click-service `ScheduleAnyway`, PDBs `maxUnavailable: 1` / image pins, no `:latest` (checked)                    |
| Lifecycle-expiry alert (MAIL-02)                | not in this step (14.1F)                                                                                         |
| ATP-6, CI, real providers, LLM, pen test        | not in this step (owner and external)                                                                            |

## 12. What the owner supplies

- **Machine:** Linux with a public IPv4, an OS disk and a data disk at `/srv/eg-data`, outbound port 25 open.
- **DNS:** A records of the four hosts; customer MX → `MX_HOST`; PTR = `MX_HOST`; SPF include; DKIM records per domain (portal); DMARC per customer domain.
- **S3:** region, endpoint/path-style for non-AWS, the three buckets of §3; the app, archive-jobs and backup-writer keys, plus the offline restore key.
- **Relay:** host, user, password, from address.
- **Alerting:** `ALERT_EMAIL_TO`/`ALERT_EMAIL_FROM` and optional webhook / heartbeat URLs (§15).
- **ACME:** the Let's Encrypt account email, or BYO certificates.
- **age keys:** backup recipient public key(s), the two custodian public keys (§14, §16).
- **Images:** registry and release tag.

## 13. Network isolation and Pod Security

The namespace has an ingress default-deny NetworkPolicy and one allow policy per destination (`network-policies.yaml`): Traefik → portal/api/api-assistant/click-service; the DB, Redis, RabbitMQ, redis-dkim and OpenSearch clients by name; Postfix 25/587 from anywhere; 10026/10027 from the delivery-worker only; Rspamd from Postfix and the scan engine; clamd from the attachment engine; from the namespace `eg-monitoring` only the named pod per destination (Prometheus to the app metrics ports, RabbitMQ 15692 and the Rspamd controller; each exporter to its own datastore; blackbox to 25/587; nothing to OpenSearch). `eg-monitoring` has its own ingress default-deny: only Prometheus reaches Alertmanager and the exporters, nothing reaches Prometheus over the network (operators use `kubectl port-forward`/`exec`). The base's egress policies still apply, with additive egress to the data-tier pods. The namespace enforces Pod Security `privileged` (Postfix host ports, data images starting as root) with `restricted` as warn/audit; `check-overlay.mjs` refuses host ports outside Postfix and any Node workload without `runAsNonRoot`. Known limits: OpenSearch has no authentication (NetworkPolicy only); egress default-deny is not part of this step; api-assistant's HTTPS egress is limited to the `assistant-llm-egress` component's ranges (patch in the LLM provider and S3 ranges if the assistant is used).

## 14. Backup

Design D8/D9, [ADR-0122](../architecture/adr/0122-single-node-backup-pitr-key-custody.md); full procedures in [backup-restore.md](../database/backup-restore.md#self-hosted-single-machine-k3s). RPO 5 minutes, RTO 4 hours.

- **What runs:** CronJob `mysql-backup` (02:15 UTC, after `db-maintenance`) dumps the **replica** with its SQL thread stopped (exact GTID set), `zstd` + `age`, to `s3://BACKUP_S3_BUCKET/BACKUP_S3_PREFIX/mysql/full/<UTC ts>/` with `manifest.json` uploaded last. Deployment `binlog-shipper` streams the **primary's** binlogs, rotates them every 5 minutes (`FLUSH BINARY LOGS`) and uploads each closed file to `.../mysql/binlog/<server_uuid>/`. Account: `gateway_backup` (`01-users.sh`, read-only plus replication privileges).
- **Bucket:** §3 (Object Lock 35 days, versioning, lifecycle 35 days / noncurrent 1 day). The in-cluster key is write-only; the restore key stays offline with the custodians.
- **age key, generated OFFLINE** (an air-gapped or at least non-cluster machine with `age` installed):

  ```bash
  age-keygen -o backup-age.key        # prints "Public key: age1..."; the file is the PRIVATE key
  ```

  Put the public key in `site.env` `BACKUP_AGE_RECIPIENTS` (several, comma-separated, if more than one person may restore). Give the private key file to the two custodians: it goes into the key bundle (§16, `--backup-age-identity`) and on their offline media; delete it from the generating machine. Without it, no backup can be read.

- **Install:** `scripts/deploy.sh ... backup`, then the first backup by hand (§6). Check: `kubectl -n email-gateway logs job/mysql-backup-initial` ends with `manifest uploaded`, and `kubectl -n email-gateway logs deploy/binlog-shipper` shows `shipped <uuid>/binlog.00000N`.
- **Restore and PITR:** [backup-restore.md](../database/backup-restore.md#full-restore). Quarterly drill: [backup-restore.md](../database/backup-restore.md#restore-drill-quarterly).
- **Not backed up** (rebuilt): redis-dkim, Redis, RabbitMQ, OpenSearch, Postfix spools, k3s state; mail and archive objects are the customer's S3 (table in backup-restore.md).

## 15. Monitoring and alerting

Design D11 (MON-01). Phase `monitoring`, namespace `eg-monitoring`:

| Component                                     | Notes                                                                                                                                                           |
| --------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Prometheus v3.6.0                             | 20 GiB PVC, 15 days (max 18 GB); every `infrastructure/monitoring/rules/*.rules.yml` plus `single-node.rules.yml`; app pods mapped to the Compose job names     |
| Alertmanager v0.28.1                          | Secret `alertmanager-config` (generated); critical → email at once (repeat 4 h), warnings → daily digest, optional webhook for all, `Watchdog` → heartbeat only |
| node-exporter v1.9.1                          | host CPU/memory/disks/inodes/clock; textfile collector `/var/lib/eg-node-exporter/textfile` (backup, binlog and Postfix queue metrics)                          |
| kube-state-metrics v2.16.0                    | Job/CronJob/pod state (`KubeJobFailed`, `PodCrashLooping`)                                                                                                      |
| blackbox-exporter v0.27.0                     | HTTPS probe of every Ingress host (certificate expiry for cert-manager and BYO), SMTP STARTTLS of `postfix:25` and `postfix-outbound:587`                       |
| mysqld-exporter ×2, redis-exporter ×2         | writer and replica (`gateway_exporter`), the cache Redis and redis-dkim (ACL user `dkim-monitor`: INFO-level commands only)                                     |
| Postfix `queue-metrics` sidecars (data phase) | `postqueue -j` every 30 s: messages and oldest age per queue                                                                                                    |

Alert list and actions: [runbooks/single-node.md](../runbooks/single-node.md) (host, Postfix queues, redis-dkim, certificates, backup, Jobs, Watchdog) plus the existing runbooks of every other rule file.

- **Recipients:** `site.env` `ALERT_EMAIL_TO` (comma list) and `ALERT_EMAIL_FROM`; mail goes through the customer relay (`NOTIFY_SMTP_*`, password `NOTIFY_SMTP_PASSWORD`). Optional owner inputs in `generated/owner-inputs.env`: `ALERT_WEBHOOK_URL` (chat/incident tool, receives every alert) and `HEARTBEAT_WEBHOOK_URL`. Re-run `generate-secrets.mjs` and `deploy.sh data` (applies the Secrets), then restart Alertmanager (`kubectl -n eg-monitoring rollout restart deploy/alertmanager`) after a change. `generated/alertmanager.yml` is a copy for review (`amtool check-config`).
- **Heartbeat (strongly recommended):** a dead machine sends no alert. Create a check at an external dead-man's-switch service that expects a ping at least every 5 minutes and alerts the on-call by itself when pings stop; put its URL in `HEARTBEAT_WEBHOOK_URL`. Alertmanager sends `Watchdog` (always firing) there every minute.
- **Access:** no Ingress. `kubectl -n eg-monitoring port-forward svc/prometheus 9090` / `svc/alertmanager 9093` through the SSH tunnel. Grafana dashboards, Loki and tracing are step 10.3.
- **Test the route once:** `kubectl -n eg-monitoring exec deploy/alertmanager -- amtool --alertmanager.url=http://127.0.0.1:9093 alert add InstallTest severity=critical` → an email arrives within a minute.

## 16. Key custody

Design D10 (OPS-01). The keys whose loss makes stored data unreadable are exported into one bundle that needs **two custodians** to open (dual control): `DATA_ENCRYPTION_KEY`, `ARCHIVE_ROOT_KEY` (+ its id), the archive export signing pair, DLP evidence, webhook/provider/threat-intel/assistant credential keys, URL token keys, sandbox keys, auth pepper and JWT secret, the DB root and replication passwords, the k3s `encryption-config.json` and server token, and the backup age private key. During a rotation it also carries the rotation keys the apps still read (archive root `previous-key`/`previous-key-id`, the webhook, threat-intel, provider, DLP and assistant `previous-key`, URL token `previous`/`previous-id`, sandbox `sample-key-previous`); absent ones are recorded as absent in the manifest.

1. Each custodian generates an age key on their own offline machine (`age-keygen -o custodian.key`) and hands over only the public key (`age1...`).
2. On the host, as root (it reads the k3s files), with `age` installed:

   ```bash
   scripts/export-key-bundle.sh --kubeconfig /etc/rancher/k3s/k3s.yaml \
     --custodian-a age1...A --custodian-b age1...B \
     --encryption-config /var/lib/rancher/k3s/server/cred/encryption-config.json \
     --server-token /var/lib/rancher/k3s/server/token \
     --backup-age-identity /media/offline/backup-age.key \
     --out /media/offline/eg-key-bundle-$(date -u +%Y%m%d).age
   ```

   The bundle is encrypted to custodian A, then that ciphertext to custodian B: either alone cannot open it. Copy it to a second offline medium; **never** into the backups bucket or a cloud drive.

3. **Verify** with both custodians present (each brings their identity file):

   ```bash
   scripts/verify-key-bundle.sh --kubeconfig /etc/rancher/k3s/k3s.yaml --bundle /media/offline/eg-key-bundle-....age \
     --identity-b custodian-b.key --identity-a custodian-a.key \
     --encryption-config /var/lib/rancher/k3s/server/cred/encryption-config.json \
     --server-token /var/lib/rancher/k3s/server/token
   ```

   It compares every item's SHA-256 with the live Secret/config values and prints only names and OK/MISMATCH. A rotation key that is live but not in the bundle, or in the bundle but no longer live, is a MISMATCH.

4. Run export + verify at install, after **every** key rotation step (adding a previous key, switching, removing it), and quarterly (with the restore drill). Keep `generated/secrets.yaml` with the same care: it holds every generated value. After a rotation done in the cluster, put the new values into `generated/secrets.yaml` too: `deploy.sh data` refuses a file whose key-bearing values differ from the live Secrets.
5. **Replacement machine:** `scripts/import-key-bundle.sh` (both custodians) writes the bundle's values into a fresh `generated/secrets.yaml` before `deploy.sh data`: [runbook "Machine loss"](../runbooks/single-node.md#machine-loss).

## 17. After the install: operations checklist

- [ ] First full backup run by hand and visible in S3 (with `manifest.json`); binlogs shipping.
- [ ] Key bundle exported to two offline media and verified by both custodians.
- [ ] `amtool alert add InstallTest severity=critical` email received; heartbeat check green at the external service.
- [ ] `BackupMetricsMissing`, `PostfixQueueMetricsMissing`, `RedisDkimDown` quiet on the Prometheus `/alerts` page.
- [ ] Restore drill scheduled (quarterly) with the restore key and the custodians.
