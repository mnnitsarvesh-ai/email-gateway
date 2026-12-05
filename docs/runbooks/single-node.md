# Single-machine k3s: host, mail-edge, backup and alerting runbook

Alerts of `infrastructure/monitoring/rules/single-node.rules.yml` (step K3S-1 D11; design [49-k3s-single-node.md](../plan/steps/49-k3s-single-node.md), [ADR-0122](../architecture/adr/0122-single-node-backup-pitr-key-custody.md)). They exist only on the single-node k3s target ([deployment guide](../deployment/single-node-k3s.md)): Prometheus, Alertmanager and the exporters run in the namespace `eg-monitoring`. Thresholds are starting values. **Critical** alerts are emailed at once (repeat every 4 h); **warnings** arrive as a daily digest; `Watchdog` goes only to the external heartbeat.

Commands below assume `K="kubectl --kubeconfig <file>"` on the operator workstation (SSH tunnel to the API) and `NS=email-gateway`. Never print Secret values; read them inside the pod from the mounted Secret file (`MYSQL_PWD="$(cat /run/secrets/mysql/root-password)"` expands in the container; the data tier gets its passwords as files, not environment variables).

- Mail edge: [PostfixQueueGrowing](#postfixqueuegrowing) · [PostfixOldestDeferredOld](#postfixoldestdeferredold) · [PostfixQueueMetricsMissing](#postfixqueuemetricsmissing) · [RedisDkimDown](#redisdkimdown)
- Host: [HostDiskFillingUp](#hostdiskfillingup) · [HostDataDiskLow](#hostdatadisklow) · [HostInodesLow](#hostinodeslow) · [HostMemoryLow](#hostmemorylow) · [HostCpuSaturated](#hostcpusaturated) · [HostClockSkew](#hostclockskew)
- Certificates: [CertificateExpiringSoon](#certificateexpiringsoon) · [CertificateExpiryCritical](#certificateexpirycritical)
- Backup: [BackupMissing](#backupmissing) · [BackupMetricsMissing](#backupmetricsmissing) · [BinlogShippingLagging](#binlogshippinglagging) · [BinlogStreamDown](#binlogstreamdown) · [BackupStuck](#backupstuck) · [BackupInProgress](#backupinprogress)
- Kubernetes: [KubeJobFailed](#kubejobfailed) · [PodCrashLooping](#podcrashlooping)
- Pipeline: [Watchdog](#watchdog) · [Alertmanager routing](#alertmanager-routing)
- Procedures: [Backup and restore](#backup-and-restore) · [Key custody](#key-custody)

## PostfixQueueGrowing

**Meaning.** More than 100 messages in maildrop/incoming/active/deferred of one Postfix (`instance_role` inbound or outbound), and more than 30 minutes ago, for 15 minutes. Series: `postfix_queue_messages` of the `queue-metrics` sidecar.

**First checks.** Inbound: smtp-adapter health and `SmtpIngestTempfails` ([mail-path.md](mail-path.md)); the scan path (`MailPathWorkerDown`). Outbound: `$K -n $NS exec postfix-outbound-0 -c postfix-outbound -- postqueue -p | tail` and the delay reasons (`connect timeout`, `4.7.x` reputation blocks, DNS).

**Safe actions.** Fix the cause, then `postqueue -f` in the container. Never delete queued mail without the owner's agreement. Procedures: [smtp-queue-backlog.md](smtp-queue-backlog.md), [delivery-deferred-backlog.md](delivery-deferred-backlog.md).

## PostfixOldestDeferredOld

**Meaning.** The oldest deferred message of one Postfix is older than 4 hours (the delay-warning time) for 10 minutes. It bounces at the 5-day queue lifetime.

**First checks.** `postqueue -j` in the container shows `delay_reason` per recipient (no addresses leave the pod through the metrics). Outbound: a destination that keeps deferring (greylisting loop, blocklisted egress IP, wrong PTR); inbound: a smtp-adapter LMTP failure.

**Safe actions.** As above. For a blocklisted IP, follow the provider's delisting procedure; check the PTR equals `MX_HOST`.

## PostfixQueueMetricsMissing

**Meaning.** For 10 minutes no fresh `postfix_queue_metrics_last_run_timestamp_seconds` for one role (missing, or older than 5 minutes), or `postfix_queue_metrics_up == 0` (postqueue cannot reach showq: the master is down).

**First checks.** `$K -n $NS get pod postfix-0 postfix-outbound-0`; `$K -n $NS logs postfix-0 -c queue-metrics`; on the host `ls -l /var/lib/eg-node-exporter/textfile/` (files `postfix_inbound.prom`, `postfix_outbound.prom`).

**Safe actions.** Restart the pod (`$K -n $NS delete pod postfix-0`; the spool is on its PVC). If only the textfile is missing, check the hostPath directory exists and that node-exporter mounts it.

## RedisDkimDown

**Meaning.** `redis_up{job="redis-dkim"} == 0` (or the exporter target is missing) for 2 minutes. rspamd-outbound cannot read signing keys; the reinject-outbound policy defers every outbound message (fail closed, nothing is lost for 5 days).

**First checks.** `$K -n $NS get pod redis-dkim-0`, its logs (the entrypoint refuses to start on a bad password: `refusing to start`). Exporter side: `$K -n eg-monitoring logs deploy/redis-dkim-exporter` (`NOAUTH`/`WRONGPASS` means the `monitor-password` of `email-gateway-redis-dkim` and the `redis-exporter` Secret differ: re-run `generate-secrets.mjs` and re-apply).

**Safe actions.** Restart redis-dkim (`$K -n $NS delete pod redis-dkim-0`). It has no persistence by design: the api's publisher refills it within one sync interval (watch `dkim_*` metrics of the api, then `postqueue -f` on postfix-outbound). Background: ADR-0020.

## HostDiskFillingUp

**Meaning.** A host filesystem is below 40 % free and its 6-hour trend reaches zero within 24 hours.

**First checks.** On the host: `df -h`, `du -xh --max-depth=2 /srv/eg-data/k3s-storage | sort -h | tail`. Usual growers: MySQL binlogs (7-day expiry), the Postfix spools, Prometheus TSDB (capped at 18 GB), container images (`k3s crictl rmi --prune`), journald.

**Safe actions.** `k3s crictl rmi --prune`; `journalctl --vacuum-size=1G`. Never delete files inside a PVC directory by hand. Grow the disk if the growth is real.

## HostDataDiskLow

**Meaning.** The data disk (`/srv/eg-data`, every local-path PVC) is below 15 % free for 10 minutes. Critical: MySQL stops writing when it is full, then mail ingestion tempfails. Local-path volumes have no per-PVC quota and report no kubelet volume stats, so this is the PVC-fill signal.

**First checks.** `du -sh /srv/eg-data/k3s-storage/*` (one directory per PVC, named after the claim). MySQL: `SHOW BINARY LOGS` size; binlog staging of the shipper (`binlog-staging`): files without `.shipped` mean shipping is failing (`BinlogShippingLagging`).

**Safe actions.** Fix shipping first (staging prunes shipped files after 2 days). `PURGE BINARY LOGS BEFORE NOW() - INTERVAL 3 DAY` only after confirming the shipper has shipped them (S3 listing with the restore key). Extend the disk (LVM/cloud volume resize) for real growth.

## HostInodesLow

**Meaning.** A host filesystem has less than 10 % free inodes for 15 minutes.

**First checks.** `df -i`; `find /srv/eg-data/k3s-storage -xdev -type f | cut -d/ -f5 | sort | uniq -c | sort -n | tail` (Postfix spools, binlog staging, container layers).

**Safe actions.** As for disk; xfs allocates inodes dynamically, ext4 needs a re-format with more inodes to fix it permanently.

## HostMemoryLow

**Meaning.** Less than 10 % of host memory available for 15 minutes. The OOM killer picks the largest pods next (MySQL, OpenSearch).

**First checks.** `$K top pods -A --sort-by=memory | head` (metrics-server is part of k3s); `free -m`. The budget (D7) caps memory limits at 54 GiB of 64.

**Safe actions.** Scale down off-path workloads (`api-assistant`, `report-renderer`, `url-browser-worker`) temporarily; never MySQL or Postfix. Persistent pressure: lower `innodb_buffer_pool_size` in `zz-production-primary.cnf` or add memory.

## HostCpuSaturated

**Meaning.** The host has been more than 90 % busy for 30 minutes.

**First checks.** `$K top pods -A --sort-by=cpu | head`; a mail flood (`PostfixQueueGrowing`), a re-index, ClamAV signature reload.

**Safe actions.** Sustained use above 60 % is the growth signal of the guide's sizing section: raise the scan engines first, then smtp-adapter, then plan more cores or the AWS target.

## HostClockSkew

**Meaning.** The kernel reports the clock unsynchronised, or more than 50 ms off, for 10 minutes. TLS, DKIM signatures, TOTP and S3 request signing need a correct clock.

**First checks and actions.** `chronyc tracking`, `chronyc sources -v`; restart chrony; check the provider allows NTP (UDP 123) out.

## CertificateExpiringSoon

**Meaning.** A certificate served by an Ingress host (blackbox `https_any`) or by Postfix 25/587 (STARTTLS probe) expires in less than 14 days (but more than 3) for 1 hour. cert-manager renews 30 days ahead, so renewal is failing, or a BYO certificate was not replaced.

**First checks.** `$K -n $NS get certificate,certificaterequest,order,challenge`; `$K -n cert-manager logs deploy/cert-manager --tail=100`. HTTP-01 needs port 80 reachable from the Internet and the A records correct.

**Safe actions.** Fix the challenge, then `cmctl renew <name>` (or delete the Certificate's Secret to force a new issuance). BYO: replace the Secret and reload Postfix ([smtp-tls-cert-rotation.md](smtp-tls-cert-rotation.md#k3s-single-node)).

## CertificateExpiryCritical

**Meaning.** Less than 3 days left. Browsers, connector customers and MTAs enforcing MTA-STS/DANE will refuse the certificate once it expires.

**Actions.** As above, now. If ACME cannot be fixed in time, install a BYO certificate (`components/tls-byo` procedure of the guide) for the affected name.

## BackupMissing

**Meaning.** No successful full backup (`eg_backup_last_success_timestamp_seconds{kind="mysql_full"}`) for more than 26 hours. The PITR window still works from the previous full backup plus binlogs, but the replay grows and the 35-day window shrinks.

**First checks.** `$K -n $NS get cronjob mysql-backup; $K -n $NS get jobs -l app.kubernetes.io/name=mysql-backup`; logs of the last Job. Typical causes: replica unhealthy or lagging (the script refuses), S3 credentials or bucket policy (`AccessDenied`: the key must allow `s3:PutObject` and `s3:AbortMultipartUpload` under the prefix), an invalid `BACKUP_AGE_RECIPIENTS`.

**Safe actions.** Fix, then run one by hand: `$K -n $NS create job --from=cronjob/mysql-backup mysql-backup-manual-$(date +%s)`. Confirm the replica SQL thread runs afterwards (`SHOW REPLICA STATUS\G` on `mysql-replica-0`): the script's trap restarts it, a killed pod cannot (`START REPLICA SQL_THREAD`).

## BackupMetricsMissing

**Meaning.** For 30 minutes no backup or binlog metric at all: the backup never ran since the install, the textfile directory `/var/lib/eg-node-exporter/textfile` is not shared between the backup pods and node-exporter, or the shipper is not running.

**First checks.** `ls -l /var/lib/eg-node-exporter/textfile/` on the host (expected `eg_backup_mysql_full.prom`, `eg_backup_mysql_full_state.prom`, `eg_binlog.prom`, `postfix_*.prom`); `$K -n $NS get deploy binlog-shipper`.

**Safe actions.** After a fresh install run the first backup by hand (command above). The init container `textfile-permissions` sets the directory to group 10001, mode 2775; re-create the pod if it was changed.

## BinlogShippingLagging

**Meaning.** The binlog shipper has not caught up (every closed binlog uploaded) for more than 15 minutes. RPO is 5 minutes: transactions since the last caught-up time would be lost with the primary's disk.

**First checks.** `$K -n $NS logs deploy/binlog-shipper --tail=50`: `upload ... failed` (S3, credentials, Object Lock requires Content-MD5, which rclone sends), `cannot start the stream` (account, primary down), staging disk full.

**Safe actions.** Fix the cause; the shipper retries every 30 s and uploads every pending file in order. Restarting the pod is safe (it resumes from its staging PVC). If the primary has already purged binlogs that were never shipped (7-day expiry), take a full backup at once.

## BinlogStreamDown

**Meaning.** `eg_binlog_stream_up == 0` for 5 minutes: mysqlbinlog is not streaming from the primary.

**First checks.** Shipper logs; `SHOW PROCESSLIST` on the primary (a `Binlog Dump GTID`/`Binlog Dump` thread from user `gateway_backup`); the account exists (`SELECT user FROM mysql.user` as root; re-run the `mysql-grants` Job if missing).

**Safe actions.** `$K -n $NS rollout restart deploy/binlog-shipper`. A rebuilt primary (new `server_uuid`) is detected automatically (new staging directory and S3 prefix).

## BackupStuck

**Meaning.** `eg_backup_running` has stayed 1 for more than 2 hours (a killed backup pod cannot reset it). While `BackupInProgress` fires, the replica alerts are inhibited; after 2 hours this alert ends that.

**Actions.** Check the Job (`activeDeadlineSeconds` is 3 h) and the replica (`START REPLICA SQL_THREAD` if `Replica_SQL_Running: No`). A successful next run resets the metric; to clear it at once, delete `eg_backup_mysql_full_state.prom` on the host.

## BackupInProgress

**Not a notification** (routed to the `null` receiver). Fires while the nightly dump runs (at most 2 hours) and inhibits `MysqlReplicationLagHigh` and `MysqlReplicationStopped` ([atp-monitoring.md](atp-monitoring.md#datastores)): the dump stops the replica SQL thread on purpose (D8). The api falls back to the writer above `DATABASE_READ_MAX_LAG_SECONDS`.

## KubeJobFailed

**Meaning.** A watched Job ended in `Failed` for 5 minutes: `db-maintenance-*` (partition maintenance, DATA-05: the next month's partitions), `mysql-backup-*`, `db-migrate`, `mysql-grants` or `mysql-replica-setup`.

**First checks.** `$K -n $NS logs job/<job_name>`. db-maintenance: [partitioning.md](../database/partitioning.md); migrate: the release notes and `db:status` (a failed migration stops `deploy.sh` before the apps, the old pods keep running).

**Safe actions.** Fix, re-run (`create job --from=cronjob/db-maintenance ...`, or `deploy.sh migrate`), then delete the failed Job: the alert stays while it exists.

## PodCrashLooping

**Meaning.** A container in `email-gateway` or `eg-monitoring` has been in `CrashLoopBackOff` for 15 minutes.

**First checks.** `$K -n <ns> describe pod <pod>` (events, last state, OOMKilled), `$K -n <ns> logs <pod> -c <container> --previous`. Config validation failures name the variable.

## Watchdog

Always firing. Alertmanager sends it **only** to the heartbeat webhook (`HEARTBEAT_WEBHOOK_URL`, an external dead-man's switch such as a healthchecks-style service, repeated every minute). When the external service stops receiving it, the machine, Prometheus, Alertmanager or the network is down; nothing inside the machine can report that. The guide strongly recommends configuring it. There is no "quiet" state.

## Alertmanager routing

Configuration: the Secret `alertmanager-config` (generated by `scripts/generate-secrets.mjs` from `site.env` `ALERT_EMAIL_TO`/`ALERT_EMAIL_FROM`, the `NOTIFY_SMTP_*` relay, and the owner inputs `NOTIFY_SMTP_PASSWORD`, `ALERT_WEBHOOK_URL`, `HEARTBEAT_WEBHOOK_URL`). Routes: `Watchdog` → heartbeat; `BackupInProgress` → nowhere; every alert with a severity → the optional webhook; `severity=critical` → email (group wait 30 s, repeat 4 h); everything else → email digest (group wait 5 min, interval 1 h, repeat 24 h). Inhibitions: `BackupInProgress` silences the replica lag/stopped alerts; a critical alert silences the warning of the same alert and instance.

**No email arrives:** `$K -n eg-monitoring logs deploy/alertmanager` (`smtp`, `authentication failed`, TLS); test the relay from the cluster (guide §8). Silences: `$K -n eg-monitoring port-forward svc/alertmanager 9093` and the UI, or `amtool --alertmanager.url=http://127.0.0.1:9093 silence add ...`.

## Backup and restore

Full procedure, RPO/RTO, what is and is not backed up, PITR replay, replica re-seed and the quarterly restore drill: [backup-restore.md](../database/backup-restore.md#self-hosted-single-machine-k3s). Design: [ADR-0122](../architecture/adr/0122-single-node-backup-pitr-key-custody.md).

## Machine loss

The host is gone (disk, board, provider); the customer's S3 (backups, mail and archive objects) and the offline key bundle survive. RTO: about 4 hours once a replacement machine is available (restore drill timings plus host and k3s preparation); both custodians and the offline restore key must be reachable. Never run the plain install (`generate-secrets.mjs` then `deploy.sh data`) on its own: its first run creates NEW keys, and a restored database cannot be decrypted with them (provider credentials, DLP evidence, archive envelopes).

1. **Host and k3s:** guide [§1-§2](../deployment/single-node-k3s.md#1-machine-preparation) on the replacement machine (same host names; repoint DNS/MX to its IP if it changed). Check out the release and put the private `site.env` back (kept with the release).
2. **Owner inputs:** `node scripts/generate-secrets.mjs` once to create `generated/owner-inputs.env`; fill it from the owner's records (S3 app/archive-jobs/backup keys, relay password, optional keys).
3. **Import the key bundle** (both custodians present, each with their identity file; `age` and Node 22 on the host):

   ```bash
   scripts/import-key-bundle.sh --bundle /media/offline/eg-key-bundle-<date>.age      --identity-b custodian-b.key --identity-a custodian-a.key      --backup-age-identity-out /dev/shm/backup-age.key
   ```

   It decrypts (B, then A), checks every item against the manifest, refuses when the bundle's `ARCHIVE_ROOT_KEY_ID` differs from the overlay's (set it in `site.env` first), and runs `generate-secrets.mjs --import`: every key-bearing value (rotation keys included) comes from the bundle, every other value is new and the connection URLs are re-derived. The backup age private key goes to tmpfs for the restore.

4. **Install up to the database:** `scripts/deploy.sh ... cluster`, then `data` (`check-live-keys.sh` finds no live Secrets on the new cluster and applies the imported file).
5. **Restore and replay** into the fresh primary: [backup-restore.md "Full restore"](../database/backup-restore.md#full-restore) and ["PITR replay"](../database/backup-restore.md#pitr-replay) (restore pod with the offline restore key and `/dev/shm/backup-age.key`), then ["After a restore"](../database/backup-restore.md#after-a-restore) (migrate, replica re-seed, checks).
6. **Apps, monitoring, backup:** `deploy.sh ... apps`, `monitoring`, `backup`; first backup by hand (guide §6).
7. **Keys:** `scripts/verify-key-bundle.sh` against the new cluster (both custodians): every item OK except the k3s `encryption-config.json` and server token, which belong to the old server (run it without `--encryption-config`/`--server-token`). Then export a NEW bundle on this host (guide §16) and delete `/dev/shm/backup-age.key`.
8. **Check:** sign in to the portal, open a provider integration (decrypts its credential), open an archived message (unwraps its envelope), send a test message through the mail path.

If `deploy.sh data` reports `REFUSED: ... differ from the live Secrets`, the cluster already holds other keys (a partial earlier attempt): find out which values are right before using `--allow-key-change`.

## Key custody

Exporting and verifying the dual-control key bundle (DEK, archive root key, signing keys, rotation keys, DB root, k3s encryption config and token, the backup age private key): [single-node-k3s.md](../deployment/single-node-k3s.md#16-key-custody) and [backup-restore.md](../database/backup-restore.md#key-custody). Restoring it on a replacement machine: [Machine loss](#machine-loss).
