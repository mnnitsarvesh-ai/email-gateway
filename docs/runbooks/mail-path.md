# Runbook: core mail-path alerts

Step 14.1 (audit finding MON-01). Rules [`mail-path.rules.yml`](../../infrastructure/monitoring/rules/mail-path.rules.yml), promtool test [`tests/mail-path.rules.test.yml`](../../infrastructure/monitoring/tests/mail-path.rules.test.yml). They watch the path every message takes: Postfix → smtp-adapter (policy, LMTP ingestion) → email-worker → policy-engine → delivery-worker. The detailed procedures stay in the existing SMTP runbooks linked below.

On the single-machine k3s target Alertmanager routes these alerts (critical: email at once; [single-node.md](single-node.md#alertmanager-routing)); on Compose they are visible on the Prometheus `/alerts` page only (see [Not yet covered](#not-yet-covered)). Thresholds are starting values. No alert carries a tenant label; find the tenant behind a symptom in the smtp-adapter logs (`queueId`, `organizationId`), never through a new metric label.

Why these alerts are critical: a tempfail never loses mail at once, it keeps it in the Postfix queue, and Postfix bounces it to the sender after `maximal_queue_lifetime` (5 days, `infrastructure/postfix/main.cf`).

- [SmtpAdapterDown](#smtpadapterdown) · [MailPathWorkerDown](#mailpathworkerdown) · [SmtpIngestTempfails](#smtpingesttempfails) · [SmtpIngestStoreErrors](#smtpingeststoreerrors) · [SmtpPolicyTempfails](#smtppolicytempfails) · [Not yet covered](#not-yet-covered)

## SmtpAdapterDown

**Meaning.** `up{job="smtp-adapter"} == 0` for 2 minutes. Postfix gets no policy (10040), lookup (10041), SASL (10042) or LMTP (10050-10053) answers from that instance.

**First checks and actions.** Follow [smtp-policy-service-down.md](smtp-policy-service-down.md). Then watch the queue drain: [smtp-queue-backlog.md](smtp-queue-backlog.md).

## MailPathWorkerDown

**Meaning.** An email-worker, policy-engine or delivery-worker instance has not answered its scrape for 5 minutes (label `job`). Stored mail waits in RabbitMQ; nothing is lost, but scanning, the policy decision or delivery stops for that instance. With one replica (single machine) the whole stage stops; `WorkQueueNoConsumer` ([rabbitmq-messaging.md](rabbitmq-messaging.md)) usually fires too.

**First checks.** `docker compose ps <service>` / the pod's status, its logs and `/health/ready` (it names the failing dependency).

**Safe actions.** Restart the service; consumers resume from the queues. Deliveries waiting on a remote server: [delivery-deferred-backlog.md](delivery-deferred-backlog.md).

## SmtpIngestTempfails

**Meaning.** `smtp_ingest_messages_total{outcome="tempfail"}` increased in every 15-minute window for 15 minutes for one `direction` (inbound, outbound or journal): LMTP ingestion answers 451 because the EML upload to S3 or the MySQL writer transaction fails.

**First checks and actions.** [smtp-persistence-failure.md](smtp-persistence-failure.md) (expired or revoked S3 credentials, bucket policy, MySQL writer, missing partitions, full disk). When fixed, flush the queues (`postqueue -f`) as that runbook describes.

## SmtpIngestStoreErrors

**Meaning.** `smtp_ingest_s3_errors_total` or `smtp_ingest_db_errors_total` increased in every 10-minute window for 10 minutes. Usually fires together with `SmtpIngestTempfails`; alone it means retries inside ingestion still succeed but a store is unhealthy.

**First checks.** Which counter rises; then [smtp-persistence-failure.md](smtp-persistence-failure.md).

## SmtpPolicyTempfails

**Meaning.** `smtp_policy_decisions_total{action="tempfail"}` increased in every 10-minute window for 10 minutes in one `context` (inbound, submission, relay, reinject-inbound, reinject-outbound): the adapter answers `DEFER_IF_PERMIT 4.3.5 Policy service temporarily unavailable` because its Redis or MySQL lookups fail or time out.

**First checks.** smtp-adapter `/health/ready` and logs (component `policy-decision`), Redis (`RedisDown`) and MySQL (`MysqlDown`) of [atp-monitoring.md](atp-monitoring.md#datastores). Procedure: [smtp-policy-service-down.md](smtp-policy-service-down.md).

## Not yet covered

Updated 2026-12-05 (step K3S-1 WP2). On the **single-machine k3s target** the signals that were missing here are now watched by `single-node.rules.yml` and routed by Alertmanager ([single-node.md](single-node.md)):

- Postfix queue size and oldest deferred message: `PostfixQueueGrowing`, `PostfixOldestDeferredOld`, `PostfixQueueMetricsMissing` (the `queue-metrics` sidecar, `postqueue -j` every 30 s).
- redis-dkim reachability: `RedisDkimDown` (its own exporter on the `dkim-monitor` ACL user).
- Host disk, inode, memory, CPU and clock: `HostDiskFillingUp`, `HostDataDiskLow`, `HostInodesLow`, `HostMemoryLow`, `HostCpuSaturated`, `HostClockSkew` (node-exporter).
- Alertmanager with receivers: critical by email at once, warnings as a daily digest, an optional webhook, `Watchdog` to an external heartbeat. The alerts on this page page someone there.

Still not covered anywhere:

- rspamd-outbound soft rejects (no metric of the DKIM signer is scraped yet; step 10.3 dashboards).
- The Compose stack and the AWS target: Compose has no Alertmanager (alerts stay on the Prometheus `/alerts` page; check `postqueue -j | wc -l` daily, [smtp-queue-backlog.md](smtp-queue-backlog.md)); the AWS target's routing and its managed-service equivalents are step 10.3.
