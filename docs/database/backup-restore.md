# Backup and restore

Design: [D9](../plan/steps/01-database.md#d9-retention-backup-and-restore-documentation-deliverables) (database step) and, for the single-machine target, [step K3S-1 D8-D10](../plan/steps/49-k3s-single-node.md#d8-backups-logical-full--continuous-binlogs-adr-0122) with [ADR-0122](../architecture/adr/0122-single-node-backup-pitr-key-custody.md). MySQL holds metadata and configuration. Mail content is in S3, so a restore has to keep both consistent (see [Consistency with S3](#consistency-with-s3)).

| Target                                                  | RPO                                     | RTO                                                                   | Status                                                                                                  |
| ------------------------------------------------------- | --------------------------------------- | --------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| [Single machine (k3s)](#self-hosted-single-machine-k3s) | 5 minutes (binlogs shipped every 5 min) | 4 hours on the same machine (fresh primary, restore, replay, re-seed) | restore drill on a throwaway k3s, 2026-12-05 ([timings](#drill-record)); replacement machine: see below |
| [AWS (RDS / Aurora)](#production-rds--aurora-mysql)     | ≤ 5 minutes (RDS PITR)                  | ≤ 1 hour (restore to a new instance, repoint)                         | target, verified by the step 10.2 drill                                                                 |

## Self-hosted single machine (k3s)

The first-production target ([single-node-k3s.md](../deployment/single-node-k3s.md)) runs MySQL 8.4 as a writer plus a GTID replica on one machine. Backups leave the machine encrypted, to the customer's S3:

| Piece              | Where                                                      | What                                                                                                                                                                                                                                                     |
| ------------------ | ---------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Nightly full dump  | CronJob `mysql-backup`, 02:15 UTC, against **the replica** | `mysqldump --single-transaction --set-gtid-purged=ON --routines --triggers --events --hex-blob` of `email_gateway`, with the replica SQL thread stopped for an exact GTID set; `zstd` → `age` → S3 `<prefix>/mysql/full/<UTC ts>/`, `manifest.json` last |
| Continuous binlogs | Deployment `binlog-shipper`, against **the primary**       | `mysqlbinlog --read-from-remote-server --raw --stop-never` into a staging PVC; `FLUSH BINARY LOGS` every 5 min; each closed file `age`-encrypted to `<prefix>/mysql/binlog/<server_uuid>/<file>.age`                                                     |
| Encryption         | age, recipients `BACKUP_AGE_RECIPIENTS` (site.env)         | the private key is generated offline and never enters the cluster; the custodians hold it ([key custody](#key-custody))                                                                                                                                  |
| S3 access          | Secret `email-gateway-s3-backup`                           | write-only: `s3:PutObject` and `s3:AbortMultipartUpload` under the prefix. The restore key (Get/List) is offline                                                                                                                                         |
| Bucket             | `BACKUP_S3_BUCKET`                                         | versioning, Object Lock default retention 35 days (governance or compliance), lifecycle: expire after 35 days, noncurrent after 1 day. PITR window: 35 days                                                                                              |
| Metrics and alerts | node-exporter textfile collector                           | `eg_backup_*`, `eg_binlog_*`; alerts `BackupMissing`, `BackupMetricsMissing`, `BinlogShippingLagging`, `BinlogStreamDown`, `BackupStuck` ([runbook](../runbooks/single-node.md#backupmissing))                                                           |

**Replacement machine** (the host is lost): install k3s, import the key bundle (both custodians) into a fresh `generated/secrets.yaml`, then data, restore, replay, migrate, apps: [runbook "Machine loss"](../runbooks/single-node.md#machine-loss). The 4-hour RTO above is drilled for the same machine only; on a replacement machine add the host and k3s preparation (guide §1-§2) and the custodians' availability. The import, the deploy guard and the bundle round trip are tested (`infrastructure/kubernetes/test/key-bundle/run.sh`, smoke `drill-keys`); a full drill on a second machine is a pre-launch checklist item ([readiness report](../audit/14.1-readiness-report.md)).

Scripts (image `email-gateway/backup`, `infrastructure/backup/scripts/`): `mysql-full-backup.sh`, `binlog-shipper.sh`, `restore-full.sh`, `pitr-replay.sh`. Credentials are files moved into a tmpfs option file; never on a command line, never in a child's environment, never printed.

### What is backed up and what is rebuilt

| Data                                | Backed up?                                             | Recovery                                                                                                              |
| ----------------------------------- | ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------- |
| MySQL `email_gateway`               | yes: nightly full + binlogs (RPO 5 min)                | this section                                                                                                          |
| MySQL accounts (`mysql.*`)          | no                                                     | re-created by `01-users.sh` (mysql init, `mysql-replica-setup`, `mysql-grants`) from the Secret `email-gateway-mysql` |
| redis-dkim                          | no (no persistence by design)                          | refilled from MySQL ciphertext by the api publisher within one sync interval                                          |
| Redis (cache, rate limits, windows) | no                                                     | rebuilt by use; Rspamd Bayes/fuzzy state relearns                                                                     |
| RabbitMQ                            | no                                                     | topology declared by the apps and `rabbitmq-init`; the outbox replays events not yet published                        |
| OpenSearch                          | no                                                     | rebuilt by the archive reindex CLI                                                                                    |
| Postfix spools                      | no (transient)                                         | drain before maintenance; a disk loss loses mail queued but not yet handed off (documented risk)                      |
| k3s state                           | no                                                     | reproducible from git, the private `site.env`, the owner inputs and the key bundle (`import-key-bundle.sh`)           |
| Mail and archive objects            | the customer's S3 (versioning; Object Lock on archive) | the customer's S3 durability                                                                                          |
| Keys (DEK, archive root key, ...)   | the [key bundle](#key-custody), offline                | both custodians                                                                                                       |

### The restore pod

Every restore step runs in a one-off pod of the backup image in `email-gateway` (the NetworkPolicy `allow-mysql-clients` admits the label `app.kubernetes.io/name: mysql-restore` to MySQL). The restore key and the backup age **private** key are brought in only for the restore, as a temporary Secret, and deleted afterwards:

```bash
K="kubectl --kubeconfig <file> -n email-gateway"
# On the operator workstation; the private key file comes from the custodians (offline media).
$K create secret generic mysql-restore-material \
  --from-file=s3-access-key-id=restore-key-id.txt --from-file=s3-secret-access-key=restore-secret.txt \
  --from-file=age-identity=backup-age.key
$K apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata: { name: mysql-restore, labels: { app.kubernetes.io/name: mysql-restore } }
spec:
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext: { runAsNonRoot: true, runAsUser: 10001, runAsGroup: 10001, fsGroup: 10001 }
  containers:
    - name: restore
      image: <registry>/email-gateway/backup:<release>
      command: [sleep, '86400']
      env:
        - { name: BACKUP_S3_BUCKET, value: <BACKUP_S3_BUCKET> }
        - { name: BACKUP_S3_PREFIX, value: <BACKUP_S3_PREFIX> }
        - { name: BACKUP_S3_REGION, value: <BACKUP_S3_REGION> }
        - { name: BACKUP_S3_ENDPOINT, value: '' }          # non-AWS: https://<endpoint>
        - { name: BACKUP_S3_FORCE_PATH_STYLE, value: 'false' }
        - { name: MYSQL_ROOT_PASSWORD_FILE, value: /run/secrets/mysql/root-password }
        - { name: S3_RESTORE_ACCESS_KEY_ID_FILE, value: /run/secrets/restore/s3-access-key-id }
        - { name: S3_RESTORE_SECRET_ACCESS_KEY_FILE, value: /run/secrets/restore/s3-secret-access-key }
      volumeMounts:
        - { name: mysql, mountPath: /run/secrets/mysql, readOnly: true }
        - { name: restore, mountPath: /run/secrets/restore, readOnly: true }
        - { name: work, mountPath: /restore }
        - { name: tmp, mountPath: /run/eg-backup }
      securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
  volumes:
    - { name: mysql, secret: { secretName: email-gateway-mysql, items: [{ key: root-password, path: root-password }] } }
    - { name: restore, secret: { secretName: mysql-restore-material, defaultMode: 0440 } }
    - { name: work, emptyDir: {} }        # holds one ciphertext copy: size it for the dump
    - { name: tmp, emptyDir: { medium: Memory, sizeLimit: 16Mi } }
YAML
# ... restore steps below ..., then:
$K delete pod mysql-restore && $K delete secret mysql-restore-material
```

### Full restore

1. **Stop writers.** Scale the apps to 0 (`$K scale deploy --all --replicas=0` in `email-gateway` after noting the counts, or keep only what you need), so nothing writes during the restore. Leave `binlog-shipper` running until step 3 when the old primary is still alive: wait until `eg_binlog_pending_files` is 0 (or run `FLUSH BINARY LOGS` as root and wait 30 s), so every transaction up to the incident is in S3.
2. **Find the backup.** The newest complete backup before the incident: `restore-full.sh --backup latest` picks the newest directory with a `manifest.json`; a directory without one is an incomplete run and is refused.
3. **Fresh primary data directory** (a new `server_uuid`, so its GTIDs never overlap the backup's and the shipper starts a new S3 prefix):

   ```bash
   $K scale statefulset/mysql --replicas=0
   $K delete pvc data-mysql-0          # the damaged data directory; on a new machine it does not exist
   $K scale statefulset/mysql --replicas=1 && $K rollout status statefulset/mysql
   ```

   The init creates the empty schema and every account (`01-users.sh`).

4. **Load the backup** (verifies the ciphertext SHA-256 against the manifest before decrypting, refuses a non-empty schema or an overlapping GTID set):

   ```bash
   $K exec mysql-restore -- /opt/eg-backup/restore-full.sh --backup <UTC ts>|latest \
     --identity /run/secrets/restore/age-identity --yes
   ```

   An in-place restore over the same server (no new data directory) needs `--reset-binary-logs` (`RESET BINARY LOGS AND GTIDS`; ship its binlogs first).

5. **Replay the binlogs** ([PITR replay](#pitr-replay)), then the [after-restore steps](#after-a-restore).

### PITR replay

The dump sets `gtid_purged` to the backup's GTID set, so replaying every shipped binlog of the old primary skips what the dump already contains (GTID auto-skip) and applies the rest in order. Stop before the bad transaction with its GTID (preferred) or a time:

1. **Find the bad transaction.** Decode the shipped binlogs (nothing is applied):

   ```bash
   $K exec mysql-restore -- /opt/eg-backup/pitr-replay.sh --backup <UTC ts> \
     --identity /run/secrets/restore/age-identity --decode-to /restore/decoded.sql
   $K exec mysql-restore -- grep -n -B12 -i '^DROP DATABASE\|^DROP TABLE\|^TRUNCATE' /restore/decoded.sql
   ```

   The GTID is the `SET @@SESSION.GTID_NEXT= '<server_uuid>:<n>'` line above the statement. For row changes (a mass `DELETE`/`UPDATE`), search the decoded `### DELETE FROM` pseudo-SQL and the `# at` / `#<date>` headers.

2. **Replay without it:**

   ```bash
   $K exec mysql-restore -- /opt/eg-backup/pitr-replay.sh --backup <UTC ts> \
     --identity /run/secrets/restore/age-identity --apply --exclude-gtids '<uuid>:<n>'
   # or up to a point in time (UTC, the server and the image run in UTC):
   #   --apply --stop-datetime '2026-12-05 07:10:00'
   ```

   `--backup` takes the old primary's `server_uuid` from the manifest (`--server-uuid` names another one, for example when the primary was rebuilt inside the window; replay each server's binlogs in order). `--from-file binlog.000123` skips older files to save the download. A failed replay is safe to re-run after the cause is fixed: already applied GTIDs are skipped.

### After a restore

1. **Grants and migrations:** `scripts/deploy.sh --kubeconfig <file> migrate` re-runs `db-migrate` (must report no pending migration: the history matches the release) and `mysql-grants` (the click/intel table grants).
2. **Re-seed the replica by CLONE**, always after a restore: the restored data was loaded without binlogging, so a replica that simply reconnects to the new primary keeps its own (damaged) data and diverges; `mysql-replica-setup` would even report "Replication resumed" (found by the 2026-12-05 drill). Forget the replication configuration first, then let the Job clone the primary ([replication.md](replication.md#re-seed-the-replica)):

   ```bash
   $K exec mysql-replica-0 -c mysql -- bash -c 'MYSQL_PWD="$(cat /run/secrets/mysql/root-password)" mysql -uroot -e "STOP REPLICA; RESET REPLICA ALL"'
   scripts/deploy.sh --kubeconfig <file> data     # recreates mysql-replica-setup: CLONE + GTID replication
   ```

3. **Verification queries** (as root on `mysql-0`, then on `mysql-replica-0`):

   ```sql
   SELECT @@GLOBAL.gtid_executed;                                  -- contains the backup set + replay
   SELECT COUNT(*) FROM information_schema.TABLES WHERE TABLE_SCHEMA = 'email_gateway';
   SELECT COUNT(*) FROM email_gateway._prisma_migrations;          -- = the release's migration count
   SELECT TABLE_NAME, COUNT(*) FROM information_schema.PARTITIONS
     WHERE TABLE_SCHEMA = 'email_gateway' AND PARTITION_NAME IS NOT NULL GROUP BY 1;
   SELECT COUNT(*) FROM email_gateway.email_messages WHERE created_at > NOW() - INTERVAL 1 DAY;
   ```

   Compare the counts of key tables with the last known values (metrics, the replica before the incident). Run `db-maintenance` once (`$K create job --from=cronjob/db-maintenance db-maintenance-after-restore`): it must only add future partitions.

4. **S3 consistency:** read a sample of recent messages in the portal and fetch their EML ([Consistency with S3](#consistency-with-s3)); objects newer than the restore point are orphans and harmless.
5. **Scale the apps back**, confirm `MysqlReplicationStopped`/`BackupMissing` are quiet, take a full backup by hand (`$K create job --from=cronjob/mysql-backup mysql-backup-after-restore`), delete the restore pod and Secret, and record the times.

### Restore drill (quarterly)

Run it on a scratch machine or a throwaway k3s (never the production cluster), with the real backups bucket read through the restore key:

- [ ] Note the time; pick a backup of the window and a point in time after it.
- [ ] Bring up MySQL 8.4 with the overlay's `data` phase (or the smoke harness, `infrastructure/kubernetes/test/single-node-smoke/smoke.sh`, TEST-ONLY), restore the full backup, replay to the chosen point.
- [ ] Run the [verification queries](#after-a-restore) and `db:status` against it; read sample messages with their S3 objects.
- [ ] Re-seed a replica by CLONE.
- [ ] Measure: backup age, download + load time, replay time, total. Compare with RPO 5 min / RTO 4 h. A load above 1 hour or a DB above 50 GB is the trigger to move to xtrabackup (ADR-0122).
- [ ] Verify the key bundle ([key custody](#key-custody)) in the same session.
- [ ] Destroy the scratch environment; delete the temporary Secret; record the result below.

#### Drill record

| Date       | Where                               | Backup              | Restore (load)             | Replay | Replica re-seed | Total drill | Notes                                                                                                                                                                                                                                                                                                                                                                   |
| ---------- | ----------------------------------- | ------------------- | -------------------------- | ------ | --------------- | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 2026-12-05 | throwaway k3s in Docker (K3S-1 WP2) | 8 s (job; dump 3 s) | 5 s (+ 37 s fresh primary) | 5 s    | 8 s (CLONE)     | 386 s       | 211 tables (migrated schema, little data) + a marker row written after the backup; DROP DATABASE found by decoding the binlogs and excluded by GTID; marker back on the primary and the replica; 56/56 migrations, `db-migrate` a no-op; MinIO stand-in with Object Lock and a write-only user. Finding: the replica must be reset before the re-seed (procedure above) |

### Key custody

The keys that make stored data readable (`DATA_ENCRYPTION_KEY`, `ARCHIVE_ROOT_KEY` and its id, the archive export signing key, DLP evidence, webhook/provider/threat-intel/assistant credential keys, URL token keys, sandbox keys, the auth pepper and JWT secret, the DB root and replication passwords), the k3s secrets-encryption config and server token, and the backup age private key are exported by `scripts/export-key-bundle.sh` into one bundle encrypted twice in sequence (age to custodian A, then to custodian B): restoring needs both custodians. During and after a key rotation the bundle also carries the rotation keys the apps still read (archive root previous key and id, webhook/threat-intel/provider/DLP/assistant previous keys, URL token previous key and id, sandbox previous sample key); absent ones are recorded as absent. Two copies on offline media, never in the backups bucket. `scripts/verify-key-bundle.sh` (both custodians present) compares the bundle with the live values, rotation keys included; export and verify again after **every** rotation step and quarterly. On a replacement machine `scripts/import-key-bundle.sh` writes the bundle's values into `generated/secrets.yaml` before `deploy.sh data`, and `deploy.sh data` refuses to apply key-bearing values that differ from live Secrets (`scripts/check-live-keys.sh`; `--allow-key-change` for a deliberate rotation). Procedure: [single-node-k3s.md](../deployment/single-node-k3s.md#16-key-custody). Without the bundle, a restored database is unreadable where it holds ciphertext (provider credentials, DLP evidence, archive envelopes).

## Local (Docker Compose)

Take the dump from the **replica**, so the primary is not loaded. Pass the root password through `MYSQL_PWD`, never on the command line:

```bash
docker compose exec -T mysql-replica sh -c \
  'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqldump -uroot --single-transaction --routines --triggers \
     --set-gtid-purged=OFF --databases email_gateway' > backup-$(date -u +%Y%m%dT%H%M%SZ).sql
```

`--single-transaction` gives a consistent InnoDB snapshot without locking. `--set-gtid-purged=OFF` makes the dump restorable into a fresh primary. The partition definitions are part of each `CREATE TABLE`, so they are restored as they were. MySQL Shell's `util.dumpSchemas(["email_gateway"], "<dir>", {threads: 4})` is a faster alternative for large local data sets.

Restore into a fresh volume, then rebuild the replica:

```bash
docker compose stop mysql mysql-replica
docker volume rm email-gateway_mysql-data email-gateway_mysql-replica-data   # destroys local data
docker compose up -d --wait mysql
docker compose exec -T mysql sh -c 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -uroot' < backup-<timestamp>.sql
docker compose up -d mysql-replica mysql-replica-setup    # re-creates accounts and re-seeds by CLONE
pnpm db:status && pnpm db:partitions -- apply
```

The setup container is idempotent (see [replication.md](replication.md#re-seed-the-replica)).

## Production (RDS / Aurora MySQL)

The AWS target of steps 10.1/10.2 (not the single-machine first production).

- **Automated backups with point-in-time recovery**, retention **14–35 days** (35 in production). PITR restores to any second within the window, into a **new** instance or cluster.
- **Daily snapshots** copied to **ap-south-2 (Hyderabad)** for regional disaster recovery, with the KMS key replicated there. Automation of the copy is planned with step 10.2.
- **Binlog retention** on the writer (`binlog retention hours` on RDS) long enough for read replicas, CDC and gh-ost cut-overs (at least 24 h).
- Manual snapshots before every risky migration, kept until the release is confirmed.
- Snapshots and backups are encrypted with KMS. Restores go through infrastructure code (Terraform, step 10.x), not the console.

## Restoring a single dropped partition

A partition dropped by retention (or by mistake) is not in the live database, but it is in every backup taken before the drop.

1. Restore the latest snapshot (or PITR to just before the drop) to a **scratch instance**. Never restore over production.
2. On the scratch instance, copy the partition's rows to a plain table with the same structure:

   ```sql
   CREATE TABLE email_events_restore LIKE email_events;
   ALTER TABLE email_events_restore REMOVE PARTITIONING;
   INSERT INTO email_events_restore SELECT * FROM email_events PARTITION (p202607);
   ```

3. Export it (`mysqldump --single-transaction email_gateway email_events_restore`) and load it into the production schema with the migrator account.
4. Recreate the empty partition and swap it in with `ALTER TABLE … EXCHANGE PARTITION … WITH TABLE email_events_restore WITH VALIDATION` (see [partitioning.md](partitioning.md#restoring-a-dropped-partition)). Pause the maintenance CronJob first, or the next run drops the partition again.
5. Restore every table of the same message graph for the same month (messages, recipients, scans, …) if the data must be consistent, then drop the scratch instance.

## Consistency with S3

- **Versioning** is enabled on the mail and archive buckets, and archive buckets can use Object Lock (governance or compliance mode). A deleted or overwritten object can be recovered within the noncurrent-version window.
- **Object keys outlive their rows.** After a database restore to an earlier point, rows reference objects that still exist. Objects written after the restore point have no row. They are harmless orphans and are removed by lifecycle rules (planned, step 8.1). A restore never needs to roll S3 back.
- The reverse (a row whose object is gone) happens only when an object was purged after the restore point. Readers treat a missing object as "content expired", never as an error that breaks a list view.

## Restore drill checklist (AWS)

Run quarterly once the AWS target exists (first verified drill: step 10.2), and record the times against the RPO/RTO targets. The single-machine drill is [above](#restore-drill-quarterly).

- [ ] Pick a random recovery point within the PITR window and note the time.
- [ ] Restore it to a new instance in an isolated subnet, from infrastructure code.
- [ ] Run `prisma migrate status` against it: the history matches the deployed release.
- [ ] Check the partition layout: `SELECT TABLE_NAME, COUNT(*) FROM information_schema.PARTITIONS WHERE TABLE_SCHEMA = 'email_gateway' GROUP BY 1`. Run `db:partitions -- plan` (it must only add future partitions, if any).
- [ ] Compare row counts of key tables with the source at the recovery point (from metrics or the replica).
- [ ] Read a sample of messages and fetch their EML from S3 to check that object keys resolve.
- [ ] Point a staging `api` at it and run the smoke tests.
- [ ] Restore one dropped partition from a snapshot (the procedure above) into the scratch instance.
- [ ] Measure the elapsed time (RTO) and the data-loss window (RPO). Update this document.
- [ ] Destroy the scratch instance and its snapshot copies.
