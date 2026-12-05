#!/bin/bash
# Creates the gateway's MySQL accounts. Credentials come from the environment (or from files named
# by <VAR>_FILE), never from this file. Idempotent (CREATE USER IF NOT EXISTS + GRANT only), so it is safe to re-run:
#
#   - On first start of an empty data volume, the mysql image runs it from
#     /docker-entrypoint-initdb.d and it connects over the local socket.
#   - mysql-replica-setup re-runs it with MYSQL_HOST=mysql on every `docker compose up`, which
#     adds accounts introduced later (reader, replication, click) to an existing volume over TCP.
#   - mysql-grants (apps profile, step 4.3) re-runs it after db-migrate, so the click and intel
#     accounts' table grants are applied once the migrations have created the tables. To re-run
#     it by hand against a running stack (for example after a migration added a granted table):
#       docker compose run --rm --no-deps mysql-grants
#
# Accounts:
#   app        DML on the gateway schema (DATABASE_URL, writer)
#   migrator   ALL on the gateway schema (MIGRATION_DATABASE_URL), plus ALL on exactly two
#              throwaway schemas: <db>_shadow (SHADOW_DATABASE_URL, `prisma migrate dev`) and
#              <db>_perf (`pnpm db:perf`). No privileges on *.*, so it cannot touch `mysql.*`.
#   reader     SELECT on the schema + REPLICATION CLIENT (DATABASE_READ_URL; lag probe only)
#   repl       REPLICATION SLAVE + BACKUP_ADMIN (replica I/O thread and CLONE donor access)
#   click      the click-service (CLICK_DATABASE_URL, writer; step 4.3 U14): table grants only,
#              SELECT on message_urls, url_scan_results, url_dynamic_inspections,
#              scan_engine_settings, threat_indicators, domains, threat_intel_generations (step
#              ATP-1), COLUMN-level SELECT (id, trust, enabled, status) on threat_intel_sources
#              (never the credential columns) and INSERT on url_click_events, message_outbox. No
#              schema-level privilege. A table that does not exist yet (fresh volume, migrations
#              not applied) is reported and skipped; the next run grants it.
#   intel      the intel-worker (INTEL_DATABASE_URL, writer; step ATP-1 §3.5, ADR-0108): table
#              grants only, SELECT, INSERT, UPDATE, DELETE on threat_indicators,
#              malware_signatures, threat_intel_sync_runs, threat_intel_generations and SELECT,
#              UPDATE, DELETE on threat_intel_sources. Nothing else (no messages, no outbox).
#              Optional: skipped with a notice while MYSQL_INTEL_USER / MYSQL_INTEL_PASSWORD are
#              unset or empty (an .env from before ATP-1). Missing tables as for click.
#   exporter   the Prometheus mysqld-exporter (step ATP-9 M2; observability profile, scraping the
#              primary and the replica): PROCESS, REPLICATION CLIENT ON *.* and SELECT ON
#              performance_schema.* only; nothing on the gateway schema (any schema-level grant
#              there is revoked). Server status, variables, replication and performance_schema
#              digests; never row data. Optional: skipped with a notice while
#              MYSQL_EXPORTER_USER / MYSQL_EXPORTER_PASSWORD are unset or empty (an .env from
#              before ATP-9). The account replicates to the replica with the other accounts.
#   backup     the single-node k3s backups (step K3S-1 D8, ADR-0122): the nightly mysqldump from
#              the replica (CronJob mysql-backup) and the binlog shipper on the primary (Deployment
#              binlog-shipper). SELECT, SHOW VIEW, TRIGGER, EVENT, LOCK TABLES on the gateway
#              schema; RELOAD (FLUSH BINARY LOGS, the dump's brief FLUSH TABLES WITH READ LOCK),
#              REPLICATION CLIENT (SHOW REPLICA STATUS, SHOW BINARY LOGS), REPLICATION SLAVE
#              (mysqlbinlog --read-from-remote-server), REPLICATION_SLAVE_ADMIN (STOP/START
#              REPLICA SQL_THREAD around the dump) and SHOW_ROUTINE on *.*. No write privilege.
#              Optional: skipped with a notice while MYSQL_BACKUP_USER / MYSQL_BACKUP_PASSWORD are
#              unset or empty (Compose never sets them; the k3s overlay does).
#
# Existing passwords are not changed (IF NOT EXISTS). After regenerating .env, see
# docs/runbooks/local-stack.md.
set -euo pipefail

# Every password may come from a file instead: <VAR>_FILE names a mounted Secret file (the
# single-node k3s target, step K3S-1; Compose keeps the plain variables). A set variable wins.
# The value lands in a shell variable of this script only, never in the environment of a child.
file_env() {
  local var="$1" file_var="${1}_FILE"
  if [[ -z "${!var:-}" && -n "${!file_var:-}" ]]; then
    [[ -r "${!file_var}" ]] || {
      echo "01-users.sh: ${file_var} (${!file_var}) is not readable" >&2
      exit 1
    }
    printf -v "$var" '%s' "$(<"${!file_var}")"
  fi
}
for _var in MYSQL_ROOT_PASSWORD MYSQL_APP_PASSWORD MYSQL_MIGRATOR_PASSWORD MYSQL_READER_PASSWORD \
  MYSQL_REPLICATION_PASSWORD MYSQL_CLICK_PASSWORD MYSQL_INTEL_PASSWORD MYSQL_EXPORTER_PASSWORD \
  MYSQL_BACKUP_PASSWORD; do
  file_env "$_var"
done
unset _var

: "${MYSQL_ROOT_PASSWORD:?}" "${MYSQL_DATABASE:?}"
: "${MYSQL_APP_USER:?}" "${MYSQL_APP_PASSWORD:?}"
: "${MYSQL_MIGRATOR_USER:?}" "${MYSQL_MIGRATOR_PASSWORD:?}"
: "${MYSQL_READER_USER:?}" "${MYSQL_READER_PASSWORD:?}"
: "${MYSQL_REPLICATION_USER:?}" "${MYSQL_REPLICATION_PASSWORD:?}"
: "${MYSQL_CLICK_USER:?}" "${MYSQL_CLICK_PASSWORD:?}"
# Optional (step ATP-1): the intel-worker account.
MYSQL_INTEL_USER="${MYSQL_INTEL_USER:-}"
MYSQL_INTEL_PASSWORD="${MYSQL_INTEL_PASSWORD:-}"
# Optional (step ATP-9): the mysqld-exporter account.
MYSQL_EXPORTER_USER="${MYSQL_EXPORTER_USER:-}"
MYSQL_EXPORTER_PASSWORD="${MYSQL_EXPORTER_PASSWORD:-}"
# Optional (step K3S-1): the backup account of the single-node k3s target.
MYSQL_BACKUP_USER="${MYSQL_BACKUP_USER:-}"
MYSQL_BACKUP_PASSWORD="${MYSQL_BACKUP_PASSWORD:-}"

# Schema names in GRANT ... ON `db`.* treat `_` and `%` as wildcards; escape `_` so the
# throwaway-schema grants match exactly one schema each.
db_literal="${MYSQL_DATABASE//_/\\_}"

if [[ -n "${MYSQL_HOST:-}" ]]; then
  connection=(--protocol=tcp -h "${MYSQL_HOST}" -P "${MYSQL_PORT:-3306}")
else
  connection=(--protocol=socket)
fi

# The password travels in the environment of the mysql client only, never on its command line.
MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot <<SQL
CREATE USER IF NOT EXISTS '${MYSQL_APP_USER}'@'%' IDENTIFIED BY '${MYSQL_APP_PASSWORD}';
GRANT SELECT, INSERT, UPDATE, DELETE ON \`${MYSQL_DATABASE}\`.* TO '${MYSQL_APP_USER}'@'%';

CREATE USER IF NOT EXISTS '${MYSQL_MIGRATOR_USER}'@'%' IDENTIFIED BY '${MYSQL_MIGRATOR_PASSWORD}';
GRANT ALL PRIVILEGES ON \`${MYSQL_DATABASE}\`.* TO '${MYSQL_MIGRATOR_USER}'@'%';
-- Throwaway schemas only (never the mysql system schema): the shadow database that
-- \`prisma migrate dev\` resets and replays (shadowDatabaseUrl), and the perf-test schema.
-- Prisma expects the shadow schema to exist already (it resets it, never creates it).
CREATE DATABASE IF NOT EXISTS \`${MYSQL_DATABASE}_shadow\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
GRANT ALL PRIVILEGES ON \`${db_literal}\\_shadow\`.* TO '${MYSQL_MIGRATOR_USER}'@'%';
GRANT ALL PRIVILEGES ON \`${db_literal}\\_perf\`.* TO '${MYSQL_MIGRATOR_USER}'@'%';
-- Volumes created before step 1.1 granted DDL + DML on *.* (which reaches mysql.user); remove it.
REVOKE IF EXISTS CREATE, DROP, ALTER, INDEX, REFERENCES, SELECT, INSERT, UPDATE, DELETE ON *.* FROM '${MYSQL_MIGRATOR_USER}'@'%';

-- Reader: read-only on the schema. REPLICATION CLIENT only allows SHOW REPLICA STATUS (lag probe).
CREATE USER IF NOT EXISTS '${MYSQL_READER_USER}'@'%' IDENTIFIED BY '${MYSQL_READER_PASSWORD}';
GRANT SELECT ON \`${MYSQL_DATABASE}\`.* TO '${MYSQL_READER_USER}'@'%';
GRANT REPLICATION CLIENT ON *.* TO '${MYSQL_READER_USER}'@'%';

-- Replication: binlog streaming for the replica, BACKUP_ADMIN for the CLONE donor.
CREATE USER IF NOT EXISTS '${MYSQL_REPLICATION_USER}'@'%' IDENTIFIED BY '${MYSQL_REPLICATION_PASSWORD}';
GRANT REPLICATION SLAVE, BACKUP_ADMIN ON *.* TO '${MYSQL_REPLICATION_USER}'@'%';
FLUSH PRIVILEGES;
SQL

# Click account (step 4.3 U14, docs/plan/steps/11-url-protection.md §3 item 9). The grant list is
# the whole of its database access: reads of the URL tables, the tenant settings, the platform
# feed and the tenant domains, and inserts of its click events and their outbox rows. Step ATP-1
# (docs/plan/steps/39-atp-threat-intelligence.md §3.5) adds the cache generations and the
# trust / enabled / status columns of the feed sources (column grant: the credential columns stay
# unreadable).
click_select_tables=(message_urls url_scan_results url_dynamic_inspections scan_engine_settings
  threat_indicators domains threat_intel_generations)
click_insert_tables=(url_click_events message_outbox)
# table:column list (column-level SELECT).
click_select_columns=("threat_intel_sources:id, trust, enabled, status")

existing_tables="$(MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot -N -B <<SQL
SELECT TABLE_NAME FROM information_schema.TABLES
WHERE TABLE_SCHEMA = '${MYSQL_DATABASE}' AND TABLE_TYPE = 'BASE TABLE';
SQL
)"

table_exists() {
  grep -qx -- "$1" <<<"${existing_tables}"
}

click_sql="CREATE USER IF NOT EXISTS '${MYSQL_CLICK_USER}'@'%' IDENTIFIED BY '${MYSQL_CLICK_PASSWORD}';
-- Never a schema-level privilege (removes one granted by hand, if any).
REVOKE IF EXISTS ALL PRIVILEGES ON \`${MYSQL_DATABASE}\`.* FROM '${MYSQL_CLICK_USER}'@'%';
"
for table in "${click_select_tables[@]}"; do
  if table_exists "${table}"; then
    click_sql+="GRANT SELECT ON \`${MYSQL_DATABASE}\`.\`${table}\` TO '${MYSQL_CLICK_USER}'@'%';
"
  else
    echo "01-users.sh: notice: table ${MYSQL_DATABASE}.${table} does not exist yet; SELECT for ${MYSQL_CLICK_USER} skipped (re-run after the migrations)" >&2
  fi
done
for entry in "${click_select_columns[@]}"; do
  table="${entry%%:*}"
  cols="${entry#*:}"
  if table_exists "${table}"; then
    click_sql+="GRANT SELECT (${cols}) ON \`${MYSQL_DATABASE}\`.\`${table}\` TO '${MYSQL_CLICK_USER}'@'%';
"
  else
    echo "01-users.sh: notice: table ${MYSQL_DATABASE}.${table} does not exist yet; column SELECT for ${MYSQL_CLICK_USER} skipped (re-run after the migrations)" >&2
  fi
done
for table in "${click_insert_tables[@]}"; do
  if table_exists "${table}"; then
    click_sql+="GRANT INSERT ON \`${MYSQL_DATABASE}\`.\`${table}\` TO '${MYSQL_CLICK_USER}'@'%';
"
  else
    echo "01-users.sh: notice: table ${MYSQL_DATABASE}.${table} does not exist yet; INSERT for ${MYSQL_CLICK_USER} skipped (re-run after the migrations)" >&2
  fi
done
click_sql+="FLUSH PRIVILEGES;"

# As above: the statements (which contain the password) go to the client on stdin.
MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot <<<"${click_sql}"

# Intel account (step ATP-1 §3.5, ADR-0108): the intel-worker's whole database access — the
# indicator and hash catalogs it syncs, its run records and the cache generations it bumps (full
# DML), and the sources (run state, purge of `deleting` sources; never INSERT: the api creates
# sources). Optional so that mysql-grants never fails on an .env from before ATP-1.
if [[ -z "${MYSQL_INTEL_USER}" || -z "${MYSQL_INTEL_PASSWORD}" ]]; then
  echo "01-users.sh: notice: MYSQL_INTEL_USER / MYSQL_INTEL_PASSWORD not set; intel-worker account skipped (append the step ATP-1 keys from .env.example)" >&2
else
  intel_dml_tables=(threat_indicators malware_signatures threat_intel_sync_runs
    threat_intel_generations)
  intel_sud_tables=(threat_intel_sources)

  intel_sql="CREATE USER IF NOT EXISTS '${MYSQL_INTEL_USER}'@'%' IDENTIFIED BY '${MYSQL_INTEL_PASSWORD}';
-- Never a schema-level privilege (removes one granted by hand, if any).
REVOKE IF EXISTS ALL PRIVILEGES ON \`${MYSQL_DATABASE}\`.* FROM '${MYSQL_INTEL_USER}'@'%';
"
  for table in "${intel_dml_tables[@]}"; do
    if table_exists "${table}"; then
      intel_sql+="GRANT SELECT, INSERT, UPDATE, DELETE ON \`${MYSQL_DATABASE}\`.\`${table}\` TO '${MYSQL_INTEL_USER}'@'%';
"
    else
      echo "01-users.sh: notice: table ${MYSQL_DATABASE}.${table} does not exist yet; DML for ${MYSQL_INTEL_USER} skipped (re-run after the migrations)" >&2
    fi
  done
  for table in "${intel_sud_tables[@]}"; do
    if table_exists "${table}"; then
      intel_sql+="GRANT SELECT, UPDATE, DELETE ON \`${MYSQL_DATABASE}\`.\`${table}\` TO '${MYSQL_INTEL_USER}'@'%';
"
    else
      echo "01-users.sh: notice: table ${MYSQL_DATABASE}.${table} does not exist yet; SELECT, UPDATE, DELETE for ${MYSQL_INTEL_USER} skipped (re-run after the migrations)" >&2
    fi
  done
  intel_sql+="FLUSH PRIVILEGES;"

  # As above: the statements (which contain the password) go to the client on stdin.
  MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot <<<"${intel_sql}"
fi

# Step ATP-9 (M2): the Prometheus mysqld-exporter. Server-level monitoring privileges only
# (status, variables, processlist, replica status, performance_schema); never the gateway schema.
# Optional so that mysql-grants never fails on an .env from before ATP-9.
if [[ -z "${MYSQL_EXPORTER_USER}" || -z "${MYSQL_EXPORTER_PASSWORD}" ]]; then
  echo "01-users.sh: notice: MYSQL_EXPORTER_USER / MYSQL_EXPORTER_PASSWORD not set; mysqld-exporter account skipped (append the step ATP-9 keys from .env.example)" >&2
else
  exporter_sql="CREATE USER IF NOT EXISTS '${MYSQL_EXPORTER_USER}'@'%' IDENTIFIED BY '${MYSQL_EXPORTER_PASSWORD}' WITH MAX_USER_CONNECTIONS 3;
GRANT PROCESS, REPLICATION CLIENT ON *.* TO '${MYSQL_EXPORTER_USER}'@'%';
GRANT SELECT ON performance_schema.* TO '${MYSQL_EXPORTER_USER}'@'%';
-- Never a privilege on the gateway schema (removes one granted by hand, if any).
REVOKE IF EXISTS ALL PRIVILEGES ON \`${MYSQL_DATABASE}\`.* FROM '${MYSQL_EXPORTER_USER}'@'%';
FLUSH PRIVILEGES;"

  # As above: the statements (which contain the password) go to the client on stdin.
  MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot <<<"${exporter_sql}"
fi

# Step K3S-1 (D8, ADR-0122): the backup account of the single-node k3s target. Read-only on the
# schema plus the replication-level privileges the dump and the binlog shipper need; never a write
# privilege. Optional, so Compose (which never sets it) behaves exactly as before.
if [[ -z "${MYSQL_BACKUP_USER}" || -z "${MYSQL_BACKUP_PASSWORD}" ]]; then
  echo "01-users.sh: notice: MYSQL_BACKUP_USER / MYSQL_BACKUP_PASSWORD not set; backup account skipped (single-node k3s target only)" >&2
else
  backup_sql="CREATE USER IF NOT EXISTS '${MYSQL_BACKUP_USER}'@'%' IDENTIFIED BY '${MYSQL_BACKUP_PASSWORD}' WITH MAX_USER_CONNECTIONS 6;
GRANT SELECT, SHOW VIEW, TRIGGER, EVENT, LOCK TABLES ON \`${MYSQL_DATABASE}\`.* TO '${MYSQL_BACKUP_USER}'@'%';
GRANT RELOAD, REPLICATION CLIENT, REPLICATION SLAVE ON *.* TO '${MYSQL_BACKUP_USER}'@'%';
GRANT REPLICATION_SLAVE_ADMIN, SHOW_ROUTINE ON *.* TO '${MYSQL_BACKUP_USER}'@'%';
FLUSH PRIVILEGES;"

  # As above: the statements (which contain the password) go to the client on stdin.
  MYSQL_PWD="${MYSQL_ROOT_PASSWORD}" mysql "${connection[@]}" -uroot <<<"${backup_sql}"
fi
