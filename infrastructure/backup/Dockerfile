# MySQL backup and point-in-time-recovery tooling of the single-node k3s target (step K3S-1 D8,
# ADR-0122; docs/database/backup-restore.md). One image for the nightly full dump (CronJob
# mysql-backup), the continuous binlog shipper (Deployment binlog-shipper) and the operator's
# restore and replay runs:
#   - mysqldump / mysql 8.4 from the official mysql:8.4 image (same server version);
#   - mysqlbinlog from the vendor's signed MySQL 8.4 LTS yum repository (the image ships the
#     "server-minimal" package without it): the newest 8.4 client package of repo.mysql.com,
#     installed in an oraclelinux:9-slim stage with the mysql:8.4 image's repository key, and only
#     that one binary copied (same LTS series, same binlog format);
#   - zstd from the base distribution (microdnf);
#   - age and rclone from Debian bookworm packages (distro packages, no ad-hoc downloads). Both
#     are Go binaries linked against libc only, needing at most GLIBC_2.34 = the Oracle Linux 9
#     glibc of the base; the final RUN executes each of them, so an incompatible build fails.
# Scripts live in /opt/eg-backup and run as the non-root user eg-backup (uid/gid 10001).
FROM mysql:8.4 AS mysql-base

FROM oraclelinux:9-slim AS binlog
COPY --from=mysql-base /etc/pki/rpm-gpg/RPM-GPG-KEY-mysql /etc/pki/rpm-gpg/RPM-GPG-KEY-mysql
RUN printf '%s\n' '[mysql-8.4-community]' 'name=MySQL 8.4 LTS Community' \
      'baseurl=https://repo.mysql.com/yum/mysql-8.4-community/el/9/$basearch/' \
      'enabled=1' 'gpgcheck=1' 'gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-mysql' \
      'module_hotfixes=true' >/etc/yum.repos.d/mysql-8.4-community.repo \
 && microdnf --setopt=install_weak_deps=0 install -y mysql-community-client \
 && microdnf clean all \
 && mysqlbinlog --version

FROM debian:bookworm-slim AS tools
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends age rclone \
 && rm -rf /var/lib/apt/lists/*

FROM mysql:8.4
RUN microdnf install -y zstd \
 && microdnf clean all \
 && groupadd --gid 10001 eg-backup \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /sbin/nologin eg-backup
COPY --from=tools /usr/bin/age /usr/bin/age-keygen /usr/bin/rclone /usr/local/bin/
COPY --from=binlog /usr/bin/mysqlbinlog /usr/local/bin/mysqlbinlog
COPY scripts/ /opt/eg-backup/
RUN chmod 0755 /opt/eg-backup/*.sh \
 && mysqlbinlog --version >/dev/null \
 && age --version >/dev/null && age-keygen --version >/dev/null \
 && rclone version >/dev/null && zstd --version >/dev/null

USER 10001:10001
WORKDIR /tmp
# The mysql image's entrypoint would start a server: run the scripts directly.
ENTRYPOINT []
CMD ["/opt/eg-backup/mysql-full-backup.sh"]
