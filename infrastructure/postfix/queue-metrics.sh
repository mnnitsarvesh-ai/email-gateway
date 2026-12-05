#!/bin/sh
# Postfix queue metrics for the node-exporter textfile collector (step K3S-1 D11; sidecar
# `queue-metrics` of the postfix and postfix-outbound StatefulSets of the single-node k3s
# target). Runs the Postfix image itself (postqueue is setgid postdrop and talks to the showq
# service over the shared spool volume), POSIX sh + awk only, no listener.
#
# Every QUEUE_METRICS_INTERVAL seconds (30) it reads `postqueue -j` (one JSON object per queued
# message) and atomically replaces $METRICS_TEXTFILE_DIR/postfix_<role>.prom with:
#   postfix_queue_messages{instance_role,queue}            messages per queue
#   postfix_queue_oldest_age_seconds{instance_role,queue}  age of the oldest message (0 if empty)
#   postfix_queue_metrics_up{instance_role}                1 if postqueue answered
#   postfix_queue_metrics_last_run_timestamp_seconds{instance_role}
# queue = maildrop | incoming | active | deferred | hold; instance_role = QUEUE_METRICS_ROLE
# (inbound | outbound). Only the queue name and arrival time of each message are read: no
# address, subject or queue id leaves the pod.
#
#   queue-metrics.sh            loop forever (sidecar)
#   queue-metrics.sh --once     one sample (tests)
set -eu

role="${QUEUE_METRICS_ROLE:-}"
dir="${METRICS_TEXTFILE_DIR:-}"
interval="${QUEUE_METRICS_INTERVAL:-30}"

die() {
  echo "queue-metrics: $*" >&2
  exit 64
}
case "$role" in
  inbound | outbound) ;;
  *) die "QUEUE_METRICS_ROLE must be inbound or outbound" ;;
esac
[ -n "$dir" ] || die "METRICS_TEXTFILE_DIR is required"
case "$interval" in
  '' | *[!0-9]*) die "QUEUE_METRICS_INTERVAL must be an integer" ;;
esac

sample() {
  now=$(date +%s)
  up=1
  # postqueue exits non-zero while the mail system is down (no master, no showq).
  if ! queue_json=$(postqueue -j 2>/dev/null); then
    up=0
    queue_json=''
  fi
  out="$dir/postfix_${role}.prom"
  tmp="$dir/.postfix_${role}.prom.$$"
  printf '%s\n' "$queue_json" | awk -v role="$role" -v now="$now" -v up="$up" '
    BEGIN {
      split("maildrop incoming active deferred hold", names, " ")
      for (i in names) { count[names[i]] = 0; oldest[names[i]] = 0 }
    }
    # The first "queue_name" and "arrival_time" of a line are the message fields (postqueue -j
    # writes them before the sender and recipients).
    {
      if (!match($0, /"queue_name": *"[a-z]+"/)) next
      q = substr($0, RSTART, RLENGTH); sub(/^"queue_name": *"/, "", q); sub(/"$/, "", q)
      t = 0
      if (match($0, /"arrival_time": *[0-9]+/)) {
        t = substr($0, RSTART, RLENGTH); sub(/^"arrival_time": */, "", t); t += 0
      }
      count[q]++
      if (t > 0 && (oldest[q] == 0 || t < oldest[q])) oldest[q] = t
    }
    END {
      print "# HELP postfix_queue_messages Messages in each Postfix queue."
      print "# TYPE postfix_queue_messages gauge"
      for (q in count) printf "postfix_queue_messages{instance_role=\"%s\",queue=\"%s\"} %d\n", role, q, count[q]
      print "# HELP postfix_queue_oldest_age_seconds Age of the oldest message in each queue (0 when empty)."
      print "# TYPE postfix_queue_oldest_age_seconds gauge"
      for (q in count) {
        age = (oldest[q] > 0 && now > oldest[q]) ? now - oldest[q] : 0
        printf "postfix_queue_oldest_age_seconds{instance_role=\"%s\",queue=\"%s\"} %d\n", role, q, age
      }
      print "# HELP postfix_queue_metrics_up 1 if postqueue answered in the last sample."
      print "# TYPE postfix_queue_metrics_up gauge"
      printf "postfix_queue_metrics_up{instance_role=\"%s\"} %d\n", role, up
      print "# HELP postfix_queue_metrics_last_run_timestamp_seconds Unix time of the last sample."
      print "# TYPE postfix_queue_metrics_last_run_timestamp_seconds gauge"
      printf "postfix_queue_metrics_last_run_timestamp_seconds{instance_role=\"%s\"} %d\n", role, now
    }' >"$tmp"
  chmod 0644 "$tmp"
  mv -f "$tmp" "$out"
}

if [ "${1:-}" = --once ]; then
  sample
  exit 0
fi
trap 'exit 0' TERM INT
while :; do
  sample || echo "queue-metrics: sample failed" >&2
  sleep "$interval" &
  wait $! || true
done
