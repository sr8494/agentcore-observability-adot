#!/usr/bin/env bash
# Generate traffic through the pipeline: trigger N CVEs so several end-to-end
# traces appear in CloudWatch. Cycles through recognizable CVEs (all present in
# the bundled seed) unless you pass your own list.
#
# Usage:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/generate_traffic.sh [count] [interval_seconds]
#
#   count             number of CVE invocations to send   (default 10)
#   interval_seconds  seconds to wait between invocations  (default 6)
#
# Example:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/generate_traffic.sh 10 6
#   CVES="CVE-2021-44228 CVE-2014-0160" AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/generate_traffic.sh 4 3
#
# Requires AWS credentials (via AWS_PROFILE) and a deployed stack.
set -euo pipefail

if [[ -z "${AWS_PROFILE:-}" ]]; then
  cat >&2 <<'USAGE'
AWS_PROFILE is not set. Set your AWS profile and region, then re-run:

  AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/generate_traffic.sh 10 6

    10 = number of CVE invocations to send
    6  = seconds to wait between invocations

Set AWS_REGION to the region the stack is deployed in (e.g. us-east-1).
USAGE
  exit 1
fi

COUNT="${1:-10}"
INTERVAL="${2:-6}"
HERE="$(cd "$(dirname "$0")" && pwd)"

# Recognizable CVEs guaranteed in the bundled seed.
DEFAULT_CVES=(
  CVE-2021-44228  # Log4Shell
  CVE-2014-0160   # Heartbleed
  CVE-2017-0144   # EternalBlue
  CVE-2022-22965  # Spring4Shell
  CVE-2014-6271   # Shellshock
  CVE-2017-5638   # Apache Struts (Equifax)
  CVE-2019-0708   # BlueKeep
  CVE-2021-34527  # PrintNightmare
)
read -r -a CVES <<< "${CVES:-${DEFAULT_CVES[*]}}"

echo "Generating $COUNT invocations (interval ${INTERVAL}s), cycling ${#CVES[@]} CVEs"
echo "trace ids (W3C) below; use them to locate traces in CloudWatch:"
echo

for i in $(seq 1 "$COUNT"); do
  cve="${CVES[$(( (i - 1) % ${#CVES[@]} ))]}"
  out=$(bash "$HERE/trigger_pipeline.sh" "$cve" 2>/dev/null | grep -o '"traceparent": "[^"]*"' | sed 's/"traceparent": "//; s/"//')
  # traceparent format: 00-<trace_id>-<span_id>-<flags>; extract the 32-char trace id.
  tid=$(echo "$out" | cut -d- -f2)
  printf "  %2d  %-16s trace_id=%s\n" "$i" "$cve" "$tid"
  sleep "$INTERVAL"
done

echo
echo "Done. Give it ~1-2 min, then view traces in CloudWatch (see README:"
echo "'Generating traffic and viewing traces in CloudWatch')."
