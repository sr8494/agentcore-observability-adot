#!/usr/bin/env bash
# Run the CVE seeder Lambda on demand (batch job). Fetches CVEs from NVD and
# writes them to the DynamoDB CVE table. Run once after deploy, and again
# whenever you want to refresh the table.
#
# Usage:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/seed_cve_table.sh [target_count]
#
#   target_count  number of CVEs to write to the table (default 50)
#
# Requires AWS credentials (via AWS_PROFILE) and a deployed stack.
set -euo pipefail

if [[ -z "${AWS_PROFILE:-}" ]]; then
  cat >&2 <<'USAGE'
AWS_PROFILE is not set. Set your AWS profile and region, then re-run:

  AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/seed_cve_table.sh 50

    50 = number of CVEs to write to the table

Set AWS_REGION to the region the stack is deployed in (e.g. us-east-1).
USAGE
  exit 1
fi

STACK="${STACK:-AgentCoreObservabilityStack}"
REGION="${AWS_REGION:-us-east-1}"
TARGET="${1:-50}"

FN=$(aws cloudformation describe-stacks \
  --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='CveSeederFunctionName'].OutputValue" \
  --output text)

if [[ -z "$FN" || "$FN" == "None" ]]; then
  echo "Could not resolve CveSeederFunctionName from stack $STACK" >&2
  exit 1
fi

echo "Running CVE seeder Lambda: $FN (target=$TARGET)"
aws lambda invoke \
  --function-name "$FN" \
  --region "$REGION" \
  --cli-read-timeout 180 \
  --payload "$(printf '{"target_count":%s}' "$TARGET" | base64)" \
  /tmp/cve_seed_result.json >/dev/null

echo "Result:"
cat /tmp/cve_seed_result.json
echo
