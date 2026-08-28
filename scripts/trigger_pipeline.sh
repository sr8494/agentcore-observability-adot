#!/usr/bin/env bash
# Trigger the pipeline: invoke the producer Lambda once and print the response
# (message id, correlation id, traceparent).
#
# Usage:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/trigger_pipeline.sh [CVE-ID]
#
#   CVE-ID  the CVE to send through the pipeline (default CVE-2021-44228)
#
# Requires AWS credentials (via AWS_PROFILE) and a deployed stack.
set -euo pipefail

if [[ -z "${AWS_PROFILE:-}" ]]; then
  cat >&2 <<'USAGE'
AWS_PROFILE is not set. Set your AWS profile and region, then re-run:

  AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/trigger_pipeline.sh CVE-2021-44228

Set AWS_REGION to the region the stack is deployed in (e.g. us-east-1).
USAGE
  exit 1
fi

STACK="${STACK:-AgentCoreObservabilityStack}"
REGION="${AWS_REGION:-us-east-1}"
CVE_ID="${1:-CVE-2021-44228}"

FN=$(aws cloudformation describe-stacks \
  --stack-name "$STACK" --region "$REGION" \
  --query "Stacks[0].Outputs[?OutputKey=='ProducerFunctionName'].OutputValue" \
  --output text)

if [[ -z "$FN" || "$FN" == "None" ]]; then
  echo "Could not resolve ProducerFunctionName from stack $STACK" >&2
  exit 1
fi

echo "Invoking producer Lambda: $FN (cve_id=$CVE_ID)"
aws lambda invoke \
  --function-name "$FN" \
  --region "$REGION" \
  --payload "$(printf '{"cve_id":"%s"}' "$CVE_ID" | base64)" \
  /tmp/producer_response.json >/dev/null

echo "Response:"
cat /tmp/producer_response.json
echo
echo "Note the correlation_id and traceparent above; use them to find the trace"
echo "in CloudWatch Transaction Search / X-Ray."
