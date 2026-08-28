#!/usr/bin/env bash
# Verify the deployed demo against the requirements:
#   - R5: every resource carries project + cost tags
#   - R6: Transaction Search is active (spans -> CloudWatch Logs)
#   - R6: a recent trace spans the pipeline
#
# Usage:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/verify_deployment.sh
#
# Requires AWS credentials (via AWS_PROFILE) and a deployed stack.
set -euo pipefail

if [[ -z "${AWS_PROFILE:-}" ]]; then
  cat >&2 <<'USAGE'
AWS_PROFILE is not set. Set your AWS profile and region, then re-run:

  AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/verify_deployment.sh

Set AWS_REGION to the region the stack is deployed in (e.g. us-east-1).
USAGE
  exit 1
fi

REGION="${AWS_REGION:-us-east-1}"

echo "=== 1. Tagged resources (project=agentcore-observability) ==="
aws resourcegroupstaggingapi get-resources \
  --region "$REGION" \
  --tag-filters "Key=project,Values=agentcore-observability" "Key=cost,Values=demo-observability-adot" \
  --query "ResourceTagMappingList[].ResourceARN" --output table

echo
echo "=== 2. Transaction Search destination (expect CloudWatchLogs / ACTIVE) ==="
aws xray get-trace-segment-destination --region "$REGION" || \
  echo "NOTE: if this errors, verify Transaction Search enablement."

echo
echo "=== 3. Recent traces (last 15 min) ==="
END=$(date -u +%s)
START=$((END - 900))
aws xray get-trace-summaries \
  --region "$REGION" \
  --start-time "$START" --end-time "$END" \
  --query "TraceSummaries[].Id" --output table || true

echo
echo "Open CloudWatch > Application Signals / X-Ray > Transaction Search and the"
echo "GenAI Observability page to confirm ONE continuous trace:"
echo "  Lambda -> SQS (continuous, parented) -> ECS -> AgentCore -> S3"
