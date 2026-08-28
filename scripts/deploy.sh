#!/usr/bin/env bash
# Deploy the demo using Podman (not Docker) as the container engine, building the
# worker/agent images for the ECS task architecture (ARM64).
#
# Usage:
#   AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/deploy.sh
#
# Prerequisites:
#   - podman machine started:  podman machine start
#   - AWS_PROFILE set to a profile with credentials for the target account
#   - Transaction Search DISABLED account-wide before first deploy (see README),
#     or pass ENABLE_TRANSACTION_SEARCH=false to skip enabling it.
set -euo pipefail

if [[ -z "${AWS_PROFILE:-}" ]]; then
  cat >&2 <<'USAGE'
AWS_PROFILE is not set. Set your AWS profile and region, then re-run:

  AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/deploy.sh

Set AWS_REGION to the region you want to deploy into. Note: a profile's default
region may differ from where you intend to deploy, and some regions may be at
their VPC quota. Set AWS_REGION explicitly to be sure.
USAGE
  exit 1
fi

PROFILE="$AWS_PROFILE"
# Set AWS_REGION explicitly: a profile's default region may differ from the
# region you want to deploy into, and exporting it makes the AWS SDK (and the
# CDK CLI's CDK_DEFAULT_REGION) use it.
REGION="${AWS_REGION:-us-east-1}"
export AWS_REGION="$REGION"
export AWS_DEFAULT_REGION="$REGION"
CDK="./node_modules/.bin/cdk"

# Point the CDK CLI at Podman instead of Docker for image asset builds.
export CDK_DOCKER="${CDK_DOCKER:-podman}"

echo "Container engine (CDK_DOCKER): $CDK_DOCKER"
if ! podman info >/dev/null 2>&1; then
  echo "Podman is not ready. Start it first:  podman machine start" >&2
  exit 1
fi

# Resolve the account for the CDK environment from the profile.
ACCOUNT=$(aws sts get-caller-identity --profile "$PROFILE" --query Account --output text)
export CDK_DEFAULT_ACCOUNT="$ACCOUNT"
export CDK_DEFAULT_REGION="$REGION"
echo "Deploying to account $ACCOUNT / $REGION using profile $PROFILE"

# Bootstrap (idempotent) then deploy. No skip_image_build: images ARE built,
# pinned to LINUX_ARM64 to match the Fargate task architecture.
# Optional: pass ENABLE_TRANSACTION_SEARCH=false when Transaction Search is
# already enabled account-wide (avoids a create conflict on the singleton).
TS_CTX=()
if [ -n "${ENABLE_TRANSACTION_SEARCH:-}" ]; then
  TS_CTX=(-c "enable_transaction_search=${ENABLE_TRANSACTION_SEARCH}")
fi

$CDK bootstrap "aws://$ACCOUNT/$REGION" --profile "$PROFILE"
$CDK deploy --profile "$PROFILE" --require-approval never "${TS_CTX[@]}"

echo
echo "Next: seed the CVE table, then trigger a CVE (same AWS_PROFILE/AWS_REGION):"
echo "  AWS_PROFILE=$PROFILE AWS_REGION=$REGION ./scripts/seed_cve_table.sh 50"
echo "  AWS_PROFILE=$PROFILE AWS_REGION=$REGION ./scripts/trigger_pipeline.sh CVE-2021-44228"
echo "  AWS_PROFILE=$PROFILE AWS_REGION=$REGION ./scripts/verify_deployment.sh"
