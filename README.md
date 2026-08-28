# AgentCore End-to-End Observability Demo

A demo that produces a single, continuous distributed trace across a full agentic
pipeline: a producer Lambda enqueues a CVE id to SQS, an ECS Fargate worker polls
and enriches it with CVE context from DynamoDB, invokes an Amazon Bedrock
AgentCore runtime (a Strands agent) that summarizes the CVE impact, and the agent
writes the summary to S3. Every hop is instrumented so the whole flow shows up as
one trace in Amazon CloudWatch.

The DynamoDB CVE table is populated by a seeder Lambda you run on demand (it
fetches CVEs from the NVD API in batches, with a bundled snapshot fallback).

## How the single trace is achieved

- Every hop uses in-process ADOT SDK auto-instrumentation. No ADOT Collector
  (it is not supported for AgentCore agent observability).
- The producer injects a W3C `traceparent` and a `correlation_id` as SQS message
  attributes.
- The ECS worker FORCES trace continuity across the SQS boundary: it extracts the
  producer's context and makes it the actual parent of its CONSUMER span, instead
  of emitting a span link. This holds because the worker processes one message per
  unit of work; if batching is ever introduced, revisit that decision.
- AgentCore honors the inbound trace context and parents its spans to the trace.
- CloudWatch Transaction Search routes all X-Ray spans to the `aws/spans` log
  group so the cross-service spans stitch into one trace and feed the GenAI
  Observability dashboard.

## Prerequisites

- Python 3.13 and Node.js (for the pinned local CDK CLI).
- Podman installed and its machine started (`podman machine start`). The CDK CLI
  builds the worker and agent images through Podman via `CDK_DOCKER=podman`;
  Docker is not required.
- AWS credentials configured as a named profile for the target account, referenced
  via `AWS_PROFILE`.
- Bedrock model access enabled in the target region for the model the Strands
  agent uses.

Note on architecture: the worker image and ECS Fargate task are pinned to ARM64
(Graviton), and the AgentCore agent image is ARM64 as well. The image
architecture is tied to the ECS task, not to your Mac. If you build on an Apple
Silicon Mac the ARM64 build is native; on an Intel Mac Podman builds ARM64 under
emulation.

### One-time account caveat: Transaction Search

CloudWatch Transaction Search is an account-wide singleton, not a per-stack
resource, which is why enabling it via CloudFormation has sharp edges:

- If it is already enabled in the account (console or another stack), creating
  `AWS::XRay::TransactionSearchConfig` fails, because CloudFormation will not
  adopt a resource it does not own. Deploy with
  `-c enable_transaction_search=false` to skip the enablement resources in that
  case (the rest of the stack still works; spans still flow because the account
  already routes them).
- This stack sets a Retain deletion policy on the enablement resources, so
  `cdk destroy` does NOT disable Transaction Search account-wide (that would
  break other stacks and teams). If you truly want it off, disable it in the
  console.

For fully hands-off idempotency (adopt-if-already-on, leave-on-delete), replace
`_enable_transaction_search()` with an `AwsCustomResource` that calls
`xray:UpdateTraceSegmentDestination` on create/update and does nothing on delete.
We kept the native L1 resources plus the gate/retain policy for simplicity and
native drift detection; the custom-resource route trades those for automatic
upsert behavior.

## Setup

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.txt   # app deps + test deps
npm install                           # pins the local CDK CLI (2.1138+)
```

All CDK commands use the project-local CLI, because aws-cdk-lib 2.266.0 needs a
CLI newer than some globally installed toolbox versions:

```bash
./node_modules/.bin/cdk <command>
```

## Test and synth

```bash
source .venv/bin/activate
python -m pytest -q

# Synthesize. Use skip_image_build only when Docker is not running (it swaps in
# placeholder images so synth works; do NOT use it for a real deploy).
./node_modules/.bin/cdk synth -c skip_image_build=true
```

## Deploy

Deploy builds the container images with Podman (so `podman machine start` first).
Provide your AWS profile and region via environment variables. The helper script
wires all of this together:

```bash
source .venv/bin/activate
podman machine start                     # if not already running
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 ./scripts/deploy.sh
```

### IMPORTANT: region gotcha

The CDK CLI resolves its region from your profile unless you override it. A
profile's default region may be at its VPC quota (5 of 5 VPCs), in which case the
deploy fails with "maximum number of VPCs has been reached". Set `AWS_REGION`
explicitly to a region with headroom; exporting `CDK_DEFAULT_REGION` alone is not
enough because the CLI overrides it from the profile. This walkthrough uses
`us-east-1` as an example.

Manual deploy (equivalent to the script):

```bash
export CDK_DOCKER=podman
export AWS_PROFILE=<aws-profile>
export AWS_REGION=us-east-1              # set explicitly; overrides the profile default
export AWS_DEFAULT_REGION=us-east-1
podman machine start                     # if not already running

./node_modules/.bin/cdk bootstrap aws://<account-id>/us-east-1 --profile <aws-profile>
./node_modules/.bin/cdk deploy --profile <aws-profile> --require-approval never
```

Then seed, trigger, and verify (all against us-east-1):

```bash
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 scripts/seed_cve_table.sh 50
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 scripts/trigger_pipeline.sh CVE-2021-44228
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 scripts/verify_deployment.sh
```

### Cleanup of a failed deploy in another region

If a deploy failed in a region you did not intend to use (for example the
profile's default region), a rolled-back stack may remain there. It holds no
resources, but remove it so the console is clean:

```bash
aws cloudformation delete-stack --stack-name AgentCoreObservabilityStack \
  --region <that-region> --profile <aws-profile>
```

Do NOT pass `skip_image_build` for a real deploy; that flag is only for
synth/test without a container engine. Verify the ADOT Lambda layer version and
architecture for your region in `agentcore_observability/stack.py` (constants
`ADOT_PYTHON_LAYER_VERSION` / `ADOT_PYTHON_LAYER_SEQ` / `ADOT_PYTHON_LAYER_ARCH`);
verified in us-east-1 as `aws-otel-python-amd64-ver-1-32-0:3`.

## Run and view the trace

```bash
# One-time (and whenever you want to refresh): seed the DynamoDB CVE table.
# This runs the seeder Lambda, which fetches CVEs from NVD in batches (falling
# back to a bundled snapshot) and writes them to the table.
scripts/seed_cve_table.sh 50

# Trigger one CVE through the pipeline (defaults to Log4Shell if no id given).
scripts/trigger_pipeline.sh CVE-2021-44228

# Verify tags, Transaction Search status, and recent traces.
scripts/verify_deployment.sh
```

Then in the AWS console:

1. CloudWatch > X-Ray traces / Transaction Search: open the service map and the
   most recent trace. Expect one continuous trace: Lambda, then a continuous
   (parented) edge across SQS, then ECS, AgentCore, and S3.
2. CloudWatch > GenAI Observability: inspect the agent-level detail (model calls,
   tools, tokens) for the same trace.

## Generating traffic and viewing traces in CloudWatch

All commands assume `AWS_PROFILE=<aws-profile>` and `AWS_REGION=us-east-1`.

### 1. Generate traffic

Seed the table once (if you have not), then send a batch of CVEs through the
pipeline. The generator cycles through recognizable CVEs and prints the W3C
trace id for each invocation:

```bash
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 scripts/seed_cve_table.sh 50        # once
AWS_PROFILE=<aws-profile> AWS_REGION=us-east-1 scripts/generate_traffic.sh 10 6     # 10 invocations, 6s apart
```

Each line prints `cve_id` and `trace_id` (the 32-char W3C id). Copy a trace id;
you will use it to find that exact trace. Allow 1 to 2 minutes for the worker to
process and the agent to run before the traces appear.

### 2. Confirm end to end from the CLI (optional but fast)

Verify that a single trace id carries spans from all three services (this is the
whole point of the demo):

```bash
TID=<paste-a-trace-id>
START=$(( ($(date +%s) - 900) * 1000 ))
aws logs filter-log-events --log-group-name aws/spans --region us-east-1 \
  --start-time "$START" --query "events[].message" --output json \
  | python3 -c "import json,sys; e=json.load(sys.stdin); \
    svc=set(json.loads(x).get('resource',{}).get('attributes',{}).get('service.name') \
    for x in e if '$TID' in x); print('services in trace:', sorted(s for s in svc if s))"
```

Expect: `['agentcore-agent', 'ecs-worker', 'producer-lambda']`.

`scripts/verify_deployment.sh` also prints Transaction Search status and recent
trace ids.

### 3. View traces in the CloudWatch console

Region selector must be US East (N. Virginia) / us-east-1.

- Transaction Search (the unified, continuous trace):
  CloudWatch > Application Signals > Transaction search. Filter by the trace id
  you copied, or by time. Open the trace to see the waterfall: `producer.enqueue`
  (Lambda) then `ecs.worker.process` (parented across SQS, not a link) then
  `worker.enrich_cve` (DynamoDB) then `agentcore.invoke` then the AgentCore agent
  spans and the S3 `PutObject`, all under one trace id.
- Service map:
  CloudWatch > X-Ray traces > Service map. You see the topology Lambda -> SQS ->
  ECS worker -> AgentCore -> S3. The SQS hop shows as a linked edge (expected for
  async messaging); the ECS -> AgentCore -> S3 chain is continuous.
- GenAI Observability (agent detail):
  CloudWatch > Application Signals > GenAI Observability (or "Gen AI
  Observability"). Select the `agentcore-agent` service to inspect model
  invocations, tokens, and tool/loop detail for the same traces.
- Result output:
  Each processed CVE writes `results/<cve_id>.json` to the results S3 bucket:
  ```bash
  aws s3 ls s3://$(aws cloudformation describe-stacks --stack-name AgentCoreObservabilityStack \
    --region us-east-1 --query "Stacks[0].Outputs[?OutputKey=='ResultsBucketName'].OutputValue" \
    --output text)/results/
  ```

Note: X-Ray "Traces" (classic) lists the async segments under separate X-Ray-format
ids and shows the SQS boundary as linked traces. For the single continuous view,
use Transaction Search, which is keyed by the W3C trace id.

## Teardown

To avoid ongoing demo cost (the `cost=demo-observability-adot` tag tracks this spend), destroy
the stack when finished:

```bash
./node_modules/.bin/cdk destroy
```

The results bucket is set to auto-delete objects and the log groups use a
one-week retention with destroy removal policy, so teardown is clean. Note that
Transaction Search remains an account-wide setting; `cdk destroy` removes the
config resource but review the account setting if you enabled it solely for this
demo.

## Project layout

```
app.py                         CDK app entrypoint; applies project + cost tags app-wide
agentcore_observability/
  stack.py                     Single stack: VPC, SQS, S3, Lambda, ECS, AgentCore, observability
services/
  producer/handler.py          Producer Lambda (PRODUCER span, sends cve_id, traceparent injection)
  worker/                      ECS Fargate worker (forced continuity, DynamoDB CVE enrichment) + Dockerfile
  agent/                       Strands agent on AgentCore runtime (CVE impact summary) + Dockerfile
  cve_seeder/                  On-demand seeder Lambda + bundled cve_seed.json fallback
scripts/                       build_cve_seed.py (refresh snapshot), seed_cve_table.sh, generate_traffic.sh, trigger + verify
tests/                         pytest: tags, DynamoDB, observability, producer, worker continuity, runtime
```

## Verify-at-deploy items

These are version-dependent and should be confirmed against current AWS docs at
deploy time:

- The ADOT Lambda layer version/arch ARN for your region.
- The AgentCore runtime `NetworkConfiguration.network_mode` allowed value
  (`PUBLIC` is used here) and the exact inbound-`traceparent` mechanism
  (RequestHeaderConfiguration pass-through vs payload; this demo does both).
- The `bedrock-agentcore` client invocation API/parameter names used by the
  worker.
