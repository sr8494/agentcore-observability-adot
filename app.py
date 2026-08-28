#!/usr/bin/env python3
"""CDK application entrypoint for the AgentCore end-to-end observability demo.

Single app, single stack. Two tags are applied app-wide via Tags.of(app) so
that every resource synthesized by every construct inherits them:

    project = agentcore-observability
    cost    = demo-observability-adot

See README.md for the architecture, setup, and where to view the trace.
"""
import os

import aws_cdk as cdk

from agentcore_observability.stack import AgentCoreObservabilityStack

app = cdk.App()

# An explicit env lets region-scoped constructs (VPC AZ lookups, etc.) resolve.
# Account and region come from the standard CDK_DEFAULT_* variables that the
# CLI populates from the active credentials/profile at synth/deploy time.
env = cdk.Environment(
    account=os.environ.get("CDK_DEFAULT_ACCOUNT"),
    region=os.environ.get("CDK_DEFAULT_REGION", "us-east-1"),
)

AgentCoreObservabilityStack(
    app,
    "AgentCoreObservabilityStack",
    env=env,
    description="End-to-end distributed tracing demo: Lambda -> SQS -> ECS -> AgentCore -> S3",
)

# Requirement 5: tag EVERY resource. Applying at the app scope propagates to all
# stacks and all constructs beneath them.
cdk.Tags.of(app).add("project", "agentcore-observability")
cdk.Tags.of(app).add("cost", "demo-observability-adot")

app.synth()
