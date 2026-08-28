"""AgentCore runtime agent (Task 8): a minimal Strands agent.

Contract:
  - Served via the AgentCore Runtime using the bedrock-agentcore SDK
    (BedrockAgentCoreApp), which exposes the /invocations + /ping endpoints the
    runtime expects and runs an HTTP server on port 8080.
  - AgentCore built-in observability is enabled (AGENT_OBSERVABILITY_ENABLED=true
    plus in-process OTel instrumentation), so the runtime emits GenAI spans to
    CloudWatch Transaction Search.

Trace continuity (R6/R7):
  The ECS worker invokes this runtime and passes the W3C traceparent both on the
  (auto-instrumented) call and inside the payload `trace_context`. AgentCore
  honors the inbound trace header and parents its spans to the existing trace, so
  the agent loop, model call, and the S3 write below all land under the same
  trace id.

NOTE (version-dependent, verify at deploy): the precise mechanism by which the
inbound traceparent reaches the runtime (pass-through request header vs payload)
is configured via the runtime's RequestHeaderConfiguration. We inject it both
ways to be safe; confirm against current AgentCore docs.
"""
import json
import os
import time
import uuid

import boto3
from opentelemetry import context as otel_context
from opentelemetry import trace
from opentelemetry.trace import SpanKind
from opentelemetry.trace.propagation.tracecontext import (
    TraceContextTextMapPropagator,
)

from bedrock_agentcore.runtime import BedrockAgentCoreApp
from strands import Agent

app = BedrockAgentCoreApp()
agent = Agent()  # default Bedrock model; agentic behavior handled by Strands

tracer = trace.get_tracer(__name__)
_w3c = TraceContextTextMapPropagator()

RESULTS_BUCKET = os.environ.get("RESULTS_BUCKET", "")
REGION = os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))
s3 = boto3.client("s3", region_name=REGION)


def _parent_context_from_payload(payload: dict):
    """Extract the caller's trace context from the payload as a fallback path."""
    trace_context = payload.get("trace_context") or {}
    if trace_context.get("traceparent"):
        return _w3c.extract(carrier=trace_context)
    return otel_context.get_current()


@app.entrypoint
def invoke(payload):
    parent_ctx = _parent_context_from_payload(payload)
    correlation_id = payload.get("correlation_id", str(uuid.uuid4()))

    with tracer.start_as_current_span(
        "agent.handle", context=parent_ctx, kind=SpanKind.SERVER
    ) as span:
        span.set_attribute("app.correlation_id", correlation_id)

        # The worker sends the enriched CVE record as `input`.
        enriched = payload.get("input", {}) or {}
        cve_id = enriched.get("cve_id", "UNKNOWN")
        cve_context = enriched.get("cve_context", {}) or {}
        span.set_attribute("cve.id", cve_id)

        if cve_context.get("found"):
            prompt = (
                "You are a security analyst. Summarize the impact of this CVE for "
                "an engineering leadership audience in plain language. Cover: what "
                "the vulnerability is, who/what is affected, severity and why, and "
                "recommended remediation. Be concise.\n\n"
                f"CVE: {cve_id}\n"
                f"CVSS score: {cve_context.get('cvss_score')}\n"
                f"CVSS severity: {cve_context.get('cvss_severity')}\n"
                f"CVSS vector: {cve_context.get('cvss_vector')}\n"
                f"Description: {cve_context.get('description')}\n"
            )
        else:
            prompt = (
                f"The CVE {cve_id} was not found in the CVE database. Briefly explain "
                "what that means for triage and what the analyst should do next."
            )

        # The agentic step. Strands + AgentCore auto-instrument model/tool spans.
        result = agent(prompt)
        result_text = str(result)

        # Write results to S3. boto3 is auto-instrumented -> CLIENT span (S3 PutObject).
        key = f"results/{cve_id}.json"
        s3.put_object(
            Bucket=RESULTS_BUCKET,
            Key=key,
            Body=json.dumps(
                {
                    "cve_id": cve_id,
                    "correlation_id": correlation_id,
                    "cvss_severity": cve_context.get("cvss_severity"),
                    "cvss_score": cve_context.get("cvss_score"),
                    "impact_summary": result_text,
                    "completed_at": time.time(),
                }
            ).encode("utf-8"),
            ContentType="application/json",
        )
        span.set_attribute("s3.bucket", RESULTS_BUCKET)
        span.set_attribute("s3.key", key)

    return {"cve_id": cve_id, "correlation_id": correlation_id, "s3_key": key}


if __name__ == "__main__":  # pragma: no cover
    app.run()
