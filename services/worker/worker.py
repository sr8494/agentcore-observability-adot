"""ECS Fargate worker: polls SQS, forces trace continuity, invokes AgentCore.

Observability (Task 7):
  - Runs under in-process ADOT SDK auto-instrumentation via `opentelemetry-instrument`
    (see Dockerfile). NO ADOT Collector sidecar (R2).
  - Long polls SQS (WaitTimeSeconds=20), requesting the AWSTraceHeader system
    attribute so the X-Ray context is available.

FORCED TRACE CONTINUITY (R1):
    We do NOT model the SQS hop as a span link. We extract the producer's trace
    context from the message (W3C `traceparent` message attribute, falling back
    to the X-Ray AWSTraceHeader) and start the CONSUMER span with that context as
    its ACTUAL PARENT. The same trace id flows forward and the tree stays
    unbroken through ECS, AgentCore, and S3. This is correct precisely because we
    process exactly ONE message per unit of work. If this worker is ever changed
    to batch multiple messages per poll, revisit this: a single forced parent
    becomes misleading and span links would be the honest model.
"""
import json
import logging
import os
import time

import boto3
from opentelemetry import context as otel_context
from opentelemetry import propagate, trace
from opentelemetry.trace import SpanKind
from opentelemetry.trace.propagation.tracecontext import (
    TraceContextTextMapPropagator,
)

# Suppress auto-instrumentation around the idle SQS long-poll so empty
# ReceiveMessage calls do not each become their own root trace (that is just
# polling noise, not a unit of work). Prefer the public context manager; fall
# back to the context key; finally fall back to a no-op so the module still
# imports where opentelemetry-instrumentation is absent (e.g. the test venv).
from contextlib import contextmanager

try:
    from opentelemetry.instrumentation.utils import suppress_instrumentation
except Exception:  # pragma: no cover - depends on installed instrumentation version
    try:
        from opentelemetry.instrumentation.utils import (
            _SUPPRESS_INSTRUMENTATION_KEY,
        )

        @contextmanager
        def suppress_instrumentation():
            token = otel_context.attach(
                otel_context.set_value(_SUPPRESS_INSTRUMENTATION_KEY, True)
            )
            try:
                yield
            finally:
                otel_context.detach(token)
    except Exception:  # opentelemetry-instrumentation not installed at all
        @contextmanager
        def suppress_instrumentation():
            yield

logging.basicConfig(
    level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
)
logger = logging.getLogger("worker")

try:
    # Present in the ADOT distro; used to read the X-Ray AWSTraceHeader.
    from opentelemetry.propagators.aws import AwsXRayPropagator
except Exception:  # pragma: no cover - only in local envs without the AWS propagator
    AwsXRayPropagator = None

tracer = trace.get_tracer(__name__)

QUEUE_URL = os.environ.get("QUEUE_URL", "")
AGENT_RUNTIME_ARN = os.environ.get("AGENT_RUNTIME_ARN", "")
CVE_TABLE_NAME = os.environ.get("CVE_TABLE_NAME", "")
REGION = os.environ.get("AWS_REGION", os.environ.get("AWS_DEFAULT_REGION", "us-east-1"))

_w3c = TraceContextTextMapPropagator()

# Lazily-created DynamoDB table handle for CVE enrichment. Tests inject a fake.
_cve_table = None


def _get_cve_table():
    global _cve_table
    if _cve_table is None:
        _cve_table = boto3.resource("dynamodb", region_name=REGION).Table(CVE_TABLE_NAME)
    return _cve_table


def get_cve_context(cve_id: str, table=None) -> dict:
    """Look up CVE context from DynamoDB. Returns a found/not-found record."""
    table = table if table is not None else _get_cve_table()
    resp = table.get_item(Key={"cve_id": cve_id})
    item = resp.get("Item")
    if not item:
        return {"cve_id": cve_id, "found": False}
    return {
        "cve_id": cve_id,
        "found": True,
        "cvss_score": item.get("cvss_score"),
        "cvss_severity": item.get("cvss_severity"),
        "cvss_vector": item.get("cvss_vector"),
        "description": item.get("description"),
    }


def extract_parent_context(message: dict):
    """Return an OTel Context carrying the producer's trace context.

    Prefers the W3C `traceparent` message attribute (OTel-native). Falls back to
    the X-Ray AWSTraceHeader system attribute. Returns the current context if
    neither is present (a brand-new trace).
    """
    attributes = message.get("MessageAttributes") or {}

    traceparent = None
    tp_attr = attributes.get("traceparent")
    if tp_attr:
        traceparent = tp_attr.get("StringValue")

    if traceparent:
        carrier = {"traceparent": traceparent}
        tracestate_attr = attributes.get("tracestate")
        if tracestate_attr and tracestate_attr.get("StringValue"):
            carrier["tracestate"] = tracestate_attr["StringValue"]
        return _w3c.extract(carrier=carrier)

    # Fall back to the X-Ray system attribute SQS preserves.
    system_attrs = message.get("Attributes") or {}
    xray_header = system_attrs.get("AWSTraceHeader")
    if xray_header and AwsXRayPropagator is not None:
        return AwsXRayPropagator().extract(carrier={"X-Amzn-Trace-Id": xray_header})

    return otel_context.get_current()


def build_agent_invocation(message_body: dict, correlation_id: str) -> dict:
    """Build the AgentCore invocation payload with the trace context re-injected.

    The W3C traceparent is injected into the payload so the AgentCore runtime can
    parent its spans to this trace. The exact top-level invocation parameter used
    to carry the header is verified against current AgentCore docs at build time.
    """
    carrier: dict = {}
    propagate.inject(carrier)  # current (CONSUMER) span context
    return {
        "input": message_body,
        "correlation_id": correlation_id,
        "trace_context": carrier,  # includes traceparent (+ tracestate)
    }


def invoke_agent(agent_client, payload: dict) -> dict:
    """Invoke the AgentCore runtime. Emits a CLIENT span via boto3 instrumentation.

    Trace context propagation is handled by the OpenTelemetry botocore
    auto-instrumentation, which injects the trace headers into the (SigV4-signed)
    request. We deliberately do NOT pass traceParent/traceState as explicit API
    parameters: doing so makes botocore sign a `traceparent` header that the OTel
    instrumentation then rewrites, which breaks the SigV4 signature
    (AccessDeniedException: signature mismatch). The context is also embedded in
    the payload as a backstop the agent reads directly.
    """
    with tracer.start_as_current_span("agentcore.invoke", kind=SpanKind.CLIENT) as span:
        span.set_attribute("agent.runtime_arn", AGENT_RUNTIME_ARN)
        response = agent_client.invoke_agent_runtime(
            agentRuntimeArn=AGENT_RUNTIME_ARN,
            contentType="application/json",
            accept="application/json",
            payload=json.dumps(payload).encode("utf-8"),
        )
        logger.info(
            "agentcore.invoke ok runtime=%s status=%s",
            AGENT_RUNTIME_ARN,
            response.get("statusCode")
            or response.get("ResponseMetadata", {}).get("HTTPStatusCode"),
        )
        return response


def process_message(message: dict, agent_client, cve_table=None) -> None:
    """Process exactly one SQS message under a CONSUMER span parented to the producer."""
    body = json.loads(message.get("Body", "{}"))
    correlation_id = body.get("correlation_id", "")
    cve_id = body.get("cve_id", "")

    parent_ctx = extract_parent_context(message)

    # Forced continuity: pass the extracted context as the parent (context=...),
    # NOT as a link (links=...). This is the crux of R1.
    with tracer.start_as_current_span(
        "ecs.worker.process",
        context=parent_ctx,
        kind=SpanKind.CONSUMER,
    ) as span:
        span.set_attribute("messaging.system", "aws_sqs")
        span.set_attribute("messaging.operation", "process")
        span.set_attribute("app.correlation_id", correlation_id)
        span.set_attribute("cve.id", cve_id)

        # Enrichment: look up CVE context from DynamoDB (INTERNAL span).
        with tracer.start_as_current_span("worker.enrich_cve") as enrich_span:
            cve_context = get_cve_context(cve_id, cve_table)
            enrich_span.set_attribute("cve.id", cve_id)
            enrich_span.set_attribute("cve.found", cve_context.get("found", False))
            if cve_context.get("found"):
                enrich_span.set_attribute(
                    "cve.cvss_score", str(cve_context.get("cvss_score", ""))
                )
                enrich_span.set_attribute(
                    "cve.cvss_severity", cve_context.get("cvss_severity", "")
                )

        enriched = {
            "cve_id": cve_id,
            "correlation_id": correlation_id,
            "cve_context": cve_context,
            "enriched_at": time.time(),
        }

        payload = build_agent_invocation(enriched, correlation_id)
        invoke_agent(agent_client, payload)


def poll_loop(sqs_client, agent_client):  # pragma: no cover - long-running loop
    logger.info("worker polling queue=%s runtime=%s table=%s", QUEUE_URL, AGENT_RUNTIME_ARN, CVE_TABLE_NAME)
    while True:
        # Suppress instrumentation for JUST the long-poll receive. An empty poll
        # is not a unit of work; without this each ReceiveMessage becomes its own
        # root trace (~3/min of noise). Real processing below is unaffected: the
        # CONSUMER span is started from the extracted parent context, and the
        # enrichment / invoke / S3 calls are traced normally.
        with suppress_instrumentation():
            resp = sqs_client.receive_message(
                QueueUrl=QUEUE_URL,
                MaxNumberOfMessages=1,  # one message per unit of work (see continuity note)
                WaitTimeSeconds=20,  # long polling
                MessageAttributeNames=["All"],
                AttributeNames=["AWSTraceHeader"],  # request the X-Ray system attribute
            )
        for message in resp.get("Messages", []):
            msg_id = message.get("MessageId", "")
            try:
                logger.info("received message id=%s", msg_id)
                process_message(message, agent_client)
                sqs_client.delete_message(
                    QueueUrl=QUEUE_URL,
                    ReceiptHandle=message["ReceiptHandle"],
                )
                logger.info("processed+deleted message id=%s", msg_id)
            except Exception:  # noqa: BLE001 - keep polling on per-message failure
                # Log with traceback so the failure is visible in CloudWatch, and
                # leave the message for redrive to the DLQ after maxReceiveCount.
                logger.exception("failed to process message id=%s", msg_id)


def main():  # pragma: no cover - container entrypoint
    logger.info("worker starting region=%s", REGION)
    sqs_client = boto3.client("sqs", region_name=REGION)
    agent_client = boto3.client("bedrock-agentcore", region_name=REGION)
    poll_loop(sqs_client, agent_client)


if __name__ == "__main__":  # pragma: no cover
    main()
