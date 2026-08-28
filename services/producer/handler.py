"""Producer Lambda: enqueues one work message to SQS.

Observability (Task 6):
  - Runs under the ADOT Lambda layer with in-process auto-instrumentation
    (AWS_LAMBDA_EXEC_WRAPPER=/opt/otel-instrument). No ADOT Collector (R2).
  - Emits a PRODUCER-kind span for the enqueue.
  - Injects the W3C `traceparent` (and `tracestate` when present) plus a
    `correlation_id` as SQS message attributes so the ECS consumer can force
    trace continuity across the SQS boundary.

The botocore auto-instrumentation also injects the X-Ray AWSTraceHeader on the
SQS call; carrying `traceparent` explicitly is the OTel-native backstop the ECS
worker prefers.
"""
import json
import os
import uuid

import boto3
from opentelemetry import propagate, trace
from opentelemetry.trace import SpanKind

tracer = trace.get_tracer(__name__)

# Read lazily so the module imports cleanly under unit tests.
QUEUE_URL = os.environ.get("QUEUE_URL", "")

# Module-level client so tests can patch it and Lambda reuses the connection.
sqs = boto3.client("sqs")


def build_work_payload(event: dict) -> dict:
    """Pure helper: build the message body from the invocation event.

    The demo scenario is CVE impact summarization, so the unit of work is a CVE
    id. Defaults to Log4Shell if none is supplied.
    """
    return {
        "cve_id": event.get("cve_id", "CVE-2021-44228"),
    }


def handler(event, context):
    event = event or {}
    correlation_id = str(uuid.uuid4())

    with tracer.start_as_current_span(
        "producer.enqueue", kind=SpanKind.PRODUCER
    ) as span:
        span.set_attribute("messaging.system", "aws_sqs")
        span.set_attribute("messaging.operation", "publish")
        span.set_attribute("messaging.destination.name", QUEUE_URL)
        span.set_attribute("app.correlation_id", correlation_id)

        # Inject the current trace context into a carrier dict (W3C format).
        carrier: dict = {}
        propagate.inject(carrier)
        traceparent = carrier.get("traceparent", "")

        message_attributes = {
            "correlation_id": {
                "DataType": "String",
                "StringValue": correlation_id,
            }
        }
        if traceparent:
            message_attributes["traceparent"] = {
                "DataType": "String",
                "StringValue": traceparent,
            }
        if carrier.get("tracestate"):
            message_attributes["tracestate"] = {
                "DataType": "String",
                "StringValue": carrier["tracestate"],
            }

        body = build_work_payload(event)
        body["correlation_id"] = correlation_id

        response = sqs.send_message(
            QueueUrl=QUEUE_URL,
            MessageBody=json.dumps(body),
            MessageAttributes=message_attributes,
        )
        span.set_attribute("messaging.message.id", response.get("MessageId", ""))

    return {
        "messageId": response.get("MessageId"),
        "correlation_id": correlation_id,
        "traceparent": traceparent,
    }
