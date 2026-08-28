"""Unit test for forced trace continuity in the ECS worker (Task 7, R1).

Given an SQS message carrying the producer's W3C traceparent, the worker's
CONSUMER span MUST:
  - share the producer's trace id, and
  - have its parent span id equal the producer's span id (continuity), and
  - carry NO span links (continuity is modeled as parent, not link).
"""
import os
import sys
from pathlib import Path

os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

from opentelemetry import trace  # noqa: E402
from opentelemetry.sdk.trace import TracerProvider  # noqa: E402
from opentelemetry.sdk.trace.export import SimpleSpanProcessor  # noqa: E402
from opentelemetry.sdk.trace.export.in_memory_span_exporter import (  # noqa: E402
    InMemorySpanExporter,
)
from opentelemetry.trace.propagation.tracecontext import (  # noqa: E402
    TraceContextTextMapPropagator,
)

WORKER_DIR = Path(__file__).resolve().parents[1] / "services" / "worker"
sys.path.insert(0, str(WORKER_DIR))

# Install an in-memory exporter on the GLOBAL provider before importing the
# worker. The provider is a process-wide singleton (set-once), so another test
# module may have set it first; attach our processor to whatever provider exists.
_exporter = InMemorySpanExporter()
_provider = trace.get_tracer_provider()
if not isinstance(_provider, TracerProvider):
    _provider = TracerProvider()
    trace.set_tracer_provider(_provider)
_provider.add_span_processor(SimpleSpanProcessor(_exporter))

import worker  # noqa: E402


class _FakeAgentClient:
    def __init__(self):
        self.called_with = None

    def invoke_agent_runtime(self, **kwargs):
        self.called_with = kwargs
        return {"statusCode": 200}


class _FakeCveTable:
    def __init__(self, item=None):
        self._item = item

    def get_item(self, Key):  # noqa: N803 - boto3 kwarg name
        return {"Item": self._item} if self._item else {}


_SEEDED_CVE = {
    "cve_id": "CVE-2021-44228",
    "cvss_score": "10.0",
    "cvss_severity": "CRITICAL",
    "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    "description": "Log4Shell",
}


def _make_producer_traceparent():
    """Create a real producer span and return (traceparent, trace_id, span_id)."""
    tracer = trace.get_tracer("producer-test")
    with tracer.start_as_current_span("producer.enqueue") as span:
        ctx = span.get_span_context()
        carrier = {}
        TraceContextTextMapPropagator().inject(carrier)
    return carrier["traceparent"], ctx.trace_id, ctx.span_id


def test_worker_forces_continuity_parent_not_link():
    _exporter.clear()
    traceparent, producer_trace_id, producer_span_id = _make_producer_traceparent()

    message = {
        "Body": '{"cve_id": "CVE-2021-44228", "correlation_id": "abc-123"}',
        "MessageAttributes": {
            "traceparent": {"DataType": "String", "StringValue": traceparent},
            "correlation_id": {"DataType": "String", "StringValue": "abc-123"},
        },
    }

    agent = _FakeAgentClient()
    worker.process_message(message, agent, cve_table=_FakeCveTable(_SEEDED_CVE))

    spans = _exporter.get_finished_spans()
    consumer_spans = [s for s in spans if s.name == "ecs.worker.process"]
    assert consumer_spans, "CONSUMER span was not recorded"
    consumer = consumer_spans[0]

    # Same trace id -> continuous trace.
    assert consumer.context.trace_id == producer_trace_id
    # Parented to the producer span -> continuity, not a link.
    assert consumer.parent is not None
    assert consumer.parent.span_id == producer_span_id
    # Continuity is modeled as parent, NOT as a span link.
    assert not consumer.links, "continuity must not be modeled as a span link"

    # The enrichment span is present.
    assert any(s.name == "worker.enrich_cve" for s in spans)
    # The agent was invoked and the trace context was re-injected.
    assert agent.called_with is not None


def test_worker_reinjects_traceparent_into_agent_payload():
    import json

    _exporter.clear()
    traceparent, _, _ = _make_producer_traceparent()
    message = {
        "Body": '{"cve_id": "CVE-2021-44228", "correlation_id": "c-1"}',
        "MessageAttributes": {
            "traceparent": {"DataType": "String", "StringValue": traceparent},
        },
    }
    agent = _FakeAgentClient()
    worker.process_message(message, agent, cve_table=_FakeCveTable(_SEEDED_CVE))

    payload = json.loads(agent.called_with["payload"].decode("utf-8"))
    assert "trace_context" in payload
    assert "traceparent" in payload["trace_context"]
    # The enriched CVE context flows to the agent.
    assert payload["input"]["cve_context"]["found"] is True


def test_get_cve_context_found_and_not_found():
    found = worker.get_cve_context("CVE-2021-44228", table=_FakeCveTable(_SEEDED_CVE))
    assert found["found"] is True
    assert found["cvss_severity"] == "CRITICAL"

    missing = worker.get_cve_context("CVE-0000-0000", table=_FakeCveTable(None))
    assert missing["found"] is False


def test_extract_returns_current_context_when_no_headers():
    # No traceparent, no AWSTraceHeader -> a new (current) context, no crash.
    ctx = worker.extract_parent_context({"Body": "{}"})
    assert ctx is not None
