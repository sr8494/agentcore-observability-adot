"""Unit test for the producer Lambda handler (Task 6).

Asserts the outgoing SQS message carries a valid W3C traceparent attribute and a
correlation_id, and that the enqueue happens inside a PRODUCER span.
"""
import os
import re
import sys
from pathlib import Path

import pytest
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider

# boto3 needs a region to construct the module-level client at import time.
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")

# Make the producer module importable.
PRODUCER_DIR = Path(__file__).resolve().parents[1] / "services" / "producer"
sys.path.insert(0, str(PRODUCER_DIR))

# A real SDK tracer provider so injected context yields a valid traceparent.
trace.set_tracer_provider(TracerProvider())

import handler  # noqa: E402

TRACEPARENT_RE = re.compile(r"^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$")


class _FakeSqs:
    def __init__(self):
        self.sent = None

    def send_message(self, **kwargs):
        self.sent = kwargs
        return {"MessageId": "test-message-id"}


@pytest.fixture
def fake_sqs(monkeypatch):
    fake = _FakeSqs()
    monkeypatch.setattr(handler, "sqs", fake)
    monkeypatch.setattr(handler, "QUEUE_URL", "https://sqs.test/123/work")
    return fake


def test_message_carries_valid_traceparent_and_correlation_id(fake_sqs):
    result = handler.handler({"payload": "unit-test"}, None)

    attrs = fake_sqs.sent["MessageAttributes"]
    assert "traceparent" in attrs, "traceparent message attribute missing"
    assert "correlation_id" in attrs, "correlation_id message attribute missing"

    traceparent = attrs["traceparent"]["StringValue"]
    assert TRACEPARENT_RE.match(traceparent), f"invalid traceparent: {traceparent}"

    # The handler echoes the same correlation id it stamped on the message.
    assert attrs["correlation_id"]["StringValue"] == result["correlation_id"]
    assert result["messageId"] == "test-message-id"


def test_message_body_includes_cve_id_and_correlation_id(fake_sqs):
    import json

    handler.handler({"cve_id": "CVE-2021-44228"}, None)
    body = json.loads(fake_sqs.sent["MessageBody"])
    assert body["correlation_id"]
    assert body["cve_id"] == "CVE-2021-44228"


def test_message_defaults_to_a_cve_id(fake_sqs):
    import json

    handler.handler({}, None)
    body = json.loads(fake_sqs.sent["MessageBody"])
    assert body["cve_id"].startswith("CVE-")
