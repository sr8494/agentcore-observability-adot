"""Tests for observability enablement (Task 5).

Verifies the CloudWatch Transaction Search resources: the Logs resource policy
granting X-Ray PutLogEvents on aws/spans, and the XRay TransactionSearchConfig.
"""
import aws_cdk as cdk
from aws_cdk import Tags
from aws_cdk.assertions import Template, Match

from agentcore_observability.stack import AgentCoreObservabilityStack


def _synth_template() -> Template:
    app = cdk.App()
    stack = AgentCoreObservabilityStack(app, "TestStack")
    Tags.of(app).add("project", "agentcore-observability")
    Tags.of(app).add("cost", "demo-observability-adot")
    return Template.from_stack(stack)


def test_logs_resource_policy_present():
    template = _synth_template()
    template.resource_count_is("AWS::Logs::ResourcePolicy", 1)
    template.has_resource_properties(
        "AWS::Logs::ResourcePolicy",
        {"PolicyName": "TransactionSearchAccess"},
    )


def test_resource_policy_grants_xray_putlogevents_on_spans():
    template = _synth_template()
    policies = template.find_resources("AWS::Logs::ResourcePolicy")
    (policy,) = policies.values()
    doc = policy["Properties"]["PolicyDocument"]
    # Rendered as a JSON string (may be a Fn::Join token); assert on its text.
    doc_text = str(doc)
    assert "xray.amazonaws.com" in doc_text
    assert "logs:PutLogEvents" in doc_text
    assert "aws/spans" in doc_text


def test_transaction_search_config_present():
    template = _synth_template()
    template.resource_count_is("AWS::XRay::TransactionSearchConfig", 1)
    template.has_resource_properties(
        "AWS::XRay::TransactionSearchConfig",
        {"IndexingPercentage": 10},
    )


def test_transaction_search_retained_on_delete():
    template = _synth_template()
    # DeletionPolicy Retain so cdk destroy never disables account-wide TS.
    template.has_resource(
        "AWS::XRay::TransactionSearchConfig", {"DeletionPolicy": "Retain"}
    )


def test_transaction_search_can_be_disabled_via_context():
    app = cdk.App(context={"enable_transaction_search": "false"})
    stack = AgentCoreObservabilityStack(app, "TestStackNoTS")
    Tags.of(app).add("project", "agentcore-observability")
    Tags.of(app).add("cost", "demo-observability-adot")
    template = Template.from_stack(stack)
    # Gate off -> neither enablement resource is created (avoids create conflict
    # when the account already has Transaction Search enabled).
    template.resource_count_is("AWS::XRay::TransactionSearchConfig", 0)
    template.resource_count_is("AWS::Logs::ResourcePolicy", 0)
