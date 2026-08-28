"""Tests for the AgentCore runtime wiring (Task 8).

Synthesizes with skip_image_build so no Docker daemon is required. Verifies the
runtime resource, its protocol, that the worker receives AGENT_RUNTIME_ARN, and
that the worker task role may invoke the runtime.
"""
import aws_cdk as cdk
from aws_cdk import Tags
from aws_cdk.assertions import Template, Match

from agentcore_observability.stack import AgentCoreObservabilityStack


def _synth_template() -> Template:
    app = cdk.App(context={"skip_image_build": True})
    stack = AgentCoreObservabilityStack(app, "TestStack")
    Tags.of(app).add("project", "agentcore-observability")
    Tags.of(app).add("cost", "demo-observability-adot")
    return Template.from_stack(stack)


def test_agentcore_runtime_present_http_protocol():
    template = _synth_template()
    template.resource_count_is("AWS::BedrockAgentCore::Runtime", 1)
    template.has_resource_properties(
        "AWS::BedrockAgentCore::Runtime",
        {
            "ProtocolConfiguration": "HTTP",
            "AgentRuntimeName": "agentcore_observability_agent",
        },
    )


def test_worker_task_runtime_is_arm64():
    template = _synth_template()
    template.has_resource_properties(
        "AWS::ECS::TaskDefinition",
        {
            "RuntimePlatform": {
                "CpuArchitecture": "ARM64",
                "OperatingSystemFamily": "LINUX",
            }
        },
    )


def test_worker_task_definition_has_agent_runtime_arn_env():
    template = _synth_template()
    task_defs = template.find_resources("AWS::ECS::TaskDefinition")
    (task_def,) = task_defs.values()
    containers = task_def["Properties"]["ContainerDefinitions"]
    env_names = {
        e["Name"] for c in containers for e in c.get("Environment", [])
    }
    assert "AGENT_RUNTIME_ARN" in env_names
    assert "QUEUE_URL" in env_names


def test_worker_role_can_invoke_agent_runtime():
    template = _synth_template()
    template.has_resource_properties(
        "AWS::IAM::Policy",
        {
            "PolicyDocument": {
                "Statement": Match.array_with(
                    [
                        Match.object_like(
                            {"Action": "bedrock-agentcore:InvokeAgentRuntime"}
                        )
                    ]
                )
            }
        },
    )


def test_agent_runtime_role_can_put_to_results_bucket():
    template = _synth_template()
    # The agent role should have an s3:PutObject permission somewhere.
    policies = template.find_resources("AWS::IAM::Policy")
    text = str(policies)
    assert "s3:PutObject" in text
